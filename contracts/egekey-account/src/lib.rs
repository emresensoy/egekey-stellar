//! EgeKey hybrid post-quantum smart account.
//!
//! A Soroban custom account that authorizes an action only when the
//! signature payload carries two signatures from the same EgeKey device:
//!
//! * ML-DSA-44 (FIPS 204, post-quantum), computed on the ESP32-S3, and
//! * ECDSA on secp256r1 or secp256k1 (classical), computed inside the NXP
//!   SE050 secure element. The curve depends on the key the board holds.
//!
//! Both must verify. A quantum attacker who can forge ECDSA still has to
//! break ML-DSA, and a flaw in the young ML-DSA implementation still leaves
//! the secure-element key in the way. This is the hybrid model recommended
//! for the post-quantum transition.
#![no_std]

use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contracterror, contractevent, contractimpl, contracttype,
    crypto::Hash,
    Bytes, BytesN, Env, Vec,
};

/// FIPS 204 domain-separation context that the device passes to ML-DSA.Sign.
pub const ML_DSA_CONTEXT: &[u8] = b"egekey/stellar/v1";

/// Ledgers to keep the instance alive after each use (about 30 days).
const INSTANCE_TTL_EXTEND_TO: u32 = 518_400;
const INSTANCE_TTL_THRESHOLD: u32 = INSTANCE_TTL_EXTEND_TO - 17_280;

/// Classical public key held in the SE050, SEC-1 uncompressed (0x04 || X || Y).
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClassicKey {
    Secp256r1(BytesN<65>),
    Secp256k1(BytesN<65>),
}

/// Classical ECDSA signature with the 32-byte payload as the digest, low-S.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClassicSignature {
    /// r || s
    Secp256r1(BytesN<64>),
    /// r || s || recovery id (0..=3)
    Secp256k1(BytesN<65>),
}

/// Public keys of the EgeKey that controls this account.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Signers {
    /// FIPS 204 encoded ML-DSA-44 verifying key.
    pub ml_dsa_44: BytesN<1312>,
    pub classic: ClassicKey,
}

/// The signature value passed to `__check_auth`.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HybridSignature {
    /// FIPS 204 encoded ML-DSA-44 signature over the 32-byte payload.
    pub ml_dsa_44: BytesN<2420>,
    pub classic: ClassicSignature,
}

#[contracttype]
enum DataKey {
    Signers,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    NotInitialized = 1,
    InvalidClassicKey = 2,
    /// The signature's curve differs from the stored key's curve.
    CurveMismatch = 3,
    InvalidRecoveryId = 4,
    BadSignature = 5,
}

/// Emitted when the account's keys change.
#[contractevent(topics = ["signers_rotated"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignersRotated {
    pub signers: Signers,
}

#[contract]
pub struct EgeKeyAccount;

#[contractimpl]
impl EgeKeyAccount {
    pub fn __constructor(env: Env, signers: Signers) -> Result<(), Error> {
        store_signers(&env, &signers)
    }

    /// Current public keys of the controlling device.
    pub fn signers(env: Env) -> Result<Signers, Error> {
        env.storage()
            .instance()
            .get(&DataKey::Signers)
            .ok_or(Error::NotInitialized)
    }

    /// Replace both keys, for example when moving to a new device.
    /// Requires a hybrid signature from the current device.
    pub fn rotate(env: Env, signers: Signers) -> Result<(), Error> {
        env.current_contract_address().require_auth();
        store_signers(&env, &signers)?;
        SignersRotated { signers }.publish(&env);
        Ok(())
    }
}

#[contractimpl]
impl CustomAccountInterface for EgeKeyAccount {
    type Signature = HybridSignature;
    type Error = Error;

    #[allow(non_snake_case)]
    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signature: HybridSignature,
        _auth_contexts: Vec<Context>,
    ) -> Result<(), Error> {
        let signers = Self::signers(env.clone())?;
        let crypto = env.crypto();

        // Both calls trap on failure, which rejects the authorization.
        let payload: BytesN<32> = signature_payload.to_bytes();
        crypto.ml_dsa_44_verify(
            &signers.ml_dsa_44,
            &Bytes::from(payload.clone()),
            &signature.ml_dsa_44,
            &Bytes::from_slice(&env, ML_DSA_CONTEXT),
        );
        match (&signers.classic, &signature.classic) {
            (ClassicKey::Secp256r1(key), ClassicSignature::Secp256r1(sig)) => {
                crypto.secp256r1_verify(key, &signature_payload, sig);
            }
            (ClassicKey::Secp256k1(key), ClassicSignature::Secp256k1(sig)) => {
                let raw = sig.to_array();
                let recovery_id = raw[64] as u32;
                if recovery_id > 3 {
                    return Err(Error::InvalidRecoveryId);
                }
                let rs = BytesN::from_array(&env, raw[..64].try_into().unwrap());
                // Traps on a high-S or malformed signature.
                if crypto.secp256k1_recover(&signature_payload, &rs, recovery_id) != *key {
                    return Err(Error::BadSignature);
                }
            }
            _ => return Err(Error::CurveMismatch),
        }

        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);
        Ok(())
    }
}

fn store_signers(env: &Env, signers: &Signers) -> Result<(), Error> {
    // Reject compressed or malformed encodings early instead of locking the
    // account with a key that can never verify.
    let key = match &signers.classic {
        ClassicKey::Secp256r1(k) | ClassicKey::Secp256k1(k) => k,
    };
    if key.get(0) != Some(0x04) {
        return Err(Error::InvalidClassicKey);
    }
    env.storage().instance().set(&DataKey::Signers, signers);
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);
    Ok(())
}

#[cfg(test)]
mod test;
