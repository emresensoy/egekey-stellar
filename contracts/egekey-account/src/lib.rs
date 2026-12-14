//! EgeKey hybrid post-quantum smart account.
//!
//! A Soroban custom account that authorizes an action only when the
//! signature payload carries two signatures from the same EgeKey device:
//!
//! * ML-DSA-44 (FIPS 204, post-quantum), computed on the ESP32-S3, and
//! * ECDSA secp256r1 (classical), computed inside the NXP SE050 secure element.
//!
//! Both must verify. A quantum attacker who can forge P-256 still has to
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

/// Public keys of the EgeKey that controls this account.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Signers {
    /// FIPS 204 encoded ML-DSA-44 verifying key.
    pub ml_dsa_44: BytesN<1312>,
    /// SEC-1 uncompressed secp256r1 public key (0x04 || X || Y).
    pub p256: BytesN<65>,
}

/// The signature value passed to `__check_auth`.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HybridSignature {
    /// FIPS 204 encoded ML-DSA-44 signature over the 32-byte payload.
    pub ml_dsa_44: BytesN<2420>,
    /// ECDSA (r || s, low-S) with the 32-byte payload as the digest.
    pub p256: BytesN<64>,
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
    InvalidP256Key = 2,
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
        crypto.secp256r1_verify(&signers.p256, &signature_payload, &signature.p256);

        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);
        Ok(())
    }
}

fn store_signers(env: &Env, signers: &Signers) -> Result<(), Error> {
    // Reject compressed or malformed encodings early instead of locking the
    // account with a key that can never verify.
    if signers.p256.get(0) != Some(0x04) {
        return Err(Error::InvalidP256Key);
    }
    env.storage().instance().set(&DataKey::Signers, signers);
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);
    Ok(())
}

#[cfg(test)]
mod test;
