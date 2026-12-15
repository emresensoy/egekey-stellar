extern crate std;

use super::*;
use k256::ecdsa::SigningKey as K256SigningKey;
use ml_dsa::{MlDsa44, SigningKey as MlDsaSigningKey};
use p256::ecdsa::{signature::hazmat::PrehashSigner, Signature as P256Signature, SigningKey as P256SigningKey};
use soroban_sdk::{Address, IntoVal, Val};

#[derive(Clone, Copy)]
enum Curve {
    R1,
    K1,
}

/// Software stand-in for the EgeKey device, mirroring what the firmware does.
struct TestDevice {
    ml_dsa: MlDsaSigningKey<MlDsa44>,
    curve: Curve,
    secret: [u8; 32],
}

impl TestDevice {
    fn new(seed: u8, curve: Curve) -> Self {
        Self {
            ml_dsa: MlDsaSigningKey::<MlDsa44>::from_seed(&[seed; 32].into()),
            curve,
            secret: [seed.wrapping_add(1); 32],
        }
    }

    fn signers(&self, env: &Env) -> Signers {
        let ml_vk = self.ml_dsa.expanded_key().verifying_key().encode();
        let classic = match self.curve {
            Curve::R1 => {
                let vk = P256SigningKey::from_bytes(&self.secret.into()).unwrap();
                let pt = vk.verifying_key().to_encoded_point(false);
                ClassicKey::Secp256r1(BytesN::from_array(env, &pt.as_bytes().try_into().unwrap()))
            }
            Curve::K1 => {
                let vk = K256SigningKey::from_bytes(&self.secret.into()).unwrap();
                let pt = vk.verifying_key().to_encoded_point(false);
                ClassicKey::Secp256k1(BytesN::from_array(env, &pt.as_bytes().try_into().unwrap()))
            }
        };
        Signers {
            ml_dsa_44: BytesN::from_array(env, &ml_vk.as_slice().try_into().unwrap()),
            classic,
        }
    }

    fn sign(&self, env: &Env, payload: &[u8; 32]) -> HybridSignature {
        let ml_sig = self
            .ml_dsa
            .expanded_key()
            .sign_deterministic(payload, ML_DSA_CONTEXT)
            .unwrap()
            .encode();
        let classic = match self.curve {
            Curve::R1 => {
                let sk = P256SigningKey::from_bytes(&self.secret.into()).unwrap();
                let sig: P256Signature = sk.sign_prehash(payload).unwrap();
                let sig = sig.normalize_s().unwrap_or(sig);
                ClassicSignature::Secp256r1(BytesN::from_array(env, &sig.to_bytes().into()))
            }
            Curve::K1 => {
                // k256 returns a low-S signature with the matching recovery id.
                let sk = K256SigningKey::from_bytes(&self.secret.into()).unwrap();
                let (sig, recid) = sk.sign_prehash_recoverable(payload).unwrap();
                let mut raw = [0u8; 65];
                raw[..64].copy_from_slice(&sig.to_bytes());
                raw[64] = recid.to_byte();
                ClassicSignature::Secp256k1(BytesN::from_array(env, &raw))
            }
        };
        HybridSignature {
            ml_dsa_44: BytesN::from_array(env, &ml_sig.as_slice().try_into().unwrap()),
            classic,
        }
    }
}

fn setup(device: &TestDevice) -> (Env, Address) {
    let env = Env::default();
    let signers = device.signers(&env);
    let account = env.register(EgeKeyAccount, (signers,));
    (env, account)
}

fn check_auth(env: &Env, account: &Address, payload: &[u8; 32], sig: &HybridSignature) -> bool {
    let sig_val: Val = sig.clone().into_val(env);
    env.try_invoke_contract_check_auth::<Error>(
        account,
        &BytesN::from_array(env, payload),
        sig_val,
        &Vec::new(env),
    )
    .is_ok()
}

const CURVES: [Curve; 2] = [Curve::R1, Curve::K1];

#[test]
fn accepts_valid_hybrid_signature() {
    for curve in CURVES {
        let device = TestDevice::new(7, curve);
        let (env, account) = setup(&device);
        let payload = [0x42u8; 32];
        let sig = device.sign(&env, &payload);
        assert!(check_auth(&env, &account, &payload, &sig));
    }
}

#[test]
fn rejects_signature_over_other_payload() {
    for curve in CURVES {
        let device = TestDevice::new(7, curve);
        let (env, account) = setup(&device);
        let sig = device.sign(&env, &[0x42u8; 32]);
        assert!(!check_auth(&env, &account, &[0x43u8; 32], &sig));
    }
}

#[test]
fn rejects_when_ml_dsa_part_is_from_other_device() {
    for curve in CURVES {
        let device = TestDevice::new(7, curve);
        let attacker = TestDevice::new(9, curve);
        let (env, account) = setup(&device);
        let payload = [0x42u8; 32];
        let mut sig = device.sign(&env, &payload);
        sig.ml_dsa_44 = attacker.sign(&env, &payload).ml_dsa_44;
        assert!(!check_auth(&env, &account, &payload, &sig));
    }
}

#[test]
fn rejects_when_classic_part_is_from_other_device() {
    for curve in CURVES {
        let device = TestDevice::new(7, curve);
        let attacker = TestDevice::new(9, curve);
        let (env, account) = setup(&device);
        let payload = [0x42u8; 32];
        let mut sig = device.sign(&env, &payload);
        sig.classic = attacker.sign(&env, &payload).classic;
        assert!(!check_auth(&env, &account, &payload, &sig));
    }
}

#[test]
fn rejects_signature_on_other_curve() {
    let device = TestDevice::new(7, Curve::K1);
    let other = TestDevice::new(7, Curve::R1);
    let (env, account) = setup(&device);
    let payload = [0x42u8; 32];
    let mut sig = device.sign(&env, &payload);
    sig.classic = other.sign(&env, &payload).classic;
    assert!(!check_auth(&env, &account, &payload, &sig));
}

#[test]
fn rejects_ml_dsa_signature_without_context() {
    let device = TestDevice::new(7, Curve::R1);
    let (env, account) = setup(&device);
    let payload = [0x42u8; 32];
    let mut sig = device.sign(&env, &payload);
    let no_ctx = device
        .ml_dsa
        .expanded_key()
        .sign_deterministic(&payload, b"")
        .unwrap()
        .encode();
    sig.ml_dsa_44 = BytesN::from_array(&env, &no_ctx.as_slice().try_into().unwrap());
    assert!(!check_auth(&env, &account, &payload, &sig));
}

#[test]
fn rejects_high_s_p256_signature() {
    let device = TestDevice::new(7, Curve::R1);
    let (env, account) = setup(&device);
    let payload = [0x42u8; 32];
    let mut sig = device.sign(&env, &payload);
    let ClassicSignature::Secp256r1(rs) = sig.classic.clone() else { unreachable!() };
    // Flip s to n - s: still a valid ECDSA signature, but Soroban only
    // accepts the low-S form, so the device/host must normalize.
    let low = P256Signature::from_slice(&rs.to_array()).unwrap();
    let (r, s) = low.split_scalars();
    let high = P256Signature::from_scalars(r, -*s).unwrap();
    sig.classic = ClassicSignature::Secp256r1(BytesN::from_array(&env, &high.to_bytes().into()));
    assert!(!check_auth(&env, &account, &payload, &sig));
}

#[test]
fn rejects_high_s_k256_signature_even_with_flipped_recovery_id() {
    let device = TestDevice::new(7, Curve::K1);
    let (env, account) = setup(&device);
    let payload = [0x42u8; 32];
    let mut sig = device.sign(&env, &payload);
    let ClassicSignature::Secp256k1(raw) = sig.classic.clone() else { unreachable!() };
    let raw = raw.to_array();
    let low = k256::ecdsa::Signature::from_slice(&raw[..64]).unwrap();
    let (r, s) = low.split_scalars();
    let high = k256::ecdsa::Signature::from_scalars(r, -*s).unwrap();
    // (r, n - s) with the other recovery id recovers the same key, so only
    // the host's low-S rule stops it.
    let mut forged = [0u8; 65];
    forged[..64].copy_from_slice(&high.to_bytes());
    forged[64] = raw[64] ^ 1;
    sig.classic = ClassicSignature::Secp256k1(BytesN::from_array(&env, &forged));
    assert!(!check_auth(&env, &account, &payload, &sig));
}

#[test]
fn rejects_k256_signature_with_wrong_recovery_id() {
    let device = TestDevice::new(7, Curve::K1);
    let (env, account) = setup(&device);
    let payload = [0x42u8; 32];
    let mut sig = device.sign(&env, &payload);
    let ClassicSignature::Secp256k1(raw) = &sig.classic else { unreachable!() };
    let raw = raw.to_array();
    for recid in [raw[64] ^ 1, 4, 255] {
        let mut bad = raw;
        bad[64] = recid;
        sig.classic = ClassicSignature::Secp256k1(BytesN::from_array(&env, &bad));
        assert!(!check_auth(&env, &account, &payload, &sig), "recid {recid}");
    }
}

#[test]
fn constructor_rejects_compressed_key() {
    for curve in CURVES {
        let device = TestDevice::new(7, curve);
        let env = Env::default();
        let mut signers = device.signers(&env);
        signers.classic = match signers.classic {
            ClassicKey::Secp256r1(k) => {
                let mut raw = k.to_array();
                raw[0] = 0x02;
                ClassicKey::Secp256r1(BytesN::from_array(&env, &raw))
            }
            ClassicKey::Secp256k1(k) => {
                let mut raw = k.to_array();
                raw[0] = 0x03;
                ClassicKey::Secp256k1(BytesN::from_array(&env, &raw))
            }
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            env.register(EgeKeyAccount, (signers,));
        }));
        assert!(result.is_err());
    }
}

#[test]
fn rotate_replaces_signers_and_requires_self_auth() {
    // Moving from a secp256r1 board to a secp256k1 board is a normal rotation.
    let old = TestDevice::new(7, Curve::R1);
    let new = TestDevice::new(11, Curve::K1);
    let (env, account) = setup(&old);
    let client = EgeKeyAccountClient::new(&env, &account);

    // Without authorization the rotation must fail.
    assert!(client.try_rotate(&new.signers(&env)).is_err());

    env.mock_all_auths();
    client.rotate(&new.signers(&env));
    assert_eq!(env.auths()[0].0, account);
    assert_eq!(client.signers(), new.signers(&env));

    let payload = [0x24u8; 32];
    assert!(!check_auth(&env, &account, &payload, &old.sign(&env, &payload)));
    assert!(check_auth(&env, &account, &payload, &new.sign(&env, &payload)));
}

#[test]
fn check_auth_fits_comfortably_in_budget() {
    for curve in CURVES {
        let device = TestDevice::new(7, curve);
        let (env, account) = setup(&device);
        let payload = [0x42u8; 32];
        let sig = device.sign(&env, &payload);
        env.cost_estimate().budget().reset_default();
        assert!(check_auth(&env, &account, &payload, &sig));
        let cpu = env.cost_estimate().budget().cpu_instruction_cost();
        let mem = env.cost_estimate().budget().memory_bytes_cost();
        std::println!("__check_auth cost: cpu={cpu} mem={mem}");
        // Network limit per transaction is 100M instructions.
        assert!(cpu < 20_000_000, "cpu={cpu}");
    }
}
