extern crate std;

use super::*;
use ml_dsa::{MlDsa44, SigningKey as MlDsaSigningKey};
use p256::ecdsa::{signature::hazmat::PrehashSigner, Signature as P256Signature, SigningKey as P256SigningKey};
use soroban_sdk::{testutils::Address as _, Address, IntoVal, Val};

/// Software stand-in for the EgeKey device, mirroring what the firmware does.
struct TestDevice {
    ml_dsa: MlDsaSigningKey<MlDsa44>,
    p256: P256SigningKey,
}

impl TestDevice {
    fn new(seed: u8) -> Self {
        Self {
            ml_dsa: MlDsaSigningKey::<MlDsa44>::from_seed(&[seed; 32].into()),
            p256: P256SigningKey::from_bytes(&[seed.wrapping_add(1); 32].into()).unwrap(),
        }
    }

    fn signers(&self, env: &Env) -> Signers {
        let ml_vk = self.ml_dsa.expanded_key().verifying_key().encode();
        let p256_vk = self.p256.verifying_key().to_encoded_point(false);
        Signers {
            ml_dsa_44: BytesN::from_array(env, &ml_vk.as_slice().try_into().unwrap()),
            p256: BytesN::from_array(env, &p256_vk.as_bytes().try_into().unwrap()),
        }
    }

    fn sign(&self, env: &Env, payload: &[u8; 32]) -> HybridSignature {
        let ml_sig = self
            .ml_dsa
            .expanded_key()
            .sign_deterministic(payload, ML_DSA_CONTEXT)
            .unwrap()
            .encode();
        let p256_sig: P256Signature = self.p256.sign_prehash(payload).unwrap();
        let p256_sig = p256_sig.normalize_s().unwrap_or(p256_sig);
        HybridSignature {
            ml_dsa_44: BytesN::from_array(env, &ml_sig.as_slice().try_into().unwrap()),
            p256: BytesN::from_array(env, &p256_sig.to_bytes().into()),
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

#[test]
fn accepts_valid_hybrid_signature() {
    let device = TestDevice::new(7);
    let (env, account) = setup(&device);
    let payload = [0x42u8; 32];
    let sig = device.sign(&env, &payload);
    assert!(check_auth(&env, &account, &payload, &sig));
}

#[test]
fn rejects_signature_over_other_payload() {
    let device = TestDevice::new(7);
    let (env, account) = setup(&device);
    let sig = device.sign(&env, &[0x42u8; 32]);
    assert!(!check_auth(&env, &account, &[0x43u8; 32], &sig));
}

#[test]
fn rejects_when_ml_dsa_part_is_from_other_device() {
    let device = TestDevice::new(7);
    let attacker = TestDevice::new(9);
    let (env, account) = setup(&device);
    let payload = [0x42u8; 32];
    let mut sig = device.sign(&env, &payload);
    sig.ml_dsa_44 = attacker.sign(&env, &payload).ml_dsa_44;
    assert!(!check_auth(&env, &account, &payload, &sig));
}

#[test]
fn rejects_when_p256_part_is_from_other_device() {
    let device = TestDevice::new(7);
    let attacker = TestDevice::new(9);
    let (env, account) = setup(&device);
    let payload = [0x42u8; 32];
    let mut sig = device.sign(&env, &payload);
    sig.p256 = attacker.sign(&env, &payload).p256;
    assert!(!check_auth(&env, &account, &payload, &sig));
}

#[test]
fn rejects_ml_dsa_signature_without_context() {
    let device = TestDevice::new(7);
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
    let device = TestDevice::new(7);
    let (env, account) = setup(&device);
    let payload = [0x42u8; 32];
    let mut sig = device.sign(&env, &payload);
    // Flip s to n - s: still a valid ECDSA signature, but Soroban only
    // accepts the low-S form, so the device/host must normalize.
    let low = P256Signature::from_slice(&sig.p256.to_array()).unwrap();
    let (r, s) = low.split_scalars();
    let high = P256Signature::from_scalars(r, -*s).unwrap();
    sig.p256 = BytesN::from_array(&env, &high.to_bytes().into());
    assert!(!check_auth(&env, &account, &payload, &sig));
}

#[test]
fn constructor_rejects_compressed_p256_key() {
    let device = TestDevice::new(7);
    let env = Env::default();
    let mut signers = device.signers(&env);
    let mut raw = signers.p256.to_array();
    raw[0] = 0x02;
    signers.p256 = BytesN::from_array(&env, &raw);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        env.register(EgeKeyAccount, (signers,));
    }));
    assert!(result.is_err());
}

#[test]
fn rotate_replaces_signers_and_requires_self_auth() {
    let old = TestDevice::new(7);
    let new = TestDevice::new(11);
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
    let device = TestDevice::new(7);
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
