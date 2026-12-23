//! The VaultSpec protocol primitives that Pass, Mail and Drive share (the web's `vsp.ts`): AES-256-GCM envelopes,
//! HKDF-SHA-256, X-Wing (ML-KEM-768 + X25519) and hybrid Ed25519 + ML-DSA-65 signatures.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Digest, Sha3_256, Shake256};

use crate::Error;

pub const VERSION: u8 = 1;
pub type Key = [u8; 32];

pub fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn unb64(text: &str) -> Result<Vec<u8>, Error> {
    URL_SAFE_NO_PAD.decode(text.trim_end_matches('=')).map_err(|_| Error::Encoding)
}

pub fn key_from(bytes: &[u8]) -> Result<Key, Error> {
    bytes.try_into().map_err(|_| Error::Decrypt)
}

pub fn random<const N: usize>(rng: &mut (impl RngCore + CryptoRng)) -> [u8; N] {
    let mut out = [0u8; N];
    rng.fill_bytes(&mut out);
    out
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// HKDF-SHA-256 with no salt; the label is the info string.
pub fn hkdf(ikm: &[u8], info: &str) -> Key {
    let mut out = [0u8; 32];
    hkdf::Hkdf::<Sha256>::new(None, ikm).expand(info.as_bytes(), &mut out).expect("32 bytes");
    out
}

// ─── Envelopes ───────────────────────────────────────────────────────────────

/// `{ v: 1, n, c }`: a base64url nonce and ciphertext with its tag.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub v: u8,
    pub n: String,
    pub c: String,
}

pub(crate) fn gcm_encrypt(key: &Key, nonce: &[u8; 12], data: &[u8], aad: &str) -> Vec<u8> {
    Aes256Gcm::new(key.into())
        .encrypt(Nonce::from_slice(nonce), Payload { msg: data, aad: aad.as_bytes() })
        .expect("AES-GCM encrypts any length we use")
}

pub(crate) fn gcm_decrypt(key: &Key, nonce: &[u8], data: &[u8], aad: &str) -> Result<Vec<u8>, Error> {
    if nonce.len() != 12 {
        return Err(Error::Decrypt);
    }
    Aes256Gcm::new(key.into())
        .decrypt(Nonce::from_slice(nonce), Payload { msg: data, aad: aad.as_bytes() })
        .map_err(|_| Error::Decrypt)
}

pub fn seal(rng: &mut (impl RngCore + CryptoRng), key: &Key, plaintext: &[u8], aad: &str) -> Envelope {
    let nonce: [u8; 12] = random(rng);
    Envelope { v: VERSION, n: b64(&nonce), c: b64(&gcm_encrypt(key, &nonce, plaintext, aad)) }
}

pub fn open(key: &Key, env: &Envelope, aad: &str) -> Result<Vec<u8>, Error> {
    if env.v != VERSION {
        return Err(Error::Version);
    }
    gcm_decrypt(key, &unb64(&env.n)?, &unb64(&env.c)?, aad)
}

pub fn open_key(key: &Key, env: &Envelope, aad: &str) -> Result<Key, Error> {
    key_from(&open(key, env, aad)?)
}

// ─── X-Wing ──────────────────────────────────────────────────────────────────

const XWING_LABEL: [u8; 6] = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];
pub const XWING_PUBLIC_LEN: usize = 1216;
pub const XWING_CIPHERTEXT_LEN: usize = 1120;

mod xwing {
    use ml_kem::kem::{Decapsulate, Encapsulate};
    use ml_kem::{EncodedSizeUser, KemCore, MlKem768, B32};

    use super::*;

    type Dk = <MlKem768 as KemCore>::DecapsulationKey;
    type Ek = <MlKem768 as KemCore>::EncapsulationKey;

    struct Expanded {
        dk: Dk,
        pk_m: Vec<u8>,
        sk_x: x25519_dalek::StaticSecret,
        pk_x: [u8; 32],
    }

    fn expand(seed: &[u8; 32]) -> Expanded {
        let mut e = [0u8; 96];
        let mut xof = Shake256::default();
        xof.update(seed);
        xof.finalize_xof().read(&mut e);
        let d = B32::try_from(&e[0..32]).unwrap();
        let z = B32::try_from(&e[32..64]).unwrap();
        let (dk, ek) = MlKem768::generate_deterministic(&d, &z);
        let sk_x = x25519_dalek::StaticSecret::from(<[u8; 32]>::try_from(&e[64..96]).unwrap());
        let pk_x = x25519_dalek::PublicKey::from(&sk_x).to_bytes();
        Expanded { dk, pk_m: ek.as_bytes().to_vec(), sk_x, pk_x }
    }

    fn combine(ss_m: &[u8], ss_x: &[u8], ct_x: &[u8], pk_x: &[u8]) -> [u8; 32] {
        let mut h = Sha3_256::new();
        Digest::update(&mut h, ss_m);
        Digest::update(&mut h, ss_x);
        Digest::update(&mut h, ct_x);
        Digest::update(&mut h, pk_x);
        Digest::update(&mut h, XWING_LABEL);
        h.finalize().into()
    }

    pub fn public_key(seed: &[u8; 32]) -> Vec<u8> {
        let x = expand(seed);
        [x.pk_m.as_slice(), &x.pk_x].concat()
    }

    pub fn encapsulate(rng: &mut (impl RngCore + CryptoRng), pk: &[u8]) -> Result<([u8; 32], Vec<u8>), Error> {
        if pk.len() != XWING_PUBLIC_LEN {
            return Err(Error::Encoding);
        }
        let ek = Ek::from_bytes(&pk[..1184].try_into().map_err(|_| Error::Encoding)?);
        let pk_x: [u8; 32] = pk[1184..].try_into().unwrap();
        let ek_x = x25519_dalek::StaticSecret::from(random::<32>(rng));
        let ct_x = x25519_dalek::PublicKey::from(&ek_x).to_bytes();
        let ss_x = ek_x.diffie_hellman(&x25519_dalek::PublicKey::from(pk_x));
        let (ct_m, ss_m) = ek.encapsulate(rng).map_err(|_| Error::Encoding)?;
        Ok((combine(&ss_m, ss_x.as_bytes(), &ct_x, &pk_x), [ct_m.as_slice(), &ct_x].concat()))
    }

    pub fn decapsulate(seed: &[u8; 32], ct: &[u8]) -> Result<[u8; 32], Error> {
        if ct.len() != XWING_CIPHERTEXT_LEN {
            return Err(Error::Encoding);
        }
        let x = expand(seed);
        let ct_m = ml_kem::Ciphertext::<MlKem768>::try_from(&ct[..1088]).map_err(|_| Error::Encoding)?;
        let ct_x: [u8; 32] = ct[1088..].try_into().unwrap();
        let ss_m = x.dk.decapsulate(&ct_m).map_err(|_| Error::Decrypt)?;
        let ss_x = x.sk_x.diffie_hellman(&x25519_dalek::PublicKey::from(ct_x));
        Ok(combine(&ss_m, ss_x.as_bytes(), &ct_x, &x.pk_x))
    }
}

pub use xwing::{decapsulate as xwing_decapsulate, encapsulate as xwing_encapsulate, public_key as xwing_public_key};

// ─── Address keys and signatures ─────────────────────────────────────────────

/// A person's address keys as seeds (Mail keeps them sealed under the Mail key).
#[derive(Clone)]
pub struct PrivateKeys {
    pub xwing: [u8; 32],
    pub ed25519: [u8; 32],
    pub mldsa65: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKeys {
    pub xwing: Vec<u8>,
    pub ed25519: [u8; 32],
    pub mldsa65: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeysJson {
    pub v: u8,
    pub xwing: String,
    pub ed25519: String,
    pub mldsa65: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    pub v: u8,
    pub ed25519: String,
    pub mldsa65: String,
}

fn ml_signing(seed: &[u8; 32]) -> ml_dsa::SigningKey<ml_dsa::MlDsa65> {
    let seed: ml_dsa::B32 = (*seed).into();
    ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&seed)
}

impl PrivateKeys {
    pub fn from_json(j: &KeysJson) -> Result<Self, Error> {
        if j.v != VERSION {
            return Err(Error::Version);
        }
        let k = |s: &str| key_from(&unb64(s)?);
        Ok(PrivateKeys { xwing: k(&j.xwing)?, ed25519: k(&j.ed25519)?, mldsa65: k(&j.mldsa65)? })
    }

    pub fn to_json(&self) -> KeysJson {
        KeysJson { v: VERSION, xwing: b64(&self.xwing), ed25519: b64(&self.ed25519), mldsa65: b64(&self.mldsa65) }
    }

    pub fn public(&self) -> PublicKeys {
        use ml_dsa::signature::Keypair;
        PublicKeys {
            xwing: xwing_public_key(&self.xwing),
            ed25519: ed25519_dalek::SigningKey::from_bytes(&self.ed25519).verifying_key().to_bytes(),
            mldsa65: ml_signing(&self.mldsa65).verifying_key().encode().to_vec(),
        }
    }

    /// Ed25519 plus deterministic ML-DSA-65 with an empty context; both must verify.
    pub fn sign(&self, message: &[u8]) -> Signature {
        use ml_dsa::signature::Signer;
        let ed = ed25519_dalek::Signer::sign(&ed25519_dalek::SigningKey::from_bytes(&self.ed25519), message);
        let ml = ml_signing(&self.mldsa65).sign(message);
        Signature { v: VERSION, ed25519: b64(&ed.to_bytes()), mldsa65: b64(&ml.encode()) }
    }
}

impl PublicKeys {
    pub fn from_json(j: &KeysJson) -> Result<Self, Error> {
        if j.v != VERSION {
            return Err(Error::Version);
        }
        Ok(PublicKeys { xwing: unb64(&j.xwing)?, ed25519: key_from(&unb64(&j.ed25519)?)?, mldsa65: unb64(&j.mldsa65)? })
    }

    pub fn to_json(&self) -> KeysJson {
        KeysJson { v: VERSION, xwing: b64(&self.xwing), ed25519: b64(&self.ed25519), mldsa65: b64(&self.mldsa65) }
    }

    pub fn verify(&self, message: &[u8], sig: &Signature) -> bool {
        self.verify_inner(message, sig).is_some()
    }

    fn verify_inner(&self, message: &[u8], sig: &Signature) -> Option<()> {
        use ml_dsa::signature::Verifier;
        if sig.v != VERSION {
            return None;
        }
        let ed_key = ed25519_dalek::VerifyingKey::from_bytes(&self.ed25519).ok()?;
        let ed_sig: [u8; 64] = unb64(&sig.ed25519).ok()?.try_into().ok()?;
        ed_key.verify_strict(message, &ed25519_dalek::Signature::from_bytes(&ed_sig)).ok()?;
        let ml_key = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa65>::try_from(self.mldsa65.as_slice()).ok()?;
        let ml_key = ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(&ml_key);
        let ml_sig = unb64(&sig.mldsa65).ok()?;
        let ml_sig = ml_dsa::EncodedSignature::<ml_dsa::MlDsa65>::try_from(ml_sig.as_slice()).ok()?;
        let ml_sig = ml_dsa::Signature::<ml_dsa::MlDsa65>::decode(&ml_sig)?;
        ml_key.verify(message, &ml_sig).ok()
    }
}
