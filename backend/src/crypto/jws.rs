//! JWS signature verification and the OIDC helper primitives (#220 item 1).
//!
//! Verifies ID-token signatures (RS256, PS256, ES256, ES384, EdDSA) against
//! public keys from the IdP's JWKS, hashes `at_hash` input, and derives the
//! PKCE S256 challenge, all on AWS-LC (the module under `fips`). No
//! `openidconnect` types appear here; `api/oidc_jwk.rs` adapts them.
//!
//! There is no HMAC arm and no `none`: a key is an asymmetric public key, and
//! `verify` only accepts an algorithm that matches the key's type.

use super::{digest, ed25519, rsa as rsa_mod};
use aws_lc_rs::signature::{
    RsaPublicKeyComponents, UnparsedPublicKey, ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED,
    RSA_PKCS1_2048_8192_SHA256, RSA_PSS_2048_8192_SHA256,
};
use base64::Engine;

/// JWS algorithms this application accepts for ID tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwsAlg {
    Rs256,
    Ps256,
    Es256,
    Es384,
    EdDsa,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JwsError {
    /// The key material is malformed or outside the accepted size range.
    InvalidKey(&'static str),
    /// The algorithm cannot be used with this key type.
    AlgKeyMismatch,
    /// The signature does not verify.
    BadSignature,
}

impl std::fmt::Display for JwsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidKey(why) => write!(f, "invalid key: {why}"),
            Self::AlgKeyMismatch => f.write_str("algorithm does not match key type"),
            Self::BadSignature => f.write_str("bad signature"),
        }
    }
}

impl std::error::Error for JwsError {}

/// A validated public verification key.
#[derive(Debug, Clone)]
pub enum JwsVerifyKey {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    EcP256 { x: [u8; 32], y: [u8; 32] },
    EcP384 { x: [u8; 48], y: [u8; 48] },
    Ed25519([u8; 32]),
}

fn strip_leading_zeros(b: &[u8]) -> &[u8] {
    let i = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    &b[i..]
}

impl JwsVerifyKey {
    /// RSA key from big-endian `n` and `e`. Leading zeros are stripped; the
    /// modulus must be exactly 2048..=8192 bits.
    /// The exponent is only length-checked (1..=8 bytes); AWS-LC decides
    /// whether an unusual one (such as 3) verifies, and it does.
    pub fn rsa(n: &[u8], e: &[u8]) -> Result<Self, JwsError> {
        let n = strip_leading_zeros(n);
        let e = strip_leading_zeros(e);
        let first = *n.first().ok_or(JwsError::InvalidKey("empty RSA modulus"))?;
        let bits = n.len() * 8 - first.leading_zeros() as usize;
        if !(rsa_mod::MIN_RSA_BITS..=rsa_mod::MAX_RSA_BITS).contains(&bits) {
            return Err(JwsError::InvalidKey("RSA modulus size out of range"));
        }
        if e.is_empty() || e.len() > 8 {
            return Err(JwsError::InvalidKey("RSA exponent size out of range"));
        }
        Ok(Self::Rsa {
            n: n.to_vec(),
            e: e.to_vec(),
        })
    }

    /// P-256 key from the fixed-width affine coordinates (exactly 32 bytes each).
    pub fn ec_p256(x: &[u8], y: &[u8]) -> Result<Self, JwsError> {
        Ok(Self::EcP256 {
            x: x.try_into()
                .map_err(|_| JwsError::InvalidKey("P-256 x must be 32 bytes"))?,
            y: y.try_into()
                .map_err(|_| JwsError::InvalidKey("P-256 y must be 32 bytes"))?,
        })
    }

    /// P-384 key from the fixed-width affine coordinates (exactly 48 bytes each).
    pub fn ec_p384(x: &[u8], y: &[u8]) -> Result<Self, JwsError> {
        Ok(Self::EcP384 {
            x: x.try_into()
                .map_err(|_| JwsError::InvalidKey("P-384 x must be 48 bytes"))?,
            y: y.try_into()
                .map_err(|_| JwsError::InvalidKey("P-384 y must be 48 bytes"))?,
        })
    }

    /// Ed25519 key (exactly 32 bytes).
    pub fn ed25519(x: &[u8]) -> Result<Self, JwsError> {
        Ok(Self::Ed25519(x.try_into().map_err(|_| {
            JwsError::InvalidKey("Ed25519 key must be 32 bytes")
        })?))
    }

    /// Verify `sig` over `msg` (the JWS signing input) under `alg`.
    pub fn verify(&self, alg: JwsAlg, msg: &[u8], sig: &[u8]) -> Result<(), JwsError> {
        match (alg, self) {
            (JwsAlg::Rs256, Self::Rsa { n, e }) => {
                RsaPublicKeyComponents { n, e }.verify(&RSA_PKCS1_2048_8192_SHA256, msg, sig)
            }
            (JwsAlg::Ps256, Self::Rsa { n, e }) => {
                RsaPublicKeyComponents { n, e }.verify(&RSA_PSS_2048_8192_SHA256, msg, sig)
            }
            (JwsAlg::Es256, Self::EcP256 { x, y }) => {
                let mut pt = Vec::with_capacity(65);
                pt.push(0x04);
                pt.extend_from_slice(x);
                pt.extend_from_slice(y);
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, pt).verify(msg, sig)
            }
            (JwsAlg::Es384, Self::EcP384 { x, y }) => {
                let mut pt = Vec::with_capacity(97);
                pt.push(0x04);
                pt.extend_from_slice(x);
                pt.extend_from_slice(y);
                UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, pt).verify(msg, sig)
            }
            (JwsAlg::EdDsa, Self::Ed25519(k)) => {
                return ed25519::verify(k, msg, sig).map_err(|_| JwsError::BadSignature)
            }
            _ => return Err(JwsError::AlgKeyMismatch),
        }
        .map_err(|_| JwsError::BadSignature)
    }
}

/// Hash used for `at_hash` under `alg` (OIDC Core 3.1.3.6): SHA-256 for
/// RS256/PS256/ES256, SHA-384 for ES384, SHA-512 for Ed25519 EdDSA.
pub fn hash(alg: JwsAlg, data: &[u8]) -> Vec<u8> {
    match alg {
        JwsAlg::Rs256 | JwsAlg::Ps256 | JwsAlg::Es256 => digest::sha256(data).to_vec(),
        JwsAlg::Es384 => digest::sha384(data).to_vec(),
        JwsAlg::EdDsa => digest::sha512(data).to_vec(),
    }
}

/// PKCE S256 code challenge: base64url (no padding) of SHA-256 of the verifier.
pub fn pkce_s256_challenge(verifier: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest::sha256(verifier.as_bytes()))
}

/// Constant-time equality (length mismatch is not secret).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(a, b).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{
        EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING,
    };
    use rsa::{
        pkcs1v15, pss,
        sha2::Sha256,
        signature::{RandomizedSigner, SignatureEncoding, Signer},
        traits::PublicKeyParts,
        RsaPrivateKey,
    };

    const MSG: &[u8] = b"header.payload";

    fn rnd<const N: usize>() -> [u8; N] {
        let mut b = [0u8; N];
        crate::crypto::rand::fill(&mut b).unwrap();
        b
    }

    fn rsa_pair(bits: usize) -> (RsaPrivateKey, JwsVerifyKey) {
        let sk = RsaPrivateKey::new(&mut rsa::rand_core::OsRng, bits).unwrap();
        let pk = JwsVerifyKey::rsa(&sk.n().to_bytes_be(), &sk.e().to_bytes_be()).unwrap();
        (sk, pk)
    }

    fn rs256(sk: &RsaPrivateKey, m: &[u8]) -> Vec<u8> {
        pkcs1v15::SigningKey::<Sha256>::new(sk.clone())
            .sign(m)
            .to_vec()
    }

    fn ps256(sk: &RsaPrivateKey, m: &[u8]) -> Vec<u8> {
        pss::SigningKey::<Sha256>::new(sk.clone())
            .sign_with_rng(&mut rsa::rand_core::OsRng, m)
            .to_vec()
    }

    fn ec(
        alg: &'static aws_lc_rs::signature::EcdsaSigningAlgorithm,
        coord: usize,
    ) -> (EcdsaKeyPair, Vec<u8>, Vec<u8>) {
        let kp = EcdsaKeyPair::generate(alg).unwrap();
        let pt = kp.public_key().as_ref().to_vec();
        assert_eq!(pt[0], 4);
        let (x, y) = (pt[1..1 + coord].to_vec(), pt[1 + coord..].to_vec());
        (kp, x, y)
    }

    fn ec_sign(kp: &EcdsaKeyPair, m: &[u8]) -> Vec<u8> {
        kp.sign(&aws_lc_rs::rand::SystemRandom::new(), m)
            .unwrap()
            .as_ref()
            .to_vec()
    }

    /// The five negative cases that apply to every algorithm.
    fn negatives(key: &JwsVerifyKey, other: &JwsVerifyKey, alg: JwsAlg, sig: &[u8]) {
        assert_eq!(key.verify(alg, MSG, sig), Ok(()));
        assert_eq!(
            key.verify(alg, b"header.tampered", sig),
            Err(JwsError::BadSignature)
        );
        let mut bad = sig.to_vec();
        bad[sig.len() / 2] ^= 1;
        assert_eq!(key.verify(alg, MSG, &bad), Err(JwsError::BadSignature));
        assert_eq!(other.verify(alg, MSG, sig), Err(JwsError::BadSignature));
        assert_eq!(
            key.verify(alg, MSG, &sig[..sig.len() - 1]),
            Err(JwsError::BadSignature)
        );
        assert_eq!(key.verify(alg, MSG, &[]), Err(JwsError::BadSignature));
    }

    #[test]
    fn rs256_and_ps256() {
        let (sk, pk) = rsa_pair(2048);
        let (_, other) = rsa_pair(2048);
        negatives(&pk, &other, JwsAlg::Rs256, &rs256(&sk, MSG));
        negatives(&pk, &other, JwsAlg::Ps256, &ps256(&sk, MSG));
        // Padding schemes are not interchangeable.
        assert!(pk.verify(JwsAlg::Ps256, MSG, &rs256(&sk, MSG)).is_err());
        assert!(pk.verify(JwsAlg::Rs256, MSG, &ps256(&sk, MSG)).is_err());
    }

    #[test]
    fn es256_and_es384() {
        let (kp, x, y) = ec(&ECDSA_P256_SHA256_FIXED_SIGNING, 32);
        let (_, ox, oy) = ec(&ECDSA_P256_SHA256_FIXED_SIGNING, 32);
        let pk = JwsVerifyKey::ec_p256(&x, &y).unwrap();
        let other = JwsVerifyKey::ec_p256(&ox, &oy).unwrap();
        negatives(&pk, &other, JwsAlg::Es256, &ec_sign(&kp, MSG));

        let (kp, x, y) = ec(&ECDSA_P384_SHA384_FIXED_SIGNING, 48);
        let (_, ox, oy) = ec(&ECDSA_P384_SHA384_FIXED_SIGNING, 48);
        let pk = JwsVerifyKey::ec_p384(&x, &y).unwrap();
        let other = JwsVerifyKey::ec_p384(&ox, &oy).unwrap();
        negatives(&pk, &other, JwsAlg::Es384, &ec_sign(&kp, MSG));
    }

    #[test]
    fn eddsa_cross_checked_with_dalek() {
        let mut seed = [0u8; 32];
        crate::crypto::rand::fill(&mut seed).unwrap();
        let sk = ed25519::SigningKey::from_seed(&seed).unwrap();
        let dalek = ed25519_dalek::SigningKey::from_bytes(&seed);
        assert_eq!(sk.public_key(), dalek.verifying_key().to_bytes());
        let pk = JwsVerifyKey::ed25519(&sk.public_key()).unwrap();
        let mut os = [0u8; 32];
        crate::crypto::rand::fill(&mut os).unwrap();
        let other =
            JwsVerifyKey::ed25519(&ed25519::SigningKey::from_seed(&os).unwrap().public_key())
                .unwrap();
        negatives(&pk, &other, JwsAlg::EdDsa, &sk.sign(MSG));
        let dsig = ed25519_dalek::Signer::sign(&dalek, MSG).to_bytes();
        assert_eq!(pk.verify(JwsAlg::EdDsa, MSG, &dsig), Ok(()));
    }

    #[test]
    fn alg_key_mismatches() {
        let (sk, rsa_key) = rsa_pair(2048);
        let (kp, x, y) = ec(&ECDSA_P256_SHA256_FIXED_SIGNING, 32);
        let p256 = JwsVerifyKey::ec_p256(&x, &y).unwrap();
        let sig = ec_sign(&kp, MSG);
        // ES256 signature, ES384 claimed under a P-256 key.
        assert_eq!(
            p256.verify(JwsAlg::Es384, MSG, &sig),
            Err(JwsError::AlgKeyMismatch)
        );
        let (_, x4, y4) = ec(&ECDSA_P384_SHA384_FIXED_SIGNING, 48);
        let p384 = JwsVerifyKey::ec_p384(&x4, &y4).unwrap();
        assert_eq!(
            p384.verify(JwsAlg::Es256, MSG, &sig),
            Err(JwsError::AlgKeyMismatch)
        );
        assert_eq!(
            rsa_key.verify(JwsAlg::EdDsa, MSG, &rs256(&sk, MSG)),
            Err(JwsError::AlgKeyMismatch)
        );
        assert_eq!(
            p256.verify(JwsAlg::Rs256, MSG, &sig),
            Err(JwsError::AlgKeyMismatch)
        );
        let ed = JwsVerifyKey::ed25519(&rnd::<32>()).unwrap();
        assert_eq!(
            ed.verify(JwsAlg::Ps256, MSG, &sig),
            Err(JwsError::AlgKeyMismatch)
        );
    }

    #[test]
    fn key_validation() {
        let (sk1024, _) = {
            let sk = RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 1024).unwrap();
            (sk, ())
        };
        assert!(matches!(
            JwsVerifyKey::rsa(&sk1024.n().to_bytes_be(), &sk1024.e().to_bytes_be()),
            Err(JwsError::InvalidKey(_))
        ));
        // Leading zeros on n are stripped before the size check.
        let (sk, _) = rsa_pair(2048);
        let mut padded = vec![0u8, 0u8];
        padded.extend(sk.n().to_bytes_be());
        let k = JwsVerifyKey::rsa(&padded, &sk.e().to_bytes_be()).unwrap();
        assert!(k.verify(JwsAlg::Rs256, MSG, &rs256(&sk, MSG)).is_ok());
        // Unusual public exponent: e = 3 is a valid RSA key and AWS-LC
        // accepts it, so it is not rejected here (only the modulus size is
        // gated). Documented behaviour; if AWS-LC ever refuses it, this fails.
        let sk3 =
            RsaPrivateKey::new_with_exp(&mut rsa::rand_core::OsRng, 2048, &rsa::BigUint::from(3u8))
                .unwrap();
        let k3 = JwsVerifyKey::rsa(&sk3.n().to_bytes_be(), &sk3.e().to_bytes_be()).unwrap();
        assert_eq!(
            k3.verify(JwsAlg::Rs256, MSG, &rs256(&sk3, MSG)),
            Ok(()),
            "e = 3 is accepted"
        );
        // A zero-padded small modulus is still too small.
        let mut small = vec![0u8; 300];
        small.extend(sk1024.n().to_bytes_be());
        assert!(JwsVerifyKey::rsa(&small, &[1, 0, 1]).is_err());
        assert!(JwsVerifyKey::rsa(&[], &[1, 0, 1]).is_err());
        assert!(JwsVerifyKey::rsa(&sk.n().to_bytes_be(), &[]).is_err());

        assert!(JwsVerifyKey::ec_p256(&rnd::<31>(), &rnd::<32>()).is_err());
        assert!(JwsVerifyKey::ec_p256(&rnd::<32>(), &rnd::<33>()).is_err());
        assert!(JwsVerifyKey::ec_p384(&rnd::<32>(), &rnd::<48>()).is_err());
        assert!(JwsVerifyKey::ed25519(&rnd::<31>()).is_err());
        assert!(JwsVerifyKey::ed25519(&rnd::<33>()).is_err());

        // Right length, not on the curve: fails closed at verify.
        let off = JwsVerifyKey::ec_p256(&rnd::<32>(), &rnd::<32>()).unwrap();
        assert_eq!(
            off.verify(JwsAlg::Es256, MSG, &[0u8; 64]),
            Err(JwsError::BadSignature)
        );
    }

    #[test]
    fn hash_sizes_match_sha2() {
        use sha2::{Digest, Sha256 as S256, Sha384, Sha512};
        assert_eq!(hash(JwsAlg::Rs256, b"x"), S256::digest(b"x").to_vec());
        assert_eq!(hash(JwsAlg::Ps256, b"x"), S256::digest(b"x").to_vec());
        assert_eq!(hash(JwsAlg::Es256, b"x"), S256::digest(b"x").to_vec());
        assert_eq!(hash(JwsAlg::Es384, b"x"), Sha384::digest(b"x").to_vec());
        assert_eq!(hash(JwsAlg::EdDsa, b"x"), Sha512::digest(b"x").to_vec());
    }

    #[test]
    fn pkce_rfc7636_appendix_b() {
        assert_eq!(
            pkce_s256_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        use sha2::{Digest, Sha256 as S256};
        let v = crate::crypto::rand::url_token(32).unwrap();
        let v = v.as_str();
        assert_eq!(
            pkce_s256_challenge(v),
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(S256::digest(v))
        );
    }

    #[test]
    fn ct_eq_behaviour() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
        assert!(ct_eq(b"", b""));
    }
}
