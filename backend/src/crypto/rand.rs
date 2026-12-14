//! Random values from the AWS-LC DRBG (the module DRBG under `fips`). A
//! failure is an error; there is no fallback source.

use aws_lc_rs::rand::{SecureRandom, SystemRandom};

#[derive(Debug)]
pub struct RandError;

impl std::fmt::Display for RandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("random number generator failure")
    }
}

impl std::error::Error for RandError {}

pub fn fill(buf: &mut [u8]) -> Result<(), RandError> {
    SystemRandom::new().fill(buf).map_err(|_| RandError)
}

/// `n_bytes` of DRBG output as unpadded base64url (OAuth state, nonce, PKCE
/// verifier). 32 bytes gives a 43-character token.
pub fn url_token(n_bytes: usize) -> Result<String, RandError> {
    use base64::Engine;
    let mut b = vec![0u8; n_bytes];
    fill(&mut b)?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b))
}

/// Fallible v4 UUID (version and variant bits set by `uuid`).
pub fn try_uuid_v4() -> Result<uuid::Uuid, RandError> {
    let mut b = [0u8; 16];
    fill(&mut b)?;
    Ok(uuid::Builder::from_random_bytes(b).into_uuid())
}

/// v4 UUID from the module DRBG. A DRBG failure is unrecoverable (the process
/// cannot mint an unpredictable identifier), so this panics rather than fall
/// back to a weaker source; the router's `CatchPanicLayer` turns a panic in
/// a request into a 500.
pub fn uuid_v4() -> uuid::Uuid {
    match try_uuid_v4() {
        Ok(u) => u,
        Err(e) => panic!("{e}"),
    }
}

/// Test-only adapter so `rsa` (rand_core 0.10) can draw from `fill`.
#[cfg(test)]
pub(crate) struct TestRng;

#[cfg(test)]
impl rsa::rand_core::TryRng for TestRng {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        fill(dst).expect("rng");
        Ok(())
    }
}

#[cfg(test)]
impl rsa::rand_core::TryCryptoRng for TestRng {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rng_draws_differ_and_succeed() {
        use rsa::rand_core::TryRng;
        let mut r = TestRng;
        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        r.try_fill_bytes(&mut a).unwrap();
        r.try_fill_bytes(&mut b).unwrap();
        assert_ne!(a, b);
        assert!(r.try_next_u32().is_ok());
        assert_ne!(r.try_next_u64().unwrap(), r.try_next_u64().unwrap());
    }

    #[test]
    fn uuid_v4_has_version_and_variant() {
        let u = uuid_v4();
        assert_eq!(u.get_version_num(), 4);
        assert_eq!(u.get_variant(), uuid::Variant::RFC4122);
        assert_ne!(u, uuid_v4());
    }

    #[test]
    fn url_token_length_and_uniqueness() {
        let a = url_token(32).unwrap();
        assert_eq!(a.len(), 43);
        assert!(a
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'));
        assert_ne!(a, url_token(32).unwrap());
        assert_eq!(url_token(0).unwrap(), "");
    }

    #[test]
    fn fill_overwrites_the_buffer() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        fill(&mut a).unwrap();
        fill(&mut b).unwrap();
        assert_ne!(a, [0u8; 32]);
        assert_ne!(a, b);
    }
}
