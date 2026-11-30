//! Application-level cryptography (#65).
//!
//! The only module (besides the `fips.rs` probe) that names `aws_lc_rs`. Every
//! Ed25519 and ML-DSA-87 sign/verify, HMAC-SHA-256, SHA-2 digest, SAML RSA PKCS#1 v1.5
//! verification, OIDC ID-token signature verification (`jws`) and
//! security-relevant random value (including OAuth state, nonce and PKCE) in this crate goes through
//! here, so a `--no-default-features --features fips` binary runs them inside the AWS-LC FIPS module.
//! Without `fips` the same code runs on the non-FIPS `aws-lc-sys` and makes no
//! FIPS claim.

pub mod digest;
pub mod ed25519;
pub mod hmac;
pub mod jws;
pub mod mldsa;
pub mod rand;
pub mod rsa;
pub mod tls;

/// True when the primitives *this application calls directly* (Ed25519,
/// ML-DSA-87, HMAC, SHA-2, SAML RSA verify, OIDC ID-token verify, RNG) run inside the AWS-LC FIPS module, i.e. the
/// binary was built with `--no-default-features --features fips`. It does not cover crypto done by
/// dependencies: Postgres SCRAM (sqlx); see [`crate::fips::OUTSIDE_MODULE`].
pub const fn app_primitives_in_module() -> bool {
    cfg!(feature = "fips")
}
