//! OIDC JWK type whose signature verification and hashing run on
//! `crate::crypto::jws` (AWS-LC, the FIPS module under `fips`) instead of
//! openidconnect's built-in RustCrypto (#220 item 1).
//!
//! `OidcJwk` replaces `CoreJsonWebKey` as the verifier's key type. The
//! signing-algorithm type stays `CoreJwsSigningAlgorithm`, so the token
//! response and ID-token types are unchanged. openidconnect still parses the
//! JOSE header, rejects `none` and JWE, applies the algorithm allow-list,
//! selects the key by `kid` and checks the claims; only `verify_signature` and
//! `hash_bytes` are ours. Fail closed: there is no HMAC arm, and every
//! algorithm outside the accepted set is `UnsupportedAlg`.
//!
//! Crypto-agility limit: the algorithm type is `CoreJwsSigningAlgorithm`, a
//! closed set of classical JOSE algorithms. A future JOSE ML-DSA signature
//! (an `AKP` key type) would need a custom algorithm type, and with it
//! replacing the token-response and ID-token aliases that name this one.

use crate::crypto::jws::{self, JwsAlg, JwsVerifyKey};
use base64::Engine;
use openidconnect::core::{
    CoreAuthDisplay, CoreAuthPrompt, CoreClaimName, CoreClaimType, CoreClientAuthMethod,
    CoreGenderClaim, CoreGrantType, CoreIdTokenClaims, CoreJsonCurveType, CoreJsonWebKeyType,
    CoreJsonWebKeyUse, CoreJweContentEncryptionAlgorithm, CoreJweKeyManagementAlgorithm,
    CoreJwsSigningAlgorithm, CoreResponseMode, CoreResponseType, CoreRevocableToken,
    CoreRevocationErrorResponse, CoreSubjectIdentifierType, CoreTokenIntrospectionResponse,
    CoreTokenResponse,
};
use openidconnect::{
    ClientId, EmptyAdditionalClaims, EmptyAdditionalProviderMetadata, JsonWebKey,
    JsonWebKeyAlgorithm, JsonWebKeyId, JsonWebKeySet, JwsSigningAlgorithm,
    SignatureVerificationError,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Algorithms accepted for ID tokens, before intersecting with the IdP's list.
pub const ACCEPTED_ALGS: [CoreJwsSigningAlgorithm; 5] = [
    CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
    CoreJwsSigningAlgorithm::RsaSsaPssSha256,
    CoreJwsSigningAlgorithm::EcdsaP256Sha256,
    CoreJwsSigningAlgorithm::EcdsaP384Sha384,
    CoreJwsSigningAlgorithm::EdDsa,
];

/// Map an openidconnect algorithm to ours; `None` for everything not accepted
/// (HS*, RS384/512, PS384/512, ES512, none).
pub fn to_jws_alg(alg: &CoreJwsSigningAlgorithm) -> Option<JwsAlg> {
    match alg {
        CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256 => Some(JwsAlg::Rs256),
        CoreJwsSigningAlgorithm::RsaSsaPssSha256 => Some(JwsAlg::Ps256),
        CoreJwsSigningAlgorithm::EcdsaP256Sha256 => Some(JwsAlg::Es256),
        CoreJwsSigningAlgorithm::EcdsaP384Sha384 => Some(JwsAlg::Es384),
        CoreJwsSigningAlgorithm::EdDsa => Some(JwsAlg::EdDsa),
        _ => None,
    }
}

/// Algorithms to allow: the accepted set intersected with what the IdP
/// advertises. An IdP that advertises nothing is treated as RS256 only (the
/// OIDC Discovery default). Empty intersection is an error.
pub fn negotiate_algs(
    idp_supported: &[CoreJwsSigningAlgorithm],
) -> Result<Vec<CoreJwsSigningAlgorithm>, String> {
    let rs256_only = [CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256];
    let supported = if idp_supported.is_empty() {
        &rs256_only[..]
    } else {
        idp_supported
    };
    let out: Vec<_> = ACCEPTED_ALGS
        .iter()
        .filter(|a| supported.contains(a))
        .cloned()
        .collect();
    if out.is_empty() {
        return Err(
            "the IdP's id_token_signing_alg_values_supported has no algorithm this \
             application accepts (RS256, PS256, ES256, ES384, EdDSA)"
                .into(),
        );
    }
    Ok(out)
}

/// `alg` member of a JWK as far as verification cares.
#[derive(Debug, Clone, PartialEq, Eq)]
enum KeyAlg {
    Unspecified,
    Sig(CoreJwsSigningAlgorithm),
    /// Present but not a JWS algorithm we understand (JWE, `none`, unknown).
    Unsupported,
}

fn b64() -> base64::engine::GeneralPurpose {
    // Accept unpadded (RFC 7515) and tolerate padding and trailing bits, as
    // openidconnect's own JWK parsing does.
    base64::engine::GeneralPurpose::new(
        &base64::alphabet::URL_SAFE,
        base64::engine::GeneralPurposeConfig::new()
            .with_encode_padding(false)
            .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent)
            .with_decode_allow_trailing_bits(true),
    )
}

/// A member that is missing, not a string or not base64url becomes `None`; the
/// key then fails at verify time rather than being dropped from the set. The
/// bad key therefore still counts when selecting by `kid`: one that shares a
/// `kid` with a good key makes the token `AmbiguousKeyId`. That fails closed
/// and matches upstream's `VecSkipError` handling of unusable keys.
fn lenient_bytes<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
    let v = serde_json::Value::deserialize(d)?;
    Ok(v.as_str().and_then(|s| b64().decode(s).ok()))
}

fn lenient_crv<'de, D: Deserializer<'de>>(d: D) -> Result<Option<CoreJsonCurveType>, D::Error> {
    let v = serde_json::Value::deserialize(d)?;
    Ok(serde_json::from_value(v).ok())
}

fn ser_bytes<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
    match v {
        Some(b) => s.serialize_str(&b64().encode(b)),
        None => s.serialize_none(),
    }
}

#[derive(Deserialize)]
struct RawJwk {
    kty: CoreJsonWebKeyType,
    #[serde(rename = "use")]
    use_: Option<CoreJsonWebKeyUse>,
    kid: Option<JsonWebKeyId>,
    alg: Option<String>,
    #[serde(default, deserialize_with = "lenient_bytes")]
    n: Option<Vec<u8>>,
    #[serde(default, deserialize_with = "lenient_bytes")]
    e: Option<Vec<u8>>,
    #[serde(default, deserialize_with = "lenient_crv")]
    crv: Option<CoreJsonCurveType>,
    #[serde(default, deserialize_with = "lenient_bytes")]
    x: Option<Vec<u8>>,
    #[serde(default, deserialize_with = "lenient_bytes")]
    y: Option<Vec<u8>>,
    // `d` (private) and `k` (symmetric) are deliberately not read.
}

impl From<RawJwk> for OidcJwk {
    fn from(r: RawJwk) -> Self {
        let parsed_alg = match &r.alg {
            None => KeyAlg::Unspecified,
            Some(s) => serde_json::from_value::<CoreJwsSigningAlgorithm>(
                serde_json::Value::String(s.clone()),
            )
            .ok()
            .filter(|a| *a != CoreJwsSigningAlgorithm::None)
            .map_or(KeyAlg::Unsupported, KeyAlg::Sig),
        };
        Self {
            kty: r.kty,
            use_: r.use_,
            kid: r.kid,
            alg: r.alg,
            parsed_alg,
            n: r.n,
            e: r.e,
            crv: r.crv,
            x: r.x,
            y: r.y,
        }
    }
}

/// Public key from a JWKS. Never holds private or symmetric key material.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(from = "RawJwk")]
pub struct OidcJwk {
    kty: CoreJsonWebKeyType,
    #[serde(rename = "use", skip_serializing_if = "Option::is_none")]
    use_: Option<CoreJsonWebKeyUse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kid: Option<JsonWebKeyId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    alg: Option<String>,
    #[serde(skip)]
    parsed_alg: KeyAlg,
    #[serde(serialize_with = "ser_bytes", skip_serializing_if = "Option::is_none")]
    n: Option<Vec<u8>>,
    #[serde(serialize_with = "ser_bytes", skip_serializing_if = "Option::is_none")]
    e: Option<Vec<u8>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    crv: Option<CoreJsonCurveType>,
    #[serde(serialize_with = "ser_bytes", skip_serializing_if = "Option::is_none")]
    x: Option<Vec<u8>>,
    #[serde(serialize_with = "ser_bytes", skip_serializing_if = "Option::is_none")]
    y: Option<Vec<u8>>,
}

impl OidcJwk {
    /// Build the verification key for `alg`, from `kty`/`crv` and the key
    /// parameters. Errors become `InvalidKey`.
    fn verify_key(&self) -> Result<JwsVerifyKey, SignatureVerificationError> {
        let bad = |e: jws::JwsError| SignatureVerificationError::InvalidKey(e.to_string());
        let missing = |what: &str| {
            SignatureVerificationError::InvalidKey(format!("JWK member `{what}` is missing"))
        };
        match (&self.kty, &self.crv) {
            (CoreJsonWebKeyType::RSA, _) => {
                let n = self.n.as_deref().ok_or_else(|| missing("n"))?;
                let e = self.e.as_deref().ok_or_else(|| missing("e"))?;
                JwsVerifyKey::rsa(n, e).map_err(bad)
            }
            (CoreJsonWebKeyType::EllipticCurve, Some(CoreJsonCurveType::P256)) => {
                let x = self.x.as_deref().ok_or_else(|| missing("x"))?;
                let y = self.y.as_deref().ok_or_else(|| missing("y"))?;
                JwsVerifyKey::ec_p256(x, y).map_err(bad)
            }
            (CoreJsonWebKeyType::EllipticCurve, Some(CoreJsonCurveType::P384)) => {
                let x = self.x.as_deref().ok_or_else(|| missing("x"))?;
                let y = self.y.as_deref().ok_or_else(|| missing("y"))?;
                JwsVerifyKey::ec_p384(x, y).map_err(bad)
            }
            (CoreJsonWebKeyType::OctetKeyPair, Some(CoreJsonCurveType::Ed25519)) => {
                let x = self.x.as_deref().ok_or_else(|| missing("x"))?;
                JwsVerifyKey::ed25519(x).map_err(bad)
            }
            _ => Err(SignatureVerificationError::InvalidKey(
                "unsupported key type or curve".into(),
            )),
        }
    }

    /// The compatibility checks openidconnect applies to its own key type
    /// (that helper is crate-private): `use`, key type vs algorithm, JWK `alg`.
    fn check_compatibility(&self, alg: &CoreJwsSigningAlgorithm) -> Result<(), String> {
        use openidconnect::JsonWebKeyUse;
        if let Some(u) = &self.use_ {
            if !u.allows_signature() {
                return Err("key usage not permitted for digital signatures".into());
            }
        }
        if alg.key_type().as_ref() != Some(&self.kty) {
            return Err("key type does not match signature algorithm".into());
        }
        match &self.parsed_alg {
            KeyAlg::Unspecified => Ok(()),
            KeyAlg::Unsupported => Err("key algorithm is not a signing algorithm".into()),
            KeyAlg::Sig(a) if a == alg => Ok(()),
            KeyAlg::Sig(_) => Err("incompatible key algorithm".into()),
        }
    }
}

impl JsonWebKey for OidcJwk {
    type KeyUse = CoreJsonWebKeyUse;
    type SigningAlgorithm = CoreJwsSigningAlgorithm;

    fn key_id(&self) -> Option<&JsonWebKeyId> {
        self.kid.as_ref()
    }

    fn key_type(&self) -> &CoreJsonWebKeyType {
        &self.kty
    }

    fn key_use(&self) -> Option<&CoreJsonWebKeyUse> {
        self.use_.as_ref()
    }

    fn signing_alg(&self) -> JsonWebKeyAlgorithm<&CoreJwsSigningAlgorithm> {
        match &self.parsed_alg {
            KeyAlg::Unspecified => JsonWebKeyAlgorithm::Unspecified,
            KeyAlg::Sig(a) => JsonWebKeyAlgorithm::Algorithm(a),
            KeyAlg::Unsupported => JsonWebKeyAlgorithm::Unsupported,
        }
    }

    /// Only called for HS* tokens, which the verifier is built to refuse. The
    /// key carries no material, so it can never verify anything.
    fn new_symmetric(_key: Vec<u8>) -> Self {
        Self {
            kty: CoreJsonWebKeyType::Symmetric,
            use_: None,
            kid: None,
            alg: None,
            parsed_alg: KeyAlg::Unspecified,
            n: None,
            e: None,
            crv: None,
            x: None,
            y: None,
        }
    }

    fn verify_signature(
        &self,
        signature_alg: &CoreJwsSigningAlgorithm,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), SignatureVerificationError> {
        self.check_compatibility(signature_alg)
            .map_err(SignatureVerificationError::InvalidKey)?;
        let alg = to_jws_alg(signature_alg).ok_or_else(|| {
            SignatureVerificationError::UnsupportedAlg(
                serde_json::to_value(signature_alg)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_else(|| "unknown".into()),
            )
        })?;
        self.verify_key()?
            .verify(alg, message, signature)
            .map_err(|_| SignatureVerificationError::CryptoError("bad signature".into()))
    }

    fn hash_bytes(&self, bytes: &[u8], alg: &CoreJwsSigningAlgorithm) -> Result<Vec<u8>, String> {
        self.check_compatibility(alg)?;
        let a = to_jws_alg(alg).ok_or_else(|| "unsupported signature algorithm".to_string())?;
        Ok(jws::hash(a, bytes))
    }
}

pub type OidcJwks = JsonWebKeySet<OidcJwk>;

pub type OidcProviderMetadata = openidconnect::ProviderMetadata<
    EmptyAdditionalProviderMetadata,
    CoreAuthDisplay,
    CoreClientAuthMethod,
    CoreClaimName,
    CoreClaimType,
    CoreGrantType,
    CoreJweContentEncryptionAlgorithm,
    CoreJweKeyManagementAlgorithm,
    OidcJwk,
    CoreResponseMode,
    CoreResponseType,
    CoreSubjectIdentifierType,
>;

pub type OidcIdTokenVerifier<'a> = openidconnect::IdTokenVerifier<'a, OidcJwk>;

/// Discovered + configured OIDC client (`CoreClient` with `OidcJwk` keys).
pub type OidcClient = openidconnect::Client<
    EmptyAdditionalClaims,
    CoreAuthDisplay,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    OidcJwk,
    CoreAuthPrompt,
    openidconnect::StandardErrorResponse<openidconnect::core::CoreErrorResponseType>,
    CoreTokenResponse,
    CoreTokenIntrospectionResponse,
    CoreRevocableToken,
    CoreRevocationErrorResponse,
    openidconnect::EndpointSet,      // HasAuthUrl
    openidconnect::EndpointNotSet,   // HasDeviceAuthUrl
    openidconnect::EndpointNotSet,   // HasIntrospectionUrl
    openidconnect::EndpointNotSet,   // HasRevocationUrl
    openidconnect::EndpointMaybeSet, // HasTokenUrl
    openidconnect::EndpointMaybeSet, // HasUserInfoUrl
>;

/// OIDC Core 3.1.3.6 and 3.1.3.7 step 5 for claims the verifier does not
/// check: `at_hash`, when present, must match the access token, and `azp`,
/// when present, must be this client. Err is a log-safe reason that starts with
/// `azp` or `at_hash`, which the caller maps to a distinct audit reason.
/// An `at_hash` with an empty access token is denied (never matched against the
/// hash of nothing).
pub fn check_at_hash_and_azp(
    claims: &CoreIdTokenClaims,
    alg: &CoreJwsSigningAlgorithm,
    access_token: &str,
    client_id: &ClientId,
) -> Result<(), &'static str> {
    if let Some(azp) = claims.authorized_party() {
        if !jws::ct_eq(azp.as_bytes(), client_id.as_bytes()) {
            return Err("azp does not match client id");
        }
    }
    if let Some(at_hash) = claims.access_token_hash() {
        if access_token.is_empty() {
            return Err("at_hash present but no access token");
        }
        let a = to_jws_alg(alg).ok_or("at_hash with an unsupported algorithm")?;
        let full = jws::hash(a, access_token.as_bytes());
        let expected = b64().encode(&full[..full.len() / 2]);
        if !jws::ct_eq(at_hash.as_bytes(), expected.as_bytes()) {
            return Err("at_hash mismatch");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::ed25519::SigningKey as EdKey;
    use aws_lc_rs::signature::{
        EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING,
    };
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64U;
    use chrono::Utc;
    use openidconnect::core::CoreIdToken;
    use openidconnect::{IssuerUrl, Nonce};
    use rsa::{
        pkcs1v15, pss,
        sha2::Sha256,
        signature::{RandomizedSigner, SignatureEncoding, Signer},
        traits::PublicKeyParts,
        RsaPrivateKey,
    };
    use serde_json::{json, Value};

    const ISS: &str = "https://idp.test/realms/x";
    const CID: &str = "cid";

    /// Per-call random value; no literal stands in for a nonce or secret.
    fn fresh_nonce() -> String {
        crate::crypto::rand::url_token(16).unwrap()
    }

    /// One signing key of any supported type, with its JWK.
    enum TestSigner {
        Rsa(Box<RsaPrivateKey>),
        Ec(EcdsaKeyPair),
        Ed(EdKey),
    }

    struct TestKey {
        signer: TestSigner,
        jwk: Value,
    }

    fn rsa_key(kid: Option<&str>, bits: usize) -> TestKey {
        let sk = RsaPrivateKey::new(&mut rsa::rand_core::OsRng, bits).unwrap();
        let mut jwk = json!({"kty": "RSA", "use": "sig",
            "n": B64U.encode(sk.n().to_bytes_be()), "e": B64U.encode(sk.e().to_bytes_be())});
        if let Some(k) = kid {
            jwk["kid"] = k.into();
        }
        TestKey {
            signer: TestSigner::Rsa(Box::new(sk)),
            jwk,
        }
    }

    fn ec_key(kid: &str, p384: bool) -> TestKey {
        let (alg, crv, n) = if p384 {
            (&ECDSA_P384_SHA384_FIXED_SIGNING, "P-384", 48)
        } else {
            (&ECDSA_P256_SHA256_FIXED_SIGNING, "P-256", 32)
        };
        let kp = EcdsaKeyPair::generate(alg).unwrap();
        let pt = kp.public_key().as_ref().to_vec();
        let jwk = json!({"kty": "EC", "crv": crv, "kid": kid,
            "x": B64U.encode(&pt[1..1 + n]), "y": B64U.encode(&pt[1 + n..])});
        TestKey {
            signer: TestSigner::Ec(kp),
            jwk,
        }
    }

    fn ed_key(kid: &str) -> TestKey {
        let mut seed = [0u8; 32];
        crate::crypto::rand::fill(&mut seed).unwrap();
        let k = EdKey::from_seed(&seed).unwrap();
        let jwk = json!({"kty": "OKP", "crv": "Ed25519", "kid": kid,
            "x": B64U.encode(k.public_key())});
        TestKey {
            signer: TestSigner::Ed(k),
            jwk,
        }
    }

    impl TestKey {
        /// Sign under the *claimed* header alg (RS256 or PS256 for RSA keys).
        fn sign(&self, alg: &str, input: &[u8]) -> Vec<u8> {
            match &self.signer {
                TestSigner::Rsa(sk) if alg == "PS256" => {
                    pss::SigningKey::<Sha256>::new((**sk).clone())
                        .sign_with_rng(&mut rsa::rand_core::OsRng, input)
                        .to_vec()
                }
                TestSigner::Rsa(sk) => pkcs1v15::SigningKey::<Sha256>::new((**sk).clone())
                    .sign(input)
                    .to_vec(),
                TestSigner::Ec(kp) => kp
                    .sign(&aws_lc_rs::rand::SystemRandom::new(), input)
                    .unwrap()
                    .as_ref()
                    .to_vec(),
                TestSigner::Ed(k) => k.sign(input).to_vec(),
            }
        }
    }

    fn jwks(keys: &[&Value]) -> OidcJwks {
        serde_json::from_value(json!({ "keys": keys })).unwrap()
    }

    fn claims_json(nonce: &str) -> Value {
        let now = Utc::now().timestamp();
        json!({"iss": ISS, "sub": "s", "aud": CID, "exp": now + 600, "iat": now, "nonce": nonce})
    }

    fn token(
        alg: &str,
        kid: Option<&str>,
        claims: &Value,
        sign: impl Fn(&[u8]) -> Vec<u8>,
    ) -> CoreIdToken {
        let mut h = json!({"alg": alg, "typ": "JWT"});
        if let Some(k) = kid {
            h["kid"] = k.into();
        }
        let input = format!(
            "{}.{}",
            B64U.encode(h.to_string()),
            B64U.encode(claims.to_string())
        );
        let jws = format!("{input}.{}", B64U.encode(sign(input.as_bytes())));
        serde_json::from_value(Value::String(jws)).unwrap()
    }

    fn verifier(set: OidcJwks, algs: Vec<CoreJwsSigningAlgorithm>) -> OidcIdTokenVerifier<'static> {
        OidcIdTokenVerifier::new_public_client(
            ClientId::new(CID.into()),
            IssuerUrl::new(ISS.into()).unwrap(),
            set,
        )
        .set_allowed_algs(algs)
    }

    fn all_algs() -> Vec<CoreJwsSigningAlgorithm> {
        ACCEPTED_ALGS.to_vec()
    }

    fn check(
        t: &CoreIdToken,
        v: &OidcIdTokenVerifier,
        nonce: &str,
    ) -> Result<(), openidconnect::ClaimsVerificationError> {
        let n = nonce.to_string();
        t.claims(v, move |c: Option<&Nonce>| match c {
            Some(c) if c.secret() == &n => Ok(()),
            _ => Err("nonce".to_string()),
        })
        .map(|_| ())
    }

    fn sig_err(
        r: Result<(), openidconnect::ClaimsVerificationError>,
    ) -> SignatureVerificationError {
        match r {
            Err(openidconnect::ClaimsVerificationError::SignatureVerification(e)) => e,
            other => panic!("expected a signature error, got {other:?}"),
        }
    }

    #[test]
    fn every_accepted_alg_verifies() {
        let n = fresh_nonce();
        let cases: Vec<(&str, TestKey)> = vec![
            ("RS256", rsa_key(Some("k"), 2048)),
            ("PS256", rsa_key(Some("k"), 2048)),
            ("ES256", ec_key("k", false)),
            ("ES384", ec_key("k", true)),
            ("EdDSA", ed_key("k")),
        ];
        for (alg, k) in cases {
            let t = token(alg, Some("k"), &claims_json(&n), |m| k.sign(alg, m));
            let v = verifier(jwks(&[&k.jwk]), all_algs());
            assert!(check(&t, &v, &n).is_ok(), "{alg}");
            assert!(check(&t, &v, &fresh_nonce()).is_err(), "{alg} wrong nonce");
            // Tampered payload.
            let mut parts: Vec<String> = t
                .to_string()
                .trim_matches('"')
                .split('.')
                .map(String::from)
                .collect();
            let mut c = claims_json(&n);
            c["sub"] = "someone-else".into();
            parts[1] = B64U.encode(c.to_string());
            let forged: CoreIdToken =
                serde_json::from_value(Value::String(parts.join("."))).unwrap();
            assert!(check(&forged, &v, &n).is_err(), "{alg} tampered");
        }
    }

    #[test]
    fn none_and_hmac_are_refused() {
        let n = fresh_nonce();
        let k = rsa_key(Some("k"), 2048);
        let v = verifier(jwks(&[&k.jwk]), all_algs());
        let none = token("none", None, &claims_json(&n), |_| vec![]);
        assert!(check(&none, &v, &n).is_err());
        // HS256 keyed with the client secret (the classic confusion attack):
        // the public-client verifier refuses symmetric algorithms outright,
        // even when HS256 is on the allow-list.
        let secret = crate::crypto::rand::url_token(16).unwrap();
        let hs = token("HS256", Some("k"), &claims_json(&n), |m| {
            crate::crypto::hmac::hmac_sha256(secret.as_bytes(), m).to_vec()
        });
        let mut with_hs = all_algs();
        with_hs.push(CoreJwsSigningAlgorithm::HmacSha256);
        let v = verifier(jwks(&[&k.jwk]), with_hs);
        assert!(matches!(
            sig_err(check(&hs, &v, &n)),
            SignatureVerificationError::DisallowedAlg(_)
        ));
        // HS256 "signed" with the RSA modulus bytes as the key.
        let rk = match &k.signer {
            TestSigner::Rsa(sk) => sk.n().to_bytes_be(),
            _ => unreachable!(),
        };
        let hs = token("HS256", Some("k"), &claims_json(&n), |m| {
            crate::crypto::hmac::hmac_sha256(&rk, m).to_vec()
        });
        assert!(check(&hs, &v, &n).is_err());
    }

    #[test]
    fn algs_outside_the_allow_list_or_set_are_refused() {
        let n = fresh_nonce();
        let k = rsa_key(Some("k"), 2048);
        let t = token("RS256", Some("k"), &claims_json(&n), |m| k.sign("RS256", m));
        // Allow-list without RS256.
        let v = verifier(jwks(&[&k.jwk]), vec![CoreJwsSigningAlgorithm::EdDsa]);
        assert!(matches!(
            sig_err(check(&t, &v, &n)),
            SignatureVerificationError::DisallowedAlg(_)
        ));
        // RS384 even when allowed: not an accepted algorithm.
        let t = token("RS384", Some("k"), &claims_json(&n), |m| k.sign("RS256", m));
        let v = verifier(
            jwks(&[&k.jwk]),
            vec![CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha384],
        );
        assert!(matches!(
            sig_err(check(&t, &v, &n)),
            SignatureVerificationError::UnsupportedAlg(_)
        ));
    }

    #[test]
    fn key_selection_rules() {
        let n = fresh_nonce();
        let k = rsa_key(Some("k"), 2048);
        let t = |kid: Option<&str>| token("RS256", kid, &claims_json(&n), |m| k.sign("RS256", m));
        let v = verifier(jwks(&[&k.jwk]), all_algs());
        // Wrong kid.
        assert!(matches!(
            sig_err(check(&t(Some("nope")), &v, &n)),
            SignatureVerificationError::NoMatchingKey
        ));
        // No kid with exactly one key is accepted.
        assert!(check(&t(None), &v, &n).is_ok());
        // No kid with two eligible keys is ambiguous.
        let other = rsa_key(Some("k2"), 2048);
        let v = verifier(jwks(&[&k.jwk, &other.jwk]), all_algs());
        assert!(matches!(
            sig_err(check(&t(None), &v, &n)),
            SignatureVerificationError::AmbiguousKeyId(_)
        ));
        assert!(check(&t(Some("k")), &v, &n).is_ok());
        // Duplicate kid: ambiguous too.
        let mut dup = other.jwk.clone();
        dup["kid"] = "k".into();
        let v = verifier(jwks(&[&k.jwk, &dup]), all_algs());
        assert!(matches!(
            sig_err(check(&t(Some("k")), &v, &n)),
            SignatureVerificationError::AmbiguousKeyId(_)
        ));
    }

    #[test]
    fn key_must_suit_the_token() {
        let n = fresh_nonce();
        // RS256 header against an EC key.
        let ec = ec_key("k", false);
        let rsa = rsa_key(Some("k"), 2048);
        let t = token("RS256", Some("k"), &claims_json(&n), |m| {
            rsa.sign("RS256", m)
        });
        let v = verifier(jwks(&[&ec.jwk]), all_algs());
        assert!(matches!(
            sig_err(check(&t, &v, &n)),
            SignatureVerificationError::NoMatchingKey
        ));
        // Key's own `alg` disagrees with the header.
        let mut j = rsa.jwk.clone();
        j["alg"] = "PS256".into();
        let v = verifier(jwks(&[&j]), all_algs());
        assert!(matches!(
            sig_err(check(&t, &v, &n)),
            SignatureVerificationError::NoMatchingKey
        ));
        // `use: enc`.
        let mut j = rsa.jwk.clone();
        j["use"] = "enc".into();
        let v = verifier(jwks(&[&j]), all_algs());
        assert!(check(&t, &v, &n).is_err());
        // A key whose `alg` is not a JWS algorithm.
        let mut j = rsa.jwk.clone();
        j["alg"] = "RSA-OAEP".into();
        let v = verifier(jwks(&[&j]), all_algs());
        assert!(check(&t, &v, &n).is_err());
        // Undersized RSA key stays in the set and fails closed at verify.
        let small = rsa_key(Some("k"), 1024);
        let t = token("RS256", Some("k"), &claims_json(&n), |m| {
            small.sign("RS256", m)
        });
        let v = verifier(jwks(&[&small.jwk]), all_algs());
        assert!(matches!(
            sig_err(check(&t, &v, &n)),
            SignatureVerificationError::InvalidKey(_)
        ));
        // Key material that does not decode leaves the key unusable, not the set.
        let mut j = rsa.jwk.clone();
        j["n"] = "***".into();
        let v = verifier(jwks(&[&j]), all_algs());
        assert!(matches!(
            sig_err(check(&t, &v, &n)),
            SignatureVerificationError::InvalidKey(_)
        ));
    }

    #[test]
    fn claims_checks_still_apply() {
        let n = fresh_nonce();
        let k = rsa_key(Some("k"), 2048);
        let sign = |c: &Value| token("RS256", Some("k"), c, |m| k.sign("RS256", m));
        let v = verifier(jwks(&[&k.jwk]), all_algs());
        let now = Utc::now().timestamp();
        let mut c = claims_json(&n);
        c["exp"] = (now - 10).into();
        assert!(check(&sign(&c), &v, &n).is_err(), "expired");
        let mut c = claims_json(&n);
        c["iss"] = "https://evil.test".into();
        assert!(check(&sign(&c), &v, &n).is_err(), "iss");
        let mut c = claims_json(&n);
        c["aud"] = "someone-else".into();
        assert!(check(&sign(&c), &v, &n).is_err(), "aud");
        let mut c = claims_json(&n);
        c["aud"] = json!([CID, "untrusted"]);
        assert!(check(&sign(&c), &v, &n).is_err(), "extra audience");
        let mut c = claims_json(&n);
        c.as_object_mut().unwrap().remove("nonce");
        assert!(check(&sign(&c), &v, &n).is_err(), "missing nonce");
        assert!(check(&sign(&claims_json(&n)), &v, &fresh_nonce()).is_err());
    }

    fn claims_of(c: &Value, k: &TestKey, alg: &str) -> (CoreIdToken, OidcIdTokenVerifier<'static>) {
        let t = token(alg, Some("k"), c, |m| k.sign(alg, m));
        (t, verifier(jwks(&[&k.jwk]), all_algs()))
    }

    #[test]
    fn at_hash_and_azp() {
        let n = fresh_nonce();
        let at = fresh_nonce();
        let at = at.as_str();
        let cid = ClientId::new(CID.into());
        let rs = CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256;
        let half = |h: Vec<u8>| B64U.encode(&h[..h.len() / 2]);
        let k = rsa_key(Some("k"), 2048);
        let run = |c: Value, alg: &CoreJwsSigningAlgorithm| {
            let (t, v) = claims_of(&c, &k, "RS256");
            let claims = t.claims(&v, |_: Option<&Nonce>| Ok(())).unwrap().clone();
            check_at_hash_and_azp(&claims, alg, at, &cid)
        };
        // Absent: nothing to check.
        assert_eq!(run(claims_json(&n), &rs), Ok(()));
        // Present and right / wrong.
        let mut c = claims_json(&n);
        c["at_hash"] = half(jws::hash(JwsAlg::Rs256, at.as_bytes())).into();
        assert_eq!(run(c.clone(), &rs), Ok(()));
        c["at_hash"] = half(jws::hash(JwsAlg::Rs256, fresh_nonce().as_bytes())).into();
        assert_eq!(run(c.clone(), &rs), Err("at_hash mismatch"));
        // Full-width hash is not the left half.
        c["at_hash"] = B64U.encode(jws::hash(JwsAlg::Rs256, at.as_bytes())).into();
        assert_eq!(run(c, &rs), Err("at_hash mismatch"));
        // azp.
        let mut c = claims_json(&n);
        c["azp"] = CID.into();
        assert_eq!(run(c, &rs), Ok(()));
        let mut c = claims_json(&n);
        c["azp"] = "other-client".into();
        assert_eq!(run(c, &rs), Err("azp does not match client id"));
        // at_hash present but no access token: denied.
        let mut c = claims_json(&n);
        c["at_hash"] = half(jws::hash(JwsAlg::Rs256, b"")).into();
        let (t, v) = claims_of(&c, &k, "RS256");
        let claims = t.claims(&v, |_: Option<&Nonce>| Ok(())).unwrap().clone();
        assert_eq!(
            check_at_hash_and_azp(&claims, &rs, "", &cid),
            Err("at_hash present but no access token")
        );
        // SHA-384 / SHA-512 variants.
        for (alg, a) in [
            (CoreJwsSigningAlgorithm::EcdsaP384Sha384, JwsAlg::Es384),
            (CoreJwsSigningAlgorithm::EdDsa, JwsAlg::EdDsa),
        ] {
            let mut c = claims_json(&n);
            c["at_hash"] = half(jws::hash(a, at.as_bytes())).into();
            assert_eq!(run(c, &alg), Ok(()));
        }
    }

    #[test]
    fn negotiation() {
        use CoreJwsSigningAlgorithm::*;
        assert_eq!(
            negotiate_algs(&[RsaSsaPkcs1V15Sha256]).unwrap(),
            vec![RsaSsaPkcs1V15Sha256]
        );
        // Order follows ACCEPTED_ALGS; unaccepted entries drop out.
        assert_eq!(
            negotiate_algs(&[EdDsa, HmacSha256, EcdsaP256Sha256, RsaSsaPkcs1V15Sha512]).unwrap(),
            vec![EcdsaP256Sha256, EdDsa]
        );
        // Omitted field: RS256 only.
        assert_eq!(negotiate_algs(&[]).unwrap(), vec![RsaSsaPkcs1V15Sha256]);
        // Nothing usable: startup error.
        assert!(negotiate_algs(&[HmacSha256, RsaSsaPkcs1V15Sha384, None]).is_err());
    }

    #[test]
    fn jwk_parsing_ignores_private_and_symmetric_members() {
        let j: OidcJwk = serde_json::from_value(json!({
            "kty": "oct", "k": B64U.encode(fresh_nonce()), "d": B64U.encode(fresh_nonce()), "kid": "x"}))
        .unwrap();
        let out = serde_json::to_value(&j).unwrap();
        assert!(out.get("k").is_none() && out.get("d").is_none());
        // new_symmetric carries no material and cannot verify.
        let s = OidcJwk::new_symmetric(fresh_nonce().into_bytes());
        assert!(s
            .verify_signature(&CoreJwsSigningAlgorithm::HmacSha256, b"m", b"s")
            .is_err());
        // Unknown kty: skipped from the set like any unparseable key.
        let set: OidcJwks = serde_json::from_value(json!({"keys": [{"kty": "???"}]})).unwrap();
        assert!(set.keys().is_empty());
    }
}
