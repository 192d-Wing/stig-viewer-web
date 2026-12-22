//! TLS crypto provider for outbound connections (#215).
//!
//! reqwest (webhooks, OIDC, DISA sync) and lettre (SMTP STARTTLS) both use
//! rustls' process-wide default `CryptoProvider`. This module builds that
//! provider on aws-lc-rs (the AWS-LC FIPS module in a `fips` build) and
//! installs it once at startup, so every outbound TLS connection runs on the
//! same library as the rest of `src/crypto`.
//!
//! Key exchange offers, strongest first: the `SecP384r1MLKEM1024` hybrid, the
//! `X25519MLKEM768` hybrid, pure `ML-KEM-1024` (the CNSA 2.0 KEM), `X25519`
//! (non-FIPS builds only), then P-384 and P-256 for peers without a
//! post-quantum group. In a `fips` build the three ML-KEM groups are pending
//! validation and each is offered only when its own token is listed in
//! `STIG_FIPS_PENDING_ALGS` ([`crate::fips::FipsPolicy`]). TLS 1.2 stays
//! enabled for legacy peers.
//!
//! rustls' `fips()` reports `SecP384r1MLKEM1024` from its P-384 half only, so
//! the FIPS self-check says nothing about ML-KEM-1024 there: the token is the
//! only gate.
//!
//! rustls 0.23.49 does not class `SecP384r1MLKEM1024` as post-quantum
//! (rustls#3525). When it is offered, the first ClientHello carries its key
//! share and, if offered, the `X25519MLKEM768` one (about 3.1 KB together)
//! and no classical share, so a classical-only server needs a retry.
//!
//! The PostgreSQL connection is the exception: sqlx builds its own provider
//! from rustls' `aws_lc_rs::default_provider()` (sqlx-core `tls_rustls.rs`),
//! not the group list above. In a `fips` build that provider is FIPS-filtered
//! and [`install`] checks it ([`db_provider`]), but `STIG_FIPS_PENDING_ALGS`
//! does not apply to it. It does not offer `SecP384r1MLKEM1024`: that group is
//! not in `default_provider()` and sqlx has no hook to supply a provider (#233).
//!
//! Outbound TLS only: inbound TLS is terminated by a reverse proxy.

use std::sync::Arc;

use anyhow::{bail, Result};
use rustls::crypto::aws_lc_rs::{self as lc, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};

use crate::fips::{self, FipsPolicy, PendingAlg};

type Group = &'static dyn SupportedKxGroup;

/// Which post-quantum key-exchange groups the client offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PqOffer {
    pub hybrid_secp384r1_mlkem1024: bool,
    pub hybrid_x25519_mlkem768: bool,
    pub mlkem1024: bool,
}

impl PqOffer {
    /// Follows the pending-algorithm policy: everything is offered unless a
    /// FIPS build is enforcing and the algorithm is not opted in.
    pub fn for_policy(policy: &FipsPolicy) -> Self {
        Self {
            hybrid_secp384r1_mlkem1024: policy.permits(PendingAlg::SecP384r1MlKem1024),
            hybrid_x25519_mlkem768: policy.permits(PendingAlg::X25519MlKem768),
            mlkem1024: policy.permits(PendingAlg::MlKem1024),
        }
    }
}

/// Key-exchange groups in preference order for `pq`.
pub fn kx_groups(pq: PqOffer) -> Vec<Group> {
    let mut v: Vec<Group> = Vec::new();
    if pq.hybrid_secp384r1_mlkem1024 {
        v.push(kx_group::SECP384R1MLKEM1024);
    }
    if pq.hybrid_x25519_mlkem768 {
        v.push(kx_group::X25519MLKEM768);
    }
    if pq.mlkem1024 {
        v.push(kx_group::MLKEM1024);
    }
    if !fips::compiled() {
        v.push(kx_group::X25519);
    }
    v.push(kx_group::SECP384R1);
    v.push(kx_group::SECP256R1);
    v
}

/// The application's TLS provider: AWS-LC with the group list above.
pub fn provider(pq: PqOffer) -> CryptoProvider {
    CryptoProvider {
        kx_groups: kx_groups(pq),
        ..lc::default_provider()
    }
}

/// The provider sqlx uses for the database connection. Must mirror sqlx-core
/// 0.8.6 `src/net/tls/tls_rustls.rs:99` (`aws_lc_rs::default_provider()`).
/// That provider has no `SecP384r1MLKEM1024`, so the database link does not
/// offer it.
pub fn db_provider() -> CryptoProvider {
    lc::default_provider()
}

/// Names of the key-exchange groups the database link offers when it uses TLS,
/// in order (recorded in the `system.fips_policy` audit event).
pub(crate) fn db_group_names() -> Vec<String> {
    group_names(&db_provider())
}

fn group_names(p: &CryptoProvider) -> Vec<String> {
    p.kx_groups
        .iter()
        .map(|g| format!("{:?}", g.name()))
        .collect()
}

/// Names of the key-exchange groups offered under `policy`, in order (recorded
/// in the `system.fips_policy` audit event).
pub fn offered_group_names(policy: &FipsPolicy) -> Vec<String> {
    group_names(&provider(PqOffer::for_policy(policy)))
}

/// FIPS self-check: a client configuration built on `provider` must report
/// `fips()`. This does not gate `SecP384r1MLKEM1024`, whose `fips()` covers
/// only P-384; [`PqOffer`] does.
fn check_client_fips(provider: &CryptoProvider) -> Result<()> {
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider.clone()))
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow::anyhow!("TLS protocol versions: {e}"))?
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    if !cfg.fips() {
        bail!("refusing to start: the TLS client configuration is not FIPS-approved");
    }
    Ok(())
}

/// An already-installed provider is fine only if it offers the same groups.
fn reconcile_existing(wanted: &CryptoProvider, existing: &CryptoProvider) -> Result<()> {
    if group_names(existing) != group_names(wanted) {
        bail!("a different rustls CryptoProvider is already installed");
    }
    Ok(())
}

/// Install the process-wide provider for `policy`. In a `fips` build, refuses
/// unless a client configuration built on it reports `fips()`. `main` calls
/// this at startup and is authoritative; [`ensure_installed`] is only a
/// fallback for code that runs without `main` (tests).
pub fn install(policy: &FipsPolicy) -> Result<()> {
    let provider = provider(PqOffer::for_policy(policy));
    if fips::compiled() {
        check_client_fips(&provider)?;
        check_client_fips(&db_provider())?;
    }
    let groups = group_names(&provider);
    if let Err(existing) = provider.clone().install_default() {
        reconcile_existing(&provider, &existing)?;
    }
    tracing::info!(
        kx_groups = ?groups,
        db_kx_groups = ?group_names(&db_provider()),
        "outbound TLS key-exchange groups"
    );
    Ok(())
}

/// Idempotent install for code paths that can run without `main` (tests, or
/// a client built before startup finished). Does nothing once a provider is
/// installed (`main`'s [`install`] is authoritative); otherwise installs the
/// one `STIG_FIPS_PENDING_ALGS` selects. A failure is fatal: carrying on
/// without a provider would panic later inside reqwest or lettre anyway.
pub fn ensure_installed() {
    if CryptoProvider::get_default().is_some() {
        return;
    }
    let raw = std::env::var(fips::PENDING_ALGS_ENV).ok();
    let policy = FipsPolicy::from_vars(fips::compiled(), raw.as_deref()).unwrap_or_else(|e| {
        tracing::warn!("{e:#}; offering no pending algorithms");
        FipsPolicy::from_vars(fips::compiled(), None)
            .unwrap_or_else(|e| panic!("TLS crypto provider policy: {e:#}"))
    });
    if let Err(e) = install(&policy) {
        panic!("installing the TLS crypto provider failed: {e:#}");
    }
}

/// `reqwest::Client::builder()` on the application's TLS provider. Use this
/// instead of `reqwest::Client::new()`, which panics without a provider.
pub fn http_client_builder() -> reqwest::ClientBuilder {
    ensure_installed();
    reqwest::Client::builder()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::HandshakeKind;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::time::Duration;

    const ALL: PqOffer = PqOffer {
        hybrid_secp384r1_mlkem1024: true,
        hybrid_x25519_mlkem768: true,
        mlkem1024: true,
    };
    const NONE: PqOffer = PqOffer {
        hybrid_secp384r1_mlkem1024: false,
        hybrid_x25519_mlkem768: false,
        mlkem1024: false,
    };

    /// What `X25519MLKEM768,ML-KEM-1024` opts in.
    const LEGACY: PqOffer = PqOffer {
        hybrid_secp384r1_mlkem1024: false,
        ..ALL
    };
    const NEW_ONLY: PqOffer = PqOffer {
        hybrid_secp384r1_mlkem1024: true,
        ..NONE
    };
    const ONLY_1024: PqOffer = PqOffer {
        mlkem1024: true,
        ..NONE
    };
    /// Failure message for assertions that depend on the rustls 0.23.49
    /// key-share behaviour.
    const RECHECK: &str = "rustls no longer behaves as pinned, most likely because it now \
        includes the fix rustls#3525: re-check the first-flight share lists and the handshake \
        kinds in these tests, and the text in README.md, docs/deployment.md and the \
        crypto/tls.rs module doc";

    fn names(pq: PqOffer) -> Vec<String> {
        kx_groups(pq)
            .iter()
            .map(|g| format!("{:?}", g.name()))
            .collect()
    }

    #[test]
    fn group_order_follows_the_offer() {
        let tail = if fips::compiled() {
            vec!["secp384r1", "secp256r1"]
        } else {
            vec!["X25519", "secp384r1", "secp256r1"]
        };
        let with_tail = |head: &[&'static str]| [head, &tail].concat();
        assert_eq!(
            names(ALL),
            with_tail(&["secp384r1MLKEM1024", "X25519MLKEM768", "MLKEM1024"])
        );
        assert_eq!(names(NONE), tail);
        assert_eq!(names(LEGACY), with_tail(&["X25519MLKEM768", "MLKEM1024"]));
        assert_eq!(names(NEW_ONLY), with_tail(&["secp384r1MLKEM1024"]));
        assert_eq!(names(ONLY_1024), with_tail(&["MLKEM1024"]));
    }

    #[test]
    fn x25519_only_outside_fips_builds() {
        assert_eq!(names(ALL).iter().any(|n| n == "X25519"), !fips::compiled());
    }

    #[test]
    fn provider_fips_flag_matches_the_build() {
        assert_eq!(provider(NONE).fips(), fips::compiled());
        if fips::compiled() {
            assert!(provider(ALL).fips());
        }
    }

    #[test]
    fn offer_follows_the_pending_list() {
        let off = FipsPolicy::from_vars(true, None).unwrap();
        assert_eq!(PqOffer::for_policy(&off), NONE);
        let on = FipsPolicy::from_vars(true, Some("SecP384r1MLKEM1024,X25519MLKEM768,ML-KEM-1024"))
            .unwrap();
        assert_eq!(PqOffer::for_policy(&on), ALL);
        // A list from before the new token does not start offering its group.
        let legacy = FipsPolicy::from_vars(true, Some("X25519MLKEM768,ML-KEM-1024")).unwrap();
        assert_eq!(PqOffer::for_policy(&legacy), LEGACY);
        let new = FipsPolicy::from_vars(true, Some("SecP384r1MLKEM1024")).unwrap();
        assert_eq!(PqOffer::for_policy(&new), NEW_ONLY);
        let kem = FipsPolicy::from_vars(true, Some("ML-KEM-1024")).unwrap();
        assert_eq!(PqOffer::for_policy(&kem), ONLY_1024);
        let hybrid = FipsPolicy::from_vars(true, Some("X25519MLKEM768")).unwrap();
        assert!(PqOffer::for_policy(&hybrid).hybrid_x25519_mlkem768);
        assert!(!PqOffer::for_policy(&hybrid).mlkem1024);
        // Not enforced (non-FIPS build): everything is offered.
        let open = FipsPolicy::from_vars(false, None).unwrap();
        assert_eq!(PqOffer::for_policy(&open), ALL);
    }

    #[test]
    fn db_provider_fips_flag_matches_the_build() {
        assert_eq!(db_provider().fips(), fips::compiled());
        assert_eq!(check_client_fips(&db_provider()).is_ok(), fips::compiled());
        if fips::compiled() {
            assert!(db_provider().cipher_suites.iter().all(|s| s.fips()));
        }
    }

    /// `db_provider()` mirrors sqlx-core's provider choice; a new sqlx-core can
    /// change it silently, so a changed lock entry must be reviewed.
    #[test]
    fn db_provider_mirrors_the_locked_sqlx_core() {
        let lock = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.lock"))
            .expect("read Cargo.lock");
        let ok = lock
            .split("[[package]]")
            .any(|p| p.contains("name = \"sqlx-core\"") && p.contains("version = \"0.8.6\""));
        assert!(
            ok,
            "sqlx-core is no longer 0.8.6: re-check its tls_rustls.rs provider selection, \
             then update db_provider() and db_provider_groups_are_pinned"
        );
    }

    #[test]
    fn db_provider_groups_are_pinned() {
        let expect: &[&str] = if fips::compiled() {
            &["X25519MLKEM768", "secp384r1", "secp256r1"]
        } else {
            &["X25519MLKEM768", "secp384r1", "X25519", "secp256r1"]
        };
        assert_eq!(group_names(&db_provider()), expect);
    }

    #[test]
    fn ensure_installed_is_idempotent() {
        ensure_installed();
        ensure_installed();
        assert!(CryptoProvider::get_default().is_some());
    }

    #[test]
    fn fips_self_check_accepts_only_fips_providers() {
        // The build's own provider passes exactly in a fips build.
        assert_eq!(check_client_fips(&provider(NONE)).is_ok(), fips::compiled());
        // X25519 is not approved, so a provider offering it is refused.
        let mut p = provider(NONE);
        p.kx_groups.insert(0, kx_group::X25519);
        let e = check_client_fips(&p).unwrap_err().to_string();
        assert!(e.contains("not FIPS-approved"), "{e}");
    }

    #[test]
    fn a_different_installed_provider_is_refused() {
        reconcile_existing(&provider(NONE), &provider(NONE)).unwrap();
        let e = reconcile_existing(&provider(NONE), &provider(ALL))
            .unwrap_err()
            .to_string();
        assert!(e.contains("already installed"), "{e}");
    }

    #[test]
    fn offered_group_names_follow_the_policy() {
        let offered =
            |list| offered_group_names(&FipsPolicy::from_vars(true, list).unwrap()).join(",");
        let tail = if fips::compiled() {
            "secp384r1,secp256r1"
        } else {
            "X25519,secp384r1,secp256r1"
        };
        assert_eq!(offered(None), tail);
        assert_eq!(
            offered(Some("X25519MLKEM768,ML-KEM-1024")),
            format!("X25519MLKEM768,MLKEM1024,{tail}")
        );
        assert_eq!(
            offered(Some("SecP384r1MLKEM1024,X25519MLKEM768,ML-KEM-1024")),
            format!("secp384r1MLKEM1024,X25519MLKEM768,MLKEM1024,{tail}")
        );
    }

    #[test]
    fn install_self_check_accepts_the_build_provider() {
        // Use the same env-derived policy as `ensure_installed`: the provider
        // is process-wide, so installing a different group list here would
        // race the negotiation tests (and fail when STIG_FIPS_PENDING_ALGS
        // opts the ML-KEM groups in). Already installed with the same list
        // by another test is fine.
        install(&current_policy()).unwrap();
    }

    /// Runtime-generated self-signed cert for `localhost`.
    fn test_cert() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        (
            CertificateDer::from(ck.cert.der().to_vec()),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der())),
        )
    }

    fn server_config(
        groups: Vec<Group>,
        cert: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
    ) -> Arc<rustls::ServerConfig> {
        let p = CryptoProvider {
            kx_groups: groups,
            ..lc::default_provider()
        };
        Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(p))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap(),
        )
    }

    type Negotiated = Result<(Option<String>, Option<HandshakeKind>), String>;

    /// Serve one connection; `serve` runs the application protocol over TLS.
    fn spawn_tls_server(
        cfg: Arc<rustls::ServerConfig>,
        pre_tls: impl FnOnce(&mut TcpStream) + Send + 'static,
        app: impl FnOnce(&mut dyn ReadWrite) + Send + 'static,
    ) -> (SocketAddr, std::thread::JoinHandle<Negotiated>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let h = std::thread::spawn(move || {
            let (mut tcp, _) = l.accept().map_err(|e| e.to_string())?;
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
            pre_tls(&mut tcp);
            let mut conn = rustls::ServerConnection::new(cfg).map_err(|e| e.to_string())?;
            let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
            // Drives the handshake; an incompatible peer fails here.
            tls.flush().map_err(|e| format!("handshake: {e}"))?;
            while tls.conn.is_handshaking() {
                tls.conn
                    .complete_io(tls.sock)
                    .map_err(|e| format!("handshake: {e}"))?;
            }
            app(&mut tls);
            tls.conn.send_close_notify();
            let _ = tls.conn.complete_io(tls.sock);
            let g = conn
                .negotiated_key_exchange_group()
                .map(|g| format!("{:?}", g.name()));
            Ok((g, conn.handshake_kind()))
        });
        (addr, h)
    }

    trait ReadWrite: Read + Write {}
    impl<T: Read + Write> ReadWrite for T {}

    fn http_app(s: &mut dyn ReadWrite) {
        let mut buf = [0u8; 2048];
        let _ = s.read(&mut buf);
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok");
    }

    /// Client result (status or error) and the server's view.
    async fn https_get(server_groups: Vec<Group>) -> (Result<u16, String>, Negotiated) {
        let (cert, key) = test_cert();
        let cfg = server_config(server_groups, cert.clone(), key);
        let (addr, h) = spawn_tls_server(cfg, |_| {}, http_app);
        let client = http_client_builder()
            .add_root_certificate(reqwest::Certificate::from_der(&cert).unwrap())
            .resolve("localhost", addr)
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();
        let r = client
            .get(format!("https://localhost:{}/", addr.port()))
            .send()
            .await
            .map(|r| r.status().as_u16())
            .map_err(|e| format!("{e:?}"));
        let server = tokio::task::spawn_blocking(move || h.join().unwrap())
            .await
            .unwrap();
        (r, server)
    }

    #[tokio::test]
    async fn hybrid_only_server_negotiates_the_hybrid_when_offered() {
        let (client, server) = https_get(vec![kx_group::X25519MLKEM768]).await;
        if PqOffer::for_policy(&current_policy()).hybrid_x25519_mlkem768 {
            assert_eq!(client, Ok(200));
            let (g, kind) = server.unwrap();
            assert_eq!(g.as_deref(), Some("X25519MLKEM768"));
            assert_eq!(kind, Some(HandshakeKind::Full), "{RECHECK}");
        } else {
            // FIPS build without the opt-in: no hybrid in the ClientHello.
            assert!(client.is_err());
            assert!(server.is_err());
        }
    }

    fn current_policy() -> FipsPolicy {
        let raw = std::env::var(fips::PENDING_ALGS_ENV).ok();
        FipsPolicy::from_vars(fips::compiled(), raw.as_deref())
            .unwrap_or_else(|_| FipsPolicy::from_vars(fips::compiled(), None).unwrap())
    }

    #[tokio::test]
    async fn mlkem1024_only_server_needs_a_retry_but_works_when_offered() {
        let (client, server) = https_get(vec![kx_group::MLKEM1024]).await;
        if PqOffer::for_policy(&current_policy()).mlkem1024 {
            assert_eq!(client, Ok(200));
            let (g, kind) = server.unwrap();
            assert_eq!(g.as_deref(), Some("MLKEM1024"));
            assert_eq!(kind, Some(HandshakeKind::FullWithHelloRetryRequest));
        } else {
            assert!(client.is_err());
        }
    }

    #[tokio::test]
    async fn p384_only_server_works() {
        let (client, server) = https_get(vec![kx_group::SECP384R1]).await;
        assert_eq!(client, Ok(200));
        let (g, kind) = server.unwrap();
        assert_eq!(g.as_deref(), Some("secp384r1"));
        // A FIPS build sends a P-384 share up front unless the new group is
        // offered (rustls#3525); non-FIPS builds never send a P-384 share first.
        let offer = PqOffer::for_policy(&current_policy());
        let expected = if fips::compiled() && !offer.hybrid_secp384r1_mlkem1024 {
            HandshakeKind::Full
        } else {
            HandshakeKind::FullWithHelloRetryRequest
        };
        assert_eq!(kind, Some(expected), "{RECHECK}");
    }

    #[tokio::test]
    async fn x25519_only_server_works_outside_fips_and_fails_in_fips() {
        let (client, server) = https_get(vec![kx_group::X25519]).await;
        if fips::compiled() {
            assert!(client.is_err());
            assert!(server.unwrap_err().contains("NoKxGroupsInCommon"));
        } else {
            assert_eq!(client, Ok(200));
            let (g, kind) = server.unwrap();
            assert_eq!(g.as_deref(), Some("X25519"));
            assert_eq!(
                kind,
                Some(HandshakeKind::FullWithHelloRetryRequest),
                "{RECHECK}"
            );
        }
    }

    #[tokio::test]
    async fn secp384r1mlkem1024_only_server_negotiates_it_when_offered() {
        let (client, server) = https_get(vec![kx_group::SECP384R1MLKEM1024]).await;
        if PqOffer::for_policy(&current_policy()).hybrid_secp384r1_mlkem1024 {
            assert_eq!(client, Ok(200));
            let (g, kind) = server.unwrap();
            assert_eq!(g.as_deref(), Some("secp384r1MLKEM1024"));
            assert_eq!(kind, Some(HandshakeKind::Full), "{RECHECK}");
        } else {
            assert!(client.is_err());
            assert!(server.unwrap_err().contains("NoKxGroupsInCommon"));
        }
    }

    #[tokio::test]
    async fn server_with_both_hybrids_gets_the_clients_preference() {
        let (client, server) =
            https_get(vec![kx_group::X25519MLKEM768, kx_group::SECP384R1MLKEM1024]).await;
        let offer = PqOffer::for_policy(&current_policy());
        let expected = if offer.hybrid_secp384r1_mlkem1024 {
            "secp384r1MLKEM1024"
        } else if offer.hybrid_x25519_mlkem768 {
            "X25519MLKEM768"
        } else {
            assert!(client.is_err());
            assert!(server.is_err());
            return;
        };
        assert_eq!(client, Ok(200));
        assert_eq!(server.unwrap().0.as_deref(), Some(expected));
    }

    /// `(group id, key length)` of each key share in the ClientHello that
    /// starts `wire`.
    fn key_shares(wire: &[u8]) -> Vec<(u16, usize)> {
        let be = |b: &[u8], o: usize| u16::from_be_bytes([b[o], b[o + 1]]);
        // Join the handshake fragments of the records.
        let (mut hello, mut o) = (Vec::new(), 0);
        while o < wire.len() {
            let len = usize::from(be(wire, o + 3));
            hello.extend_from_slice(&wire[o + 5..o + 5 + len]);
            o += 5 + len;
        }
        // Handshake header, legacy version, random.
        let mut o = 4 + 2 + 32;
        o += 1 + usize::from(hello[o]); // session id
        o += 2 + usize::from(be(&hello, o)); // cipher suites
        o += 1 + usize::from(hello[o]); // compression methods
        let end = o + 2 + usize::from(be(&hello, o));
        o += 2;
        let mut shares = Vec::new();
        while o < end {
            let (ext, len) = (be(&hello, o), usize::from(be(&hello, o + 2)));
            if ext == 51 {
                let mut p = o + 6;
                while p < o + 4 + len {
                    let key_len = usize::from(be(&hello, p + 2));
                    shares.push((be(&hello, p), key_len));
                    p += 4 + key_len;
                }
            }
            o += 4 + len;
        }
        shares
    }

    /// One in-memory handshake between explicit providers, so every offer is
    /// tested whatever `STIG_FIPS_PENDING_ALGS` says. Returns the client's
    /// first-flight key shares and the outcome.
    fn handshake(
        client: CryptoProvider,
        server_groups: Vec<Group>,
    ) -> (Vec<(u16, usize)>, Negotiated) {
        let (cert, key) = test_cert();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(client))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut c =
            rustls::ClientConnection::new(Arc::new(cfg), "localhost".try_into().unwrap()).unwrap();
        let mut s = rustls::ServerConnection::new(server_config(server_groups, cert, key)).unwrap();
        let mut shares = None;
        for _ in 0..10 {
            let mut wire = Vec::new();
            while c.wants_write() {
                c.write_tls(&mut wire).unwrap();
            }
            shares.get_or_insert_with(|| key_shares(&wire));
            let mut r = &wire[..];
            while !r.is_empty() {
                s.read_tls(&mut r).unwrap();
                if let Err(e) = s.process_new_packets() {
                    return (shares.unwrap(), Err(format!("{e:?}")));
                }
            }
            let mut wire = Vec::new();
            while s.wants_write() {
                s.write_tls(&mut wire).unwrap();
            }
            let mut r = &wire[..];
            while !r.is_empty() {
                c.read_tls(&mut r).unwrap();
                c.process_new_packets().unwrap();
            }
            if !c.is_handshaking() && !s.is_handshaking() {
                let g = c
                    .negotiated_key_exchange_group()
                    .map(|g| format!("{:?}", g.name()));
                return (shares.unwrap(), Ok((g, c.handshake_kind())));
            }
        }
        panic!("handshake did not finish");
    }

    #[test]
    fn first_flight_key_shares_are_pinned() {
        const NEW: (u16, usize) = (0x11ed, 1665);
        const X25519_HYBRID: (u16, usize) = (0x11ec, 1216);
        const MLKEM1024: (u16, usize) = (0x0202, 1568);
        let classical = if fips::compiled() {
            (0x0018, 97) // secp384r1
        } else {
            (0x001d, 32) // X25519
        };
        let sent = |pq| handshake(provider(pq), vec![kx_group::SECP384R1]).0;
        assert_eq!(sent(ALL), [NEW, X25519_HYBRID], "{RECHECK}");
        assert_eq!(sent(LEGACY), [X25519_HYBRID, classical], "{RECHECK}");
        assert_eq!(sent(NEW_ONLY), [NEW], "{RECHECK}");
        let without_768 = PqOffer {
            hybrid_x25519_mlkem768: false,
            ..ALL
        };
        assert_eq!(sent(without_768), [NEW, MLKEM1024], "{RECHECK}");
    }

    #[test]
    fn legacy_offer_has_nothing_for_a_secp384r1mlkem1024_only_server() {
        let (_, r) = handshake(provider(LEGACY), vec![kx_group::SECP384R1MLKEM1024]);
        let e = r.unwrap_err();
        assert!(e.contains("NoKxGroupsInCommon"), "{e}");
    }

    #[test]
    fn p384_only_server_needs_a_retry_when_the_new_group_is_offered() {
        let (_, r) = handshake(provider(ALL), vec![kx_group::SECP384R1]);
        let (g, kind) = r.unwrap();
        assert_eq!(g.as_deref(), Some("secp384r1"));
        assert_eq!(
            kind,
            Some(HandshakeKind::FullWithHelloRetryRequest),
            "{RECHECK}"
        );
    }

    #[test]
    fn db_provider_against_single_group_servers() {
        let (_, r) = handshake(db_provider(), vec![kx_group::SECP384R1]);
        let (g, kind) = r.unwrap();
        assert_eq!(g.as_deref(), Some("secp384r1"));
        assert_eq!(kind, Some(HandshakeKind::Full));
        let (_, r) = handshake(db_provider(), vec![kx_group::SECP384R1MLKEM1024]);
        let e = r.unwrap_err();
        assert!(e.contains("NoKxGroupsInCommon"), "{e}");
        // No share is sent for these, so each costs a retry. The last list is
        // PostgreSQL 18's default `ssl_groups`.
        let pg_default = if fips::compiled() {
            "secp256r1"
        } else {
            "X25519"
        };
        let mut cases: Vec<(Vec<Group>, &str)> = vec![
            (vec![kx_group::SECP256R1], "secp256r1"),
            (vec![kx_group::X25519, kx_group::SECP256R1], pg_default),
        ];
        if !fips::compiled() {
            cases.push((vec![kx_group::X25519], "X25519"));
        }
        for (server, expect) in cases {
            let (_, r) = handshake(db_provider(), server);
            let (g, kind) = r.unwrap();
            assert_eq!(g.as_deref(), Some(expect));
            assert_eq!(kind, Some(HandshakeKind::FullWithHelloRetryRequest));
        }
    }

    #[test]
    fn rustls_still_misclassifies_secp384r1mlkem1024() {
        assert!(
            !rustls::NamedGroup::secp384r1MLKEM1024.post_quantum_secure(),
            "{RECHECK}"
        );
    }

    #[test]
    fn secp384r1mlkem1024_fips_flag_is_p384s() {
        // True in a fips build although ML-KEM-1024 is pending validation.
        assert_eq!(kx_group::SECP384R1MLKEM1024.fips(), fips::compiled());
    }

    /// lettre STARTTLS against a fake SMTP server: the upgrade uses the
    /// installed provider and its group list.
    #[test]
    fn smtp_starttls_uses_the_installed_provider() {
        use lettre::transport::smtp::client::{Certificate, Tls, TlsParameters};
        use lettre::SmtpTransport;

        ensure_installed();
        let offered = PqOffer::for_policy(&current_policy());
        let (server_group, expect): (Group, &str) = if offered.hybrid_secp384r1_mlkem1024 {
            (kx_group::SECP384R1MLKEM1024, "secp384r1MLKEM1024")
        } else if offered.hybrid_x25519_mlkem768 {
            (kx_group::X25519MLKEM768, "X25519MLKEM768")
        } else {
            (kx_group::SECP384R1, "secp384r1")
        };
        // The installed provider leads with the group this test expects: the
        // P-384 fallback when no PQ group is offered (a fips build with an
        // empty pending list), a hybrid otherwise.
        let installed = CryptoProvider::get_default().unwrap();
        assert_eq!(format!("{:?}", installed.kx_groups[0].name()), expect);
        let (cert, key) = test_cert();
        let cfg = server_config(vec![server_group], cert.clone(), key);
        let (addr, h) = spawn_tls_server(
            cfg,
            |tcp| {
                tcp.write_all(b"220 fake smtp\r\n").unwrap();
                let mut r = BufReader::new(tcp.try_clone().unwrap());
                let mut line = String::new();
                r.read_line(&mut line).unwrap(); // EHLO
                tcp.write_all(b"250-localhost\r\n250 STARTTLS\r\n").unwrap();
                line.clear();
                r.read_line(&mut line).unwrap(); // STARTTLS
                tcp.write_all(b"220 go ahead\r\n").unwrap();
            },
            |tls| {
                let mut r = BufReader::new(tls);
                let mut line = String::new();
                loop {
                    line.clear();
                    if r.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    let reply: &[u8] = if line.starts_with("QUIT") {
                        b"221 bye\r\n"
                    } else {
                        b"250 localhost\r\n"
                    };
                    let _ = r.get_mut().write_all(reply);
                    if line.starts_with("QUIT") {
                        break;
                    }
                }
            },
        );
        let params = TlsParameters::builder("localhost".to_string())
            .add_root_certificate(Certificate::from_der(cert.as_ref().to_vec()).unwrap())
            .build_rustls()
            .unwrap();
        let t = SmtpTransport::builder_dangerous("localhost")
            .port(addr.port())
            .tls(Tls::Required(params))
            .timeout(Some(Duration::from_secs(10)))
            .build();
        assert!(t.test_connection().unwrap());
        let (g, _) = h.join().unwrap().unwrap();
        assert_eq!(g.as_deref(), Some(expect));
    }
}
