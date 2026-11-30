use std::str::FromStr;

use anyhow::{anyhow, bail, Result};
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::{PgPool, Postgres, Transaction};

/// Catalog entry as stored in PostgreSQL and returned by GET /api/catalog.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub struct CatalogEntry {
    pub id: String,
    pub title: String,
    pub category: String,
    pub version: String,
    pub release_info: String,
    pub rule_count: i32,
    pub json_path: String,
    pub last_updated: DateTime<Utc>,
}

/// Database TLS settings as sqlx will see them (URL parameters, then the
/// standard `PGSSL*` variables). Holds no paths and no PEM.
#[derive(Debug, Clone, Copy)]
pub struct DbTls {
    pub mode: PgSslMode,
    pub has_root: bool,
    pub has_client_cert: bool,
}

/// The value of the alias family `keys` in the URL query. sqlx applies every
/// pair and the last one wins, across aliases, so a family may appear at most
/// once or the validated value could differ from the one sqlx uses.
fn url_param(url: &url::Url, keys: &[&str]) -> Result<Option<String>> {
    let mut found = url
        .query_pairs()
        .filter(|(k, _)| keys.contains(&k.as_ref()))
        .map(|(_, v)| v.into_owned());
    let first = found.next();
    if found.next().is_some() {
        bail!("the database URL sets {} more than once", keys[0]);
    }
    Ok(first)
}

/// Validate the TLS settings of a connection URL, fail closed. sqlx alone is
/// unsafe here: a mistyped `PGSSLMODE` silently becomes `prefer`, `prefer` and
/// `require` skip server verification yet still send the client certificate,
/// and `verify-ca` also trusts the public roots sqlx always loads. So
/// certificate material is accepted only with `verify-full`. Errors never echo
/// the URL, a path or PEM.
pub fn db_tls_settings(url: &str, env: impl Fn(&str) -> Option<String>) -> Result<DbTls> {
    let parsed =
        url::Url::parse(url).map_err(|_| anyhow!("the database URL is not a valid URL"))?;
    let mode = match url_param(&parsed, &["sslmode", "ssl-mode"])? {
        Some(v) => PgSslMode::from_str(&v)
            .map_err(|_| anyhow!("the database URL has an invalid sslmode"))?,
        None => match env("PGSSLMODE") {
            Some(v) => PgSslMode::from_str(&v)
                .map_err(|_| anyhow!("PGSSLMODE is not a valid PostgreSQL sslmode"))?,
            None => PgSslMode::default(),
        },
    };
    // Present means set and non-empty; set but empty is refused (sqlx would
    // treat it as a path to an empty file name).
    let present = |keys: &[&str], var: &str| -> Result<bool> {
        match url_param(&parsed, keys)?.or_else(|| env(var)) {
            Some(v) if v.trim().is_empty() => {
                bail!("{} is set but empty", keys[0])
            }
            Some(_) => Ok(true),
            None => Ok(false),
        }
    };
    let has_root = present(&["sslrootcert", "ssl-root-cert", "ssl-ca"], "PGSSLROOTCERT")?;
    let has_cert = present(&["sslcert", "ssl-cert"], "PGSSLCERT")?;
    let has_key = present(&["sslkey", "ssl-key"], "PGSSLKEY")?;
    if has_cert != has_key {
        bail!("sslcert and sslkey must be set together (client-certificate authentication)");
    }
    if matches!(mode, PgSslMode::VerifyCa) {
        bail!(
            "sslmode=verify-ca is refused: the client also trusts the public CA roots, so it \
             would accept any publicly issued certificate; use sslmode=verify-full"
        );
    }
    if (has_root || has_cert) && !matches!(mode, PgSslMode::VerifyFull) {
        bail!("sslrootcert, sslcert and sslkey require sslmode=verify-full");
    }
    if matches!(mode, PgSslMode::VerifyFull) && !has_root {
        bail!("sslmode=verify-full requires sslrootcert (PGSSLROOTCERT)");
    }
    Ok(DbTls {
        mode,
        has_root,
        has_client_cert: has_cert,
    })
}

/// Validated connection options for `url`: [`db_tls_settings`] against the
/// process environment, then sqlx's parser. Never logs the options or the URL.
pub fn connect_options(url: &str) -> Result<PgConnectOptions> {
    let tls = db_tls_settings(url, |k| std::env::var(k).ok())?;
    if matches!(tls.mode, PgSslMode::Require) {
        tracing::warn!("database sslmode=require encrypts but does not authenticate the server");
    }
    tracing::info!(
        sslmode = ?tls.mode,
        server_root = tls.has_root,
        client_cert = tls.has_client_cert,
        "database TLS settings"
    );
    PgConnectOptions::from_str(url).map_err(|_| anyhow!("the database URL is not valid"))
}

/// Connect the application pool without touching the schema.
pub async fn connect_pool(database_url: &str) -> Result<PgPool> {
    Ok(PgPoolOptions::new()
        .max_connections(5)
        .connect_with(connect_options(database_url)?)
        .await?)
}

/// Run pending migrations on `pool` (the role must own the schema objects).
pub async fn run_migrations(pool: &PgPool) -> Result<()> {
    sqlx::migrate!("./migrations").run(pool).await?;
    Ok(())
}

/// Return all catalog entries, optionally filtered by category.
pub async fn list_catalog(pool: &PgPool, category: Option<&str>) -> Result<Vec<CatalogEntry>> {
    let rows = match category {
        Some(cat) => {
            sqlx::query_as::<_, CatalogEntry>(
                "SELECT * FROM stigs_catalog WHERE category = $1 ORDER BY title",
            )
            .bind(cat)
            .fetch_all(pool)
            .await?
        }
        None => {
            sqlx::query_as::<_, CatalogEntry>(
                "SELECT * FROM stigs_catalog ORDER BY category, title",
            )
            .fetch_all(pool)
            .await?
        }
    };
    Ok(rows)
}

/// Upsert a catalog entry — inserts or updates on conflict.
pub async fn upsert_catalog(pool: &PgPool, entry: &CatalogEntry) -> Result<()> {
    upsert_catalog_on(pool, entry).await
}

/// [`upsert_catalog`] inside the caller's transaction.
pub async fn upsert_catalog_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    entry: &CatalogEntry,
) -> Result<()> {
    upsert_catalog_on(&mut **tx, entry).await
}

async fn upsert_catalog_on<'e, E>(exec: E, entry: &CatalogEntry) -> Result<()>
where
    E: sqlx::PgExecutor<'e>,
{
    sqlx::query(
        r#"
        INSERT INTO stigs_catalog
            (id, title, category, version, release_info, rule_count, json_path, last_updated)
        VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
        ON CONFLICT (id) DO UPDATE SET
            title        = EXCLUDED.title,
            category     = EXCLUDED.category,
            version      = EXCLUDED.version,
            release_info = EXCLUDED.release_info,
            rule_count   = EXCLUDED.rule_count,
            json_path    = EXCLUDED.json_path,
            last_updated = NOW()
        "#,
    )
    .bind(&entry.id)
    .bind(&entry.title)
    .bind(&entry.category)
    .bind(&entry.version)
    .bind(&entry.release_info)
    .bind(entry.rule_count)
    .bind(&entry.json_path)
    .execute(exec)
    .await?;
    Ok(())
}

/// Longest a bounded statement may run or wait for a lock, in milliseconds.
///
/// Why Postgres has to enforce this and the application cannot: in sqlx 0.8.6
/// (locked), `PgConnection::run` writes Bind/Execute/Sync and counts a pending
/// ReadyForQuery before it flushes, so dropping the query future sends
/// nothing further, and sqlx-postgres has no CancelRequest. Dropping a
/// `PoolConnection` spawns `return_to_pool`, which pings and waits for the
/// outstanding ReadyForQuery with no timeout, and the floating connection
/// keeps its pool permit meanwhile. A statement whose future was dropped
/// therefore keeps running on the server and holds one of the pool's slots
/// until Postgres finishes it. A transaction-local `statement_timeout` /
/// `lock_timeout` caps that: a dropped read pins its connection for at most
/// this long after the drop.
///
/// Rule for callers of `begin_bounded`: never call anything that takes the
/// pool (including `db_audit::record_or_log`) while the transaction is open.
/// Commit first, otherwise one request holds two connections and admitted
/// tasks can deadlock on the pool.
pub const STATEMENT_TIMEOUT_MS: i64 = 8_000;

/// Set transaction-local statement and lock timeouts of `ms` milliseconds.
pub(crate) async fn bound_ms(tx: &mut sqlx::PgConnection, ms: i64) -> Result<()> {
    sqlx::query(
        "SELECT set_config('statement_timeout', $1, true), set_config('lock_timeout', $1, true)",
    )
    .bind(ms.to_string())
    .execute(tx)
    .await?;
    Ok(())
}

/// Begin a transaction with the transaction-local timeouts already set.
pub async fn begin_bounded(pool: &PgPool) -> Result<Transaction<'static, Postgres>> {
    begin_bounded_ms(pool, STATEMENT_TIMEOUT_MS).await
}

/// [`begin_bounded`] with an explicit bound (tests use a short one).
pub(crate) async fn begin_bounded_ms(
    pool: &PgPool,
    ms: i64,
) -> Result<Transaction<'static, Postgres>> {
    let mut tx = pool.begin().await?;
    bound_ms(&mut tx, ms).await?;
    Ok(tx)
}

/// True when the error is Postgres cutting a statement (`57014`) or a lock
/// wait (`55P03`) short.
pub fn is_timeout(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        matches!(
            c.downcast_ref::<sqlx::Error>(),
            Some(sqlx::Error::Database(d)) if matches!(d.code().as_deref(), Some("57014" | "55P03"))
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn upsert_catalog_tx_rolls_back_with_its_transaction(pool: PgPool) {
        let entry = CatalogEntry {
            id: "tx-test".into(),
            title: "T".into(),
            category: "Linux".into(),
            version: "1".into(),
            release_info: String::new(),
            rule_count: 1,
            json_path: "x".into(),
            last_updated: Utc::now(),
        };
        let mut tx = pool.begin().await.unwrap();
        upsert_catalog_tx(&mut tx, &entry).await.unwrap();
        tx.rollback().await.unwrap();
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM stigs_catalog")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(n, 0);
        let mut tx = pool.begin().await.unwrap();
        upsert_catalog_tx(&mut tx, &entry).await.unwrap();
        tx.commit().await.unwrap();
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM stigs_catalog")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(n, 1);
    }

    fn no_env(_: &str) -> Option<String> {
        None
    }

    fn env_of(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |k| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| (*v).to_string())
        }
    }

    const FULL: &str = "postgres://u@h/d?sslmode=verify-full&sslrootcert=/r&sslcert=/c&sslkey=/k";

    #[test]
    fn tls_settings_accept_plain_and_disabled_urls() {
        let t = db_tls_settings("postgres://u@h/d", no_env).unwrap();
        assert!(matches!(t.mode, PgSslMode::Prefer));
        assert!(!t.has_client_cert);
        let t = db_tls_settings("postgres://u@h/d?sslmode=disable", no_env).unwrap();
        assert!(matches!(t.mode, PgSslMode::Disable));
        db_tls_settings("postgres://u@h/d?sslmode=require", no_env).unwrap();
    }

    #[test]
    fn tls_settings_accept_verify_full_with_all_files() {
        let t = db_tls_settings(FULL, no_env).unwrap();
        assert!(matches!(t.mode, PgSslMode::VerifyFull));
        assert!(t.has_root && t.has_client_cert);
        // Root only (server verification without a client certificate).
        db_tls_settings(
            "postgres://u@h/d?sslmode=verify-full&sslrootcert=/r",
            no_env,
        )
        .unwrap();
    }

    #[test]
    fn tls_settings_reject_unsafe_combinations() {
        let cases: &[(&str, &'static [(&'static str, &'static str)])] = &[
            // a) mistyped PGSSLMODE
            ("postgres://u@h/d", &[("PGSSLMODE", "verfy-full")]),
            ("postgres://u@h/d?sslmode=bogus", &[]),
            // b) cert without key and key without cert
            (
                "postgres://u@h/d?sslmode=verify-full&sslrootcert=/r&sslcert=/c",
                &[],
            ),
            (
                "postgres://u@h/d?sslmode=verify-full&sslrootcert=/r&sslkey=/k",
                &[],
            ),
            // c) material with a weaker mode, or no mode
            ("postgres://u@h/d?sslmode=require&sslcert=/c&sslkey=/k", &[]),
            ("postgres://u@h/d?sslrootcert=/r", &[]),
            (
                "postgres://u@h/d",
                &[("PGSSLCERT", "/c"), ("PGSSLKEY", "/k")],
            ),
            // d) verify-ca, always
            ("postgres://u@h/d?sslmode=verify-ca&sslrootcert=/r", &[]),
            ("postgres://u@h/d", &[("PGSSLMODE", "verify-ca")]),
            // e) verify-full without a root
            ("postgres://u@h/d?sslmode=verify-full", &[]),
            // duplicates: sqlx applies the last one, so none is accepted
            ("postgres://u@h/d?sslmode=verify-full&sslrootcert=/r&sslcert=/c&sslkey=/k&sslmode=require", &[]),
            ("postgres://u@h/d?sslmode=verify-full&sslrootcert=/r&ssl-mode=disable", &[]),
            ("postgres://u@h/d?sslmode=verify-full&sslrootcert=/r&ssl-ca=/x", &[]),
            ("postgres://u@h/d?sslmode=verify-full&sslrootcert=/r&sslrootcert=/x", &[]),
            ("postgres://u@h/d?sslmode=disable&sslmode=verify-ca", &[]),
            // present but empty
            ("postgres://u@h/d?sslmode=verify-full&sslrootcert=/r&sslcert=&sslkey=/k", &[]),
            ("postgres://u@h/d?sslmode=verify-full&sslrootcert=%20", &[]),
            ("postgres://u@h/d?sslmode=verify-full", &[("PGSSLROOTCERT", "")]),
            ("postgres://u@h/d?sslmode=", &[]),
            // root only with a mode that does not verify
            ("postgres://u@h/d?sslmode=require&sslrootcert=/r", &[]),
        ];
        for (url, env) in cases {
            assert!(db_tls_settings(url, env_of(env)).is_err(), "{url} {env:?}");
        }
    }

    #[test]
    fn tls_settings_url_overrides_env_and_aliases_work() {
        let env = env_of(&[("PGSSLMODE", "verify-ca")]);
        let t = db_tls_settings("postgres://u@h/d?sslmode=disable", env).unwrap();
        assert!(matches!(t.mode, PgSslMode::Disable));
        let t = db_tls_settings(
            "postgres://u@h/d?ssl-mode=verify-full&ssl-ca=/r&ssl-cert=/c&ssl-key=/k",
            no_env,
        )
        .unwrap();
        assert!(t.has_root && t.has_client_cert);
        // Environment fallback for everything.
        let env = env_of(&[
            ("PGSSLMODE", "verify-full"),
            ("PGSSLROOTCERT", "/r"),
            ("PGSSLCERT", "/c"),
            ("PGSSLKEY", "/k"),
        ]);
        assert!(
            db_tls_settings("postgres://u@h/d", env)
                .unwrap()
                .has_client_cert
        );
    }

    #[test]
    fn tls_settings_errors_do_not_echo_secrets() {
        let url =
            "postgres://u:hunter2@h/d?sslmode=verify-full&sslrootcert=/secret/ca&sslcert=/secret/c";
        let e = db_tls_settings(url, no_env).unwrap_err().to_string();
        for s in ["hunter2", "/secret", "postgres://"] {
            assert!(!e.contains(s), "{e}");
        }
        let env = env_of(&[
            (
                "PGSSLKEY",
                "-----BEGIN PRIVATE KEY-----\nAAAAkeybody\n-----END PRIVATE KEY-----",
            ),
            ("PGSSLMODE", "bogus"),
        ]);
        let e = db_tls_settings("postgres://u@h/d", env)
            .unwrap_err()
            .to_string();
        for s in ["BEGIN", "keybody", "PRIVATE"] {
            assert!(!e.contains(s), "{e}");
        }
        // The key is also inspected when the mode is fine but the cert is missing.
        let env = env_of(&[(
            "PGSSLKEY",
            "-----BEGIN PRIVATE KEY-----\nAAAAkeybody\n-----END PRIVATE KEY-----",
        )]);
        let e = db_tls_settings(
            "postgres://u@h/d?sslmode=verify-full&sslrootcert=/p/ca",
            env,
        )
        .unwrap_err()
        .to_string();
        for s in ["BEGIN", "keybody", "/p/ca"] {
            assert!(!e.contains(s), "{e}");
        }
    }

    /// Live TLS tests. They need the throwaway server `scripts/pg-tls-check.sh`
    /// starts and skip (with a note) when `STIG_PG_TLS_TEST_DIR` is unset, so a
    /// plain `cargo test` stays offline. Not `#[ignore]`d on purpose: the CI
    /// `--ignored` step runs against a plaintext database.
    mod pg_tls {
        use super::*;
        use std::path::PathBuf;

        struct Env {
            dir: PathBuf,
            port: String,
            db: String,
        }

        fn env() -> Option<Env> {
            let Some(dir) = std::env::var_os("STIG_PG_TLS_TEST_DIR") else {
                // The script sets this so a misconfigured run fails, not skips.
                assert!(
                    std::env::var_os("STIG_PG_TLS_REQUIRED").is_none(),
                    "STIG_PG_TLS_REQUIRED is set but STIG_PG_TLS_TEST_DIR is not"
                );
                return None;
            };
            Some(Env {
                dir: PathBuf::from(dir),
                port: std::env::var("STIG_PG_TLS_TEST_PORT").unwrap_or_else(|_| "25432".into()),
                db: std::env::var("STIG_PG_TLS_TEST_DB").unwrap_or_else(|_| "stig_viewer".into()),
            })
        }

        /// URL for `role` with explicit TLS parameters (`None` omits one).
        fn url(
            e: &Env,
            host: &str,
            role: &str,
            mode: &str,
            root: &str,
            cert: Option<&str>,
        ) -> String {
            let mut u = url::Url::parse("postgres://localhost").unwrap();
            u.set_host(Some(host)).unwrap();
            u.set_port(e.port.parse().ok()).unwrap();
            u.set_username(role).unwrap();
            u.set_path(&e.db);
            let p = |n: &str| e.dir.join(n).to_string_lossy().into_owned();
            {
                let mut q = u.query_pairs_mut();
                q.append_pair("sslmode", mode);
                q.append_pair("sslrootcert", &p(root));
                if let Some(c) = cert {
                    q.append_pair("sslcert", &p(&format!("{c}.crt")));
                    q.append_pair("sslkey", &p(&format!("{c}.key")));
                }
            }
            u.to_string()
        }

        async fn try_connect(u: &str) -> Result<PgPool> {
            crate::crypto::tls::ensure_installed();
            let opts = PgConnectOptions::from_str(u)?;
            Ok(PgPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(std::time::Duration::from_secs(10))
                .connect_with(opts)
                .await?)
        }

        #[tokio::test]
        async fn pg_tls_connects_with_client_certificate() {
            let Some(e) = env() else {
                eprintln!("skipped: STIG_PG_TLS_TEST_DIR unset");
                return;
            };
            let u = url(
                &e,
                "localhost",
                "stig_app",
                "verify-full",
                "ca.crt",
                Some("stig_app"),
            );
            // Through the production path too (validation, then connect).
            let pool = connect_pool(&u).await.unwrap();
            let (ssl, version, cipher, dn): (bool, String, String, Option<String>) = sqlx::query_as(
                "SELECT ssl, version, cipher, client_dn FROM pg_stat_ssl WHERE pid = pg_backend_pid()",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            assert!(ssl);
            assert_eq!(version, "TLSv1.3");
            assert!(dn.unwrap_or_default().contains("CN=stig_app"));
            if crate::fips::compiled() {
                assert!(cipher.contains("AES") && cipher.contains("GCM"), "{cipher}");
            }
        }

        #[tokio::test]
        async fn pg_tls_refuses_untrusted_or_mismatched_peers() {
            let Some(e) = env() else {
                eprintln!("skipped: STIG_PG_TLS_TEST_DIR unset");
                return;
            };
            // Server certificate not signed by the pinned root.
            let u = url(
                &e,
                "localhost",
                "stig_app",
                "verify-full",
                "other-ca.crt",
                Some("stig_app"),
            );
            assert!(try_connect(&u).await.is_err(), "wrong CA accepted");
            // SAN is DNS:localhost only.
            let u = url(
                &e,
                "127.0.0.1",
                "stig_app",
                "verify-full",
                "ca.crt",
                Some("stig_app"),
            );
            assert!(try_connect(&u).await.is_err(), "hostname mismatch accepted");
        }

        #[tokio::test]
        async fn pg_tls_refuses_missing_or_foreign_client_certificate() {
            let Some(e) = env() else {
                eprintln!("skipped: STIG_PG_TLS_TEST_DIR unset");
                return;
            };
            let u = url(&e, "localhost", "stig_app", "verify-full", "ca.crt", None);
            assert!(try_connect(&u).await.is_err(), "no client cert accepted");
            let u = url(
                &e,
                "localhost",
                "stig_app",
                "verify-full",
                "ca.crt",
                Some("other"),
            );
            assert!(
                try_connect(&u).await.is_err(),
                "foreign client cert accepted"
            );
        }

        #[tokio::test]
        async fn pg_tls_refuses_plaintext() {
            let Some(e) = env() else {
                eprintln!("skipped: STIG_PG_TLS_TEST_DIR unset");
                return;
            };
            let u = format!(
                "postgres://stig_app@localhost:{}/{}?sslmode=disable",
                e.port, e.db
            );
            assert!(try_connect(&u).await.is_err(), "plaintext accepted");
        }
    }
}
