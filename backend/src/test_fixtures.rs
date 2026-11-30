//! Shared helpers for the database-backed tests (`#[sqlx::test]`).
//!
//! Each such test gets a fresh database with `./migrations` applied; they are
//! `#[ignore]`d so a plain `cargo test` needs no Postgres. Run them with
//! `DATABASE_URL=... cargo test -- --include-ignored` (see `task test:db`).
//!
//! [`allow_audit_test_mode`] / [`disallow_audit_test_mode`] run `ALTER DATABASE
//! ... SET`, so the test role must be a superuser (or hold `GRANT SET ON
//! PARAMETER stig.audit_allow_test_mode`); it already must be able to
//! `CREATE DATABASE`, and CI and `task test:db` use the image superuser.
//! [`app_role_pool`] additionally needs `CREATE ROLE` and `SET ROLE` to run a
//! test as the restricted application role (see `db_roles`).

use std::sync::Arc;

use sqlx::postgres::PgConnectOptions;
use sqlx::{Connection, PgConnection, PgPool};

use crate::api::auth::AuthUser;
use crate::config::Config;
use crate::AppState;

/// Rule ids in the fixture STIG written by [`app_state`].
pub const STIG_ID: &str = "TEST-STIG";
pub const RULES: [&str; 3] = ["SV-1r1_rule", "SV-2r1_rule", "SV-3r1_rule"];

/// Flag this test's database for audit `test` maintenance mode (migration 043).
pub async fn allow_audit_test_mode(pool: &PgPool) {
    crate::db_audit::allow_test_maintenance(pool)
        .await
        .expect("allow audit test mode");
}

/// Remove the flag set by [`allow_audit_test_mode`].
pub async fn disallow_audit_test_mode(pool: &PgPool) {
    sqlx::query(
        "DO $$ BEGIN EXECUTE format('ALTER DATABASE %I RESET stig.audit_allow_test_mode', \
         current_database()); END $$",
    )
    .execute(pool)
    .await
    .expect("disallow audit test mode");
}

/// Remove a cluster-global test role together with anything it owns.
/// `REASSIGN` first: tests make temp roles own schema `public` or the database.
async fn drop_role(conn: &mut sqlx::PgConnection, name: &str) -> sqlx::Result<()> {
    let q = format!("\"{name}\"");
    sqlx::query("SET lock_timeout = '5s'")
        .execute(&mut *conn)
        .await?;
    sqlx::query(&format!("REASSIGN OWNED BY {q} TO CURRENT_USER"))
        .execute(&mut *conn)
        .await?;
    sqlx::query(&format!("DROP OWNED BY {q}"))
        .execute(&mut *conn)
        .await?;
    sqlx::query(&format!("DROP ROLE {q}"))
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// A cluster-global `NOLOGIN` test role that is dropped when the guard goes
/// out of scope, even if the test panics. `Drop` runs the cleanup on its own
/// thread and runtime (blocking inside the test runtime would panic); it is
/// best-effort and bounded at 10 seconds.
pub struct TempRole {
    pub name: String,
    admin: PgConnectOptions,
    armed: bool,
}

impl Drop for TempRole {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let name = self.name.clone();
        let admin = self.admin.clone();
        let handle = std::thread::spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            rt.block_on(async {
                let work = async {
                    let mut conn = PgConnection::connect_with(&admin).await.ok()?;
                    drop_role(&mut conn, &name).await.ok()
                };
                let _ = tokio::time::timeout(std::time::Duration::from_secs(10), work).await;
            });
        });
        let _ = handle.join();
    }
}

/// Create a random `NOLOGIN` role guarded by [`TempRole`].
pub async fn temp_role(admin: &PgPool, prefix: &str) -> TempRole {
    let name: String = sqlx::query_scalar(&format!(
        "SELECT 'stig_t_{prefix}' || replace(gen_random_uuid()::text, '-', '')"
    ))
    .fetch_one(admin)
    .await
    .expect("role name");
    sqlx::query(&format!("CREATE ROLE \"{name}\" NOLOGIN"))
        .execute(admin)
        .await
        .expect("create role");
    TempRole {
        name,
        admin: (*admin.connect_options()).clone(),
        armed: true,
    }
}

/// A restricted application role for one test database, as the owner step in
/// production would provision it: DML grants only, assumed with `SET ROLE` on
/// every connection. Needs the superuser test connection (`CREATE ROLE`,
/// `SET ROLE`). Dropping it without [`AppRole::cleanup`] still removes the
/// role (best effort).
pub struct AppRole {
    // Field order matters: the pool drops before the role guard.
    pub pool: PgPool,
    pub name: String,
    role: TempRole,
}

impl AppRole {
    /// Fast path for removing the cluster-global role; on failure the drop
    /// guard retries.
    pub async fn cleanup(mut self, admin: &PgPool) {
        self.pool.close().await;
        let Ok(mut conn) = admin.acquire().await else {
            return;
        };
        if drop_role(&mut conn, &self.name).await.is_ok() {
            self.role.armed = false;
        }
    }
}

/// Create a random `NOLOGIN` role, grant it with
/// [`crate::db_roles::apply_app_grants`] and return a pool whose connections
/// all `SET ROLE` to it.
pub async fn app_role_pool(admin: &PgPool, test_routes: bool) -> AppRole {
    let role = temp_role(admin, "").await;
    let name = role.name.clone();
    let mut conn = admin.acquire().await.expect("acquire");
    crate::db_roles::apply_app_grants(&mut conn, &name, test_routes)
        .await
        .expect("apply grants");
    drop(conn);
    let set_role = format!("SET ROLE \"{name}\"");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(3)
        .after_connect(move |conn, _| {
            let set_role = set_role.clone();
            Box::pin(async move {
                sqlx::query(&set_role).execute(conn).await?;
                Ok(())
            })
        })
        .connect_with((*admin.connect_options()).clone())
        .await
        .expect("app role pool");
    AppRole { pool, name, role }
}

/// Set the database retention floor (`audit_policy.min_retain_days`). Plain
/// UPDATE: call it on the superuser/owner pool, the application role cannot.
pub async fn set_audit_retention_floor(pool: &PgPool, days: i32) {
    sqlx::query("UPDATE audit_policy SET min_retain_days = $1")
        .bind(days)
        .execute(pool)
        .await
        .expect("set audit retention floor");
}

/// Open the restore window for good, as the owner step does with test routes.
pub async fn open_audit_restore_window(pool: &PgPool) {
    sqlx::query("UPDATE audit_policy SET restore_allowed_until = 'infinity'")
        .execute(pool)
        .await
        .expect("open audit restore window");
}

pub async fn seed_user(pool: &PgPool, id: &str) {
    sqlx::query("INSERT INTO users (id, display_name, email, role, sub, provider) VALUES ($1, $1, '', 'author', $1, 'test')")
        .bind(id)
        .execute(pool)
        .await
        .expect("seed user");
}

pub async fn seed_asset(pool: &PgPool, id: &str, owner: &str, requires_approval: bool) {
    sqlx::query(
        "INSERT INTO assets (id, name, owner_id, requires_approval) VALUES ($1, $1, $2, $3)",
    )
    .bind(id)
    .bind(owner)
    .bind(requires_approval)
    .execute(pool)
    .await
    .expect("seed asset");
}

pub async fn seed_acl(pool: &PgPool, asset_id: &str, user_id: &str, permission: &str) {
    sqlx::query(
        "INSERT INTO asset_acl (asset_id, user_id, permission, granted_by) VALUES ($1, $2, $3, $2)",
    )
    .bind(asset_id)
    .bind(user_id)
    .bind(permission)
    .execute(pool)
    .await
    .expect("seed acl");
}

pub async fn seed_tag(pool: &PgPool, asset_id: &str, tag: &str) {
    sqlx::query("INSERT INTO asset_tags (asset_id, tag) VALUES ($1, $2)")
        .bind(asset_id)
        .bind(tag)
        .execute(pool)
        .await
        .expect("seed tag");
}

pub async fn set_classification(pool: &PgPool, asset_id: &str, classification: &str) {
    sqlx::query("UPDATE assets SET classification = $2 WHERE id = $1")
        .bind(asset_id)
        .bind(classification)
        .execute(pool)
        .await
        .expect("set classification");
}

/// An ABAC policy created by `created_by` (must exist). `None` match = wildcard.
#[allow(clippy::too_many_arguments)]
pub async fn seed_policy(
    pool: &PgPool,
    name: &str,
    effect: &str,
    level: &str,
    role_match: Option<&str>,
    classification_match: Option<&str>,
    tag_match: Option<&str>,
    enabled: bool,
    created_by: &str,
) {
    sqlx::query(
        "INSERT INTO abac_policies (id, name, effect, level, role_match, classification_match, tag_match, enabled, created_by) \
         VALUES ($1, $1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(name)
    .bind(effect)
    .bind(level)
    .bind(role_match)
    .bind(classification_match)
    .bind(tag_match)
    .bind(enabled)
    .bind(created_by)
    .execute(pool)
    .await
    .expect("seed policy");
}

pub async fn seed_checklist(pool: &PgPool, id: &str, asset_id: &str, stig_id: &str) {
    sqlx::query("INSERT INTO checklists (id, asset_id, stig_id) VALUES ($1, $2, $3)")
        .bind(id)
        .bind(asset_id)
        .bind(stig_id)
        .execute(pool)
        .await
        .expect("seed checklist");
}

/// Write one rule through `upsert_rule` (no assignee, no due date).
pub async fn seed_rule(
    pool: &PgPool,
    checklist_id: &str,
    rule_id: &str,
    status: &str,
    finding_details: &str,
    comments: &str,
    user: &str,
) {
    crate::db_checklists::upsert_rule(
        pool,
        crate::db_checklists::RuleWrite {
            checklist_id,
            rule_id,
            status,
            finding_details,
            comments,
            updated_by: user,
            assignee_id: None,
            due_date: None,
        },
    )
    .await
    .expect("seed rule");
}

/// Make any insert or update of the listed rule ids on `table`
/// (`checklist_rules` or `finding_approvals`) raise, to fail one chunk of a
/// batch deterministically.
pub async fn fail_writes_of(pool: &PgPool, table: &str, rule_ids: &[&str]) {
    sqlx::query(
        "CREATE FUNCTION test_fail_rule() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN IF NEW.rule_id = ANY(TG_ARGV) THEN RAISE EXCEPTION 'injected failure'; END IF; RETURN NEW; END $$",
    )
    .execute(pool)
    .await
    .expect("create fail function");
    let args = rule_ids
        .iter()
        .map(|r| format!("'{r}'"))
        .collect::<Vec<_>>()
        .join(",");
    sqlx::query(&format!(
        "CREATE TRIGGER test_fail BEFORE INSERT OR UPDATE ON {table} \
         FOR EACH ROW EXECUTE FUNCTION test_fail_rule({args})"
    ))
    .execute(pool)
    .await
    .expect("create fail trigger");
}

/// Make any insert of an `audit_events` row whose action is in `actions`
/// raise, so one action's row fails while every other stays writable. Drop
/// the trigger (`DROP TRIGGER test_fail_audit ON audit_events`) to recover.
pub async fn fail_audit_inserts(pool: &PgPool, actions: &[&str]) {
    sqlx::query(
        "CREATE FUNCTION test_fail_audit() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN IF NEW.action = ANY(TG_ARGV) THEN RAISE EXCEPTION 'injected audit failure'; END IF; RETURN NEW; END $$",
    )
    .execute(pool)
    .await
    .expect("create audit fail function");
    let args = actions
        .iter()
        .map(|a| format!("'{a}'"))
        .collect::<Vec<_>>()
        .join(",");
    sqlx::query(&format!(
        "CREATE TRIGGER test_fail_audit BEFORE INSERT ON audit_events \
         FOR EACH ROW EXECUTE FUNCTION test_fail_audit({args})"
    ))
    .execute(pool)
    .await
    .expect("create audit fail trigger");
}

/// One `audit_events` row as the in-transaction audit tests assert it.
#[derive(Debug, sqlx::FromRow)]
pub struct AuditRow {
    pub user_id: Option<String>,
    pub outcome: String,
    pub asset_id: Option<String>,
    pub checklist_id: Option<String>,
    pub stig_id: Option<String>,
    pub detail: serde_json::Value,
    pub request_id: Option<String>,
    pub source_ip: Option<String>,
}

impl AuditRow {
    /// Sorted top-level keys of `detail`.
    pub fn detail_keys(&self) -> Vec<String> {
        let mut keys: Vec<String> = self
            .detail
            .as_object()
            .map(|o| o.keys().cloned().collect())
            .unwrap_or_default();
        keys.sort();
        keys
    }
}

/// Every `audit_events` row for `action`, oldest first.
pub async fn audit_rows(pool: &PgPool, action: &str) -> Vec<AuditRow> {
    sqlx::query_as::<_, AuditRow>(
        "SELECT user_id, outcome, asset_id, checklist_id, stig_id, detail, request_id, source_ip \
         FROM audit_events WHERE action = $1 ORDER BY id",
    )
    .bind(action)
    .fetch_all(pool)
    .await
    .expect("audit rows")
}

pub fn auth(id: &str, role: &str) -> AuthUser {
    AuthUser {
        id: id.into(),
        display_name: id.into(),
        email: String::new(),
        role: role.into(),
    }
}

/// Removes the temp data dir (best effort) when dropped; hold it for the
/// test's lifetime.
pub struct StigDir(std::path::PathBuf);

impl Drop for StigDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// An `AppState` over `pool` whose data dir holds a three-rule STIG named
/// [`STIG_ID`] under a unique temp directory.
pub fn app_state(pool: PgPool) -> (AppState, StigDir) {
    let ids: Vec<String> = RULES.iter().map(|s| s.to_string()).collect();
    app_state_with_rules(pool, &ids)
}

/// Rule ids `SV-{i}r1_rule` for `i` in `1..=n`.
pub fn rule_ids(n: usize) -> Vec<String> {
    (1..=n).map(|i| format!("SV-{i}r1_rule")).collect()
}

/// Like [`app_state`] but the fixture STIG holds exactly `rule_ids`.
pub fn app_state_with_rules(pool: PgPool, rule_ids: &[String]) -> (AppState, StigDir) {
    let dir = std::env::temp_dir().join(crate::crypto::rand::uuid_v4().to_string());
    let stigs = dir.join("stigs");
    std::fs::create_dir_all(&stigs).expect("create stig dir");
    let rules: Vec<_> = rule_ids
        .iter()
        .map(|id| serde_json::json!({ "id": id, "title": id }))
        .collect();
    std::fs::write(
        stigs.join(format!("{STIG_ID}.json")),
        serde_json::json!({ "id": STIG_ID, "rules": rules }).to_string(),
    )
    .expect("write stig");
    let guard = StigDir(dir.clone());
    let state = AppState {
        pool: Arc::new(pool),
        config: Arc::new(Config {
            port: 0,
            database_url: String::new(),
            database_migration_url: None,
            data_dir: dir,
            sync_interval_hours: 100_000,
            backup_require_signature: None,
            sync_on_start: false,
            seed_dir: None,
            static_dir: None,
        }),
        signing: None,
        tasks: crate::detached::Tracker::new(),
        admission: crate::api::admission::Admission::with_limits(
            crate::api::admission::MAX_IN_FLIGHT,
            crate::api::admission::MAX_USER_IN_FLIGHT,
            crate::api::admission::ADMIN_RESERVE,
        ),
    };
    (state, guard)
}

/// A request context as the `request_ctx` middleware would build it.
pub fn ctx() -> crate::api::request_ctx::RequestCtx {
    crate::api::request_ctx::RequestCtx {
        request_id: "test-request".to_string(),
        source_ip: Some("198.51.100.4".to_string()),
        role: "author".to_string(),
        audited: Default::default(),
        permit: None,
    }
}

/// Ids every read point must reject (the 129-byte one is just over the cap).
pub fn bad_ids() -> Vec<String> {
    vec![
        "a.b".into(),
        "\u{e9}".into(),
        "../x".into(),
        "a b".into(),
        String::new(),
        "a".repeat(129),
    ]
}

/// An `AppState` whose pool never connects, for handlers that must refuse
/// before touching the database. The data dir is an unused unique path.
pub fn lazy_state() -> (AppState, StigDir) {
    let dir = std::env::temp_dir().join(crate::crypto::rand::uuid_v4().to_string());
    std::fs::create_dir_all(dir.join("stigs")).expect("create stig dir");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://invalid:invalid@127.0.0.1:1/none")
        .expect("lazy pool");
    let state = AppState {
        pool: Arc::new(pool),
        config: Arc::new(Config {
            port: 0,
            database_url: String::new(),
            database_migration_url: None,
            data_dir: dir.clone(),
            sync_interval_hours: 100_000,
            backup_require_signature: None,
            sync_on_start: false,
            seed_dir: None,
            static_dir: None,
        }),
        signing: None,
        tasks: crate::detached::Tracker::new(),
        admission: crate::api::admission::Admission::with_limits(
            crate::api::admission::MAX_IN_FLIGHT,
            crate::api::admission::MAX_USER_IN_FLIGHT,
            crate::api::admission::ADMIN_RESERVE,
        ),
    };
    (state, StigDir(dir))
}

/// An `AppAuthState` over `state`'s pool with an offline OIDC client (no
/// discovery, empty key set, test-auth header off), for router-level tests
/// that never reach the identity provider.
pub fn auth_state(state: &AppState) -> crate::api::auth::AppAuthState {
    use crate::api::oidc_jwk::{OidcClient, OidcJwks, OidcProviderMetadata};
    use openidconnect::core::{
        CoreJwsSigningAlgorithm, CoreResponseType, CoreSubjectIdentifierType,
    };
    use openidconnect::{
        AuthUrl, ClientId, ClientSecret, IssuerUrl, JsonWebKeySetUrl, ResponseTypes,
    };
    const ISS: &str = "https://idp.test/realms/x";
    let meta = OidcProviderMetadata::new(
        IssuerUrl::new(ISS.into()).expect("issuer"),
        AuthUrl::new("https://idp.test/auth".into()).expect("auth url"),
        JsonWebKeySetUrl::new("https://idp.test/jwks".into()).expect("jwks url"),
        vec![ResponseTypes::new(vec![CoreResponseType::Code])],
        vec![CoreSubjectIdentifierType::Public],
        vec![CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256],
        Default::default(),
    );
    let client_id = ClientId::new("cid".into());
    let client_secret = ClientSecret::new(crate::crypto::rand::url_token(24).expect("rng"));
    let client = OidcClient::from_provider_metadata(meta, client_id.clone(), Some(client_secret));
    crate::api::auth::AppAuthState {
        pool: state.pool.clone(),
        oidc: crate::api::auth::OidcContext {
            client: Arc::new(client),
            http: crate::crypto::tls::http_client_builder().build().unwrap(),
            public_auth_base: "https://idp.test".into(),
            internal_issuer: ISS.into(),
            public_issuer: ISS.into(),
            jwks: OidcJwks::new(vec![]),
            allowed_algs: vec![CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256],
            client_id,
            frontend_url: "http://localhost:5173".into(),
            allow_test_auth_header: false,
        },
        tasks: state.tasks.clone(),
    }
}

/// An unconfigured `AppSamlState` over `state`'s pool.
pub fn saml_state(state: &AppState) -> crate::api::saml::AppSamlState {
    crate::api::saml::AppSamlState {
        pool: state.pool.clone(),
        tasks: state.tasks.clone(),
        config: Arc::new(crate::api::saml::SamlConfig {
            idp_sso_url: String::new(),
            idp_entity_id: String::new(),
            sp_entity_id: "sp".into(),
            sp_acs_url: "http://localhost:8080/auth/saml/acs".into(),
            idp_cert_pem: None,
            frontend_url: "http://localhost:5173".into(),
            is_production: false,
            insecure_skip_verify: false,
            clock_skew_secs: 120,
        }),
    }
}
