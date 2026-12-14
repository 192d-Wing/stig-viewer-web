//! Per-rule threaded discussion.
//!
//! Auth-middleware-gated. Any authenticated user may list comments. Create,
//! edit, delete and reactions require `write` on the checklist's asset via
//! `asset_acl::user_can`; edit and delete additionally require authorship.
//! 403s are recorded as `authz.denied` by the `authz_audit` middleware.

use axum::{
    extract::{Json, Path, State},
    http::StatusCode,
    Extension,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::api::asset_acl;
use crate::api::auth::AuthUser;
use crate::api::checklists;
use crate::db_assets;
use crate::db_checklists;
use crate::AppState;

fn new_id() -> String {
    crate::crypto::rand::uuid_v4().to_string()
}

/// Scan a comment body for `@handle` tokens and return the unique handles
/// (lowercased) in order of first appearance. The handle alphabet matches
/// `[a-zA-Z0-9_.-]+` and must be preceded by start-of-string or a non-
/// alphanumeric character so we don't pick up `foo@bar.com` style strings.
fn extract_mention_handles(body: &str) -> Vec<String> {
    let bytes = body.as_bytes();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'@' {
            let prev_ok = if i == 0 {
                true
            } else {
                let p = bytes[i - 1];
                !p.is_ascii_alphanumeric() && p != b'_'
            };
            if prev_ok {
                let start = i + 1;
                let mut j = start;
                while j < bytes.len() {
                    let c = bytes[j];
                    if c.is_ascii_alphanumeric() || c == b'_' || c == b'.' || c == b'-' {
                        j += 1;
                    } else {
                        break;
                    }
                }
                if j > start {
                    let handle = body[start..j].to_ascii_lowercase();
                    if !out.contains(&handle) {
                        out.push(handle);
                    }
                    i = j;
                    continue;
                }
            }
        }
        i += 1;
    }
    out
}

/// Best-effort insert of `comment_mentions` rows for every distinct
/// `@handle` token in `body`. A handle matches a user whose lowercased
/// display name (with spaces stripped) equals the handle. Self-mentions
/// (mentioned_user_id == author_id) are skipped. All DB errors are
/// swallowed with a tracing warning — mentions are a notification
/// nice-to-have, not part of the comment-create contract.
async fn record_mentions(pool: &sqlx::PgPool, comment_id: &str, author_id: &str, body: &str) {
    let handles = extract_mention_handles(body);
    if handles.is_empty() {
        return;
    }
    for handle in handles {
        let target: Result<Option<(String,)>, _> = sqlx::query_as(
            r#"
            SELECT id FROM users
             WHERE LOWER(REPLACE(display_name, ' ', '')) = $1
             LIMIT 1
            "#,
        )
        .bind(&handle)
        .fetch_optional(pool)
        .await;
        let user_id = match target {
            Ok(Some((id,))) => id,
            Ok(None) => continue,
            Err(e) => {
                tracing::warn!("mention lookup for @{handle} failed: {e:#}");
                continue;
            }
        };
        if user_id == author_id {
            continue;
        }
        let mention_id = new_id();
        let res = sqlx::query(
            r#"
            INSERT INTO comment_mentions (id, comment_id, mentioned_user_id)
            VALUES ($1, $2, $3)
            "#,
        )
        .bind(&mention_id)
        .bind(comment_id)
        .bind(&user_id)
        .execute(pool)
        .await;
        if let Err(e) = res {
            tracing::warn!("mention insert for @{handle} failed: {e:#}");
        }
    }
}

/// Log the real error server-side; the response body stays empty so no
/// driver or SQL detail reaches the client.
fn err_500(e: impl std::fmt::Display) -> (StatusCode, String) {
    tracing::error!("rule_comments db error: {e:#}");
    (StatusCode::INTERNAL_SERVER_ERROR, String::new())
}

/// Resolve the checklist and require `write` on its asset. 404 when the
/// checklist or asset is missing; bare 403 when the caller lacks write.
async fn require_write(
    state: &AppState,
    user: &AuthUser,
    checklist_id: &str,
) -> Result<db_checklists::ChecklistRow, (StatusCode, String)> {
    let checklist = db_checklists::get_checklist(state.pool.as_ref(), checklist_id)
        .await
        .map_err(err_500)?
        .ok_or_else(err_404)?;
    let asset = db_assets::get_asset(state.pool.as_ref(), &checklist.asset_id)
        .await
        .map_err(err_500)?
        .ok_or_else(err_404)?;
    if !asset_acl::user_can(state.pool.as_ref(), &asset.id, user, "write").await {
        return Err((StatusCode::FORBIDDEN, String::new()));
    }
    Ok(checklist)
}

/// `(checklist_id, author user_id)` of a comment, if it exists.
async fn comment_scope(
    pool: &sqlx::PgPool,
    comment_id: &str,
) -> Result<Option<(String, String)>, sqlx::Error> {
    sqlx::query_as("SELECT checklist_id, user_id FROM rule_comments WHERE id = $1")
        .bind(comment_id)
        .fetch_optional(pool)
        .await
}

/// Trim and validate a comment body: non-empty and within the same cap as
/// the other free-text rule fields.
fn validate_body(raw: &str) -> Result<&str, (StatusCode, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(err_400("Comment body cannot be empty"));
    }
    if trimmed.len() > crate::api::checklist_save::MAX_TEXT_BYTES {
        return Err(err_400("Comment body is too long"));
    }
    Ok(trimmed)
}

fn err_400(msg: &str) -> (StatusCode, String) {
    (StatusCode::BAD_REQUEST, msg.to_string())
}

fn err_403(msg: &str) -> (StatusCode, String) {
    (StatusCode::FORBIDDEN, msg.to_string())
}

fn err_404() -> (StatusCode, String) {
    (StatusCode::NOT_FOUND, "Not found".to_string())
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub struct RuleCommentRow {
    pub id: String,
    pub checklist_id: String,
    pub rule_id: String,
    pub user_id: String,
    pub user_name: String,
    pub body: String,
    pub created_at: DateTime<Utc>,
    pub edited_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReactionSummary {
    pub count: i64,
    pub mine: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReactionsBlock {
    // Snake-case wire keys match the request body's reaction value, the
    // ALLOWED_REACTIONS allowlist, and the frontend REACTION_TYPES keys.
    // Override the parent rename_all = camelCase explicitly on each.
    #[serde(rename = "thumbs_up")]
    pub thumbs_up: ReactionSummary,
    pub check: ReactionSummary,
    pub question: ReactionSummary,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleCommentWithReactions {
    pub id: String,
    pub checklist_id: String,
    pub rule_id: String,
    pub user_id: String,
    pub user_name: String,
    pub body: String,
    pub created_at: DateTime<Utc>,
    pub edited_at: Option<DateTime<Utc>>,
    pub reactions: ReactionsBlock,
}

#[derive(Debug, Deserialize)]
pub struct CommentBody {
    pub body: String,
}

#[derive(Debug, Deserialize)]
pub struct ReactionBody {
    pub reaction: String,
}

/// Allowed reaction-type values. The schema is open (TEXT) but the API
/// is the gatekeeper so that adding a new reaction type doesn't need a
/// migration.
const ALLOWED_REACTIONS: &[&str] = &["thumbs_up", "check", "question"];

fn is_allowed_reaction(value: &str) -> bool {
    ALLOWED_REACTIONS.contains(&value)
}

// ── List ───────────────────────────────────────────────────────────────────

#[derive(Debug, sqlx::FromRow)]
struct ListCommentRow {
    id: String,
    checklist_id: String,
    rule_id: String,
    user_id: String,
    user_name: String,
    body: String,
    created_at: DateTime<Utc>,
    edited_at: Option<DateTime<Utc>>,
    thumbs_up_count: Option<i64>,
    thumbs_up_mine: Option<bool>,
    check_count: Option<i64>,
    check_mine: Option<bool>,
    question_count: Option<i64>,
    question_mine: Option<bool>,
}

pub async fn list_handler(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Path((checklist_id, rule_id)): Path<(String, String)>,
) -> Result<Json<Vec<RuleCommentWithReactions>>, (StatusCode, String)> {
    let rows = sqlx::query_as::<_, ListCommentRow>(
        r#"
        SELECT c.id, c.checklist_id, c.rule_id, c.user_id,
               u.display_name AS user_name,
               c.body, c.created_at, c.edited_at,
               COUNT(r.*) FILTER (WHERE r.reaction = 'thumbs_up') AS thumbs_up_count,
               COALESCE(BOOL_OR(r.reaction = 'thumbs_up' AND r.user_id = $3), false) AS thumbs_up_mine,
               COUNT(r.*) FILTER (WHERE r.reaction = 'check') AS check_count,
               COALESCE(BOOL_OR(r.reaction = 'check' AND r.user_id = $3), false) AS check_mine,
               COUNT(r.*) FILTER (WHERE r.reaction = 'question') AS question_count,
               COALESCE(BOOL_OR(r.reaction = 'question' AND r.user_id = $3), false) AS question_mine
        FROM rule_comments c
        JOIN users u ON u.id = c.user_id
        LEFT JOIN comment_reactions r ON r.comment_id = c.id
        WHERE c.checklist_id = $1 AND c.rule_id = $2
        GROUP BY c.id, u.display_name
        ORDER BY c.created_at DESC
        "#,
    )
    .bind(&checklist_id)
    .bind(&rule_id)
    .bind(&user.id)
    .fetch_all(state.pool.as_ref())
    .await
    .map_err(err_500)?;

    let out: Vec<RuleCommentWithReactions> = rows
        .into_iter()
        .map(|r| RuleCommentWithReactions {
            id: r.id,
            checklist_id: r.checklist_id,
            rule_id: r.rule_id,
            user_id: r.user_id,
            user_name: r.user_name,
            body: r.body,
            created_at: r.created_at,
            edited_at: r.edited_at,
            reactions: ReactionsBlock {
                thumbs_up: ReactionSummary {
                    count: r.thumbs_up_count.unwrap_or(0),
                    mine: r.thumbs_up_mine.unwrap_or(false),
                },
                check: ReactionSummary {
                    count: r.check_count.unwrap_or(0),
                    mine: r.check_mine.unwrap_or(false),
                },
                question: ReactionSummary {
                    count: r.question_count.unwrap_or(0),
                    mine: r.question_mine.unwrap_or(false),
                },
            },
        })
        .collect();

    Ok(Json(out))
}

// ── Create ─────────────────────────────────────────────────────────────────

pub async fn create_handler(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Path((checklist_id, rule_id)): Path<(String, String)>,
    Json(body): Json<CommentBody>,
) -> Result<(StatusCode, Json<RuleCommentRow>), (StatusCode, String)> {
    let checklist = require_write(&state, &user, &checklist_id).await?;

    let mut stig = checklists::load_stig_json(&state, &checklist.stig_id)
        .await
        .map_err(|status| (status, String::new()))?;
    let known = checklists::take_rules(&mut stig)
        .iter()
        .any(|r| r.get("id").and_then(|v| v.as_str()) == Some(rule_id.as_str()));
    if !known {
        return Err(err_404());
    }

    let trimmed = validate_body(&body.body)?;

    let id = new_id();
    sqlx::query(
        r#"
        INSERT INTO rule_comments (id, checklist_id, rule_id, user_id, body)
        VALUES ($1, $2, $3, $4, $5)
        "#,
    )
    .bind(&id)
    .bind(&checklist_id)
    .bind(&rule_id)
    .bind(&user.id)
    .bind(trimmed)
    .execute(state.pool.as_ref())
    .await
    .map_err(err_500)?;

    // Best-effort: scan the body for @handles and record mention rows so
    // mentioned users see them in their Notifications bell. Failures here
    // are logged but do not surface to the caller.
    record_mentions(state.pool.as_ref(), &id, &user.id, trimmed).await;

    let row = sqlx::query_as::<_, RuleCommentRow>(
        r#"
        SELECT c.id, c.checklist_id, c.rule_id, c.user_id,
               u.display_name AS user_name,
               c.body, c.created_at, c.edited_at
        FROM rule_comments c
        JOIN users u ON u.id = c.user_id
        WHERE c.id = $1
        "#,
    )
    .bind(&id)
    .fetch_one(state.pool.as_ref())
    .await
    .map_err(err_500)?;

    Ok((StatusCode::CREATED, Json(row)))
}

// ── Update ─────────────────────────────────────────────────────────────────

pub async fn update_handler(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
    Json(body): Json<CommentBody>,
) -> Result<Json<RuleCommentRow>, (StatusCode, String)> {
    let (checklist_id, owner_id) = comment_scope(state.pool.as_ref(), &id)
        .await
        .map_err(err_500)?
        .ok_or_else(err_404)?;
    require_write(&state, &user, &checklist_id).await?;
    if owner_id != user.id {
        return Err(err_403("Only the author can edit this comment"));
    }

    let trimmed = validate_body(&body.body)?;

    sqlx::query(
        r#"
        UPDATE rule_comments
        SET body = $2, edited_at = NOW()
        WHERE id = $1
        "#,
    )
    .bind(&id)
    .bind(trimmed)
    .execute(state.pool.as_ref())
    .await
    .map_err(err_500)?;

    let row = sqlx::query_as::<_, RuleCommentRow>(
        r#"
        SELECT c.id, c.checklist_id, c.rule_id, c.user_id,
               u.display_name AS user_name,
               c.body, c.created_at, c.edited_at
        FROM rule_comments c
        JOIN users u ON u.id = c.user_id
        WHERE c.id = $1
        "#,
    )
    .bind(&id)
    .fetch_one(state.pool.as_ref())
    .await
    .map_err(err_500)?;

    Ok(Json(row))
}

// ── Delete ─────────────────────────────────────────────────────────────────

pub async fn delete_handler(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    let (checklist_id, owner_id) = comment_scope(state.pool.as_ref(), &id)
        .await
        .map_err(err_500)?
        .ok_or_else(err_404)?;
    require_write(&state, &user, &checklist_id).await?;
    if owner_id != user.id {
        return Err(err_403("Only the author can delete this comment"));
    }

    sqlx::query("DELETE FROM rule_comments WHERE id = $1")
        .bind(&id)
        .execute(state.pool.as_ref())
        .await
        .map_err(err_500)?;

    Ok(StatusCode::NO_CONTENT)
}

// ── Reactions ──────────────────────────────────────────────────────────────

/// POST /api/comments/:id/reactions — add the caller's reaction to a
/// comment. Idempotent (`ON CONFLICT DO NOTHING`). Requires `write` on the
/// asset (403), 404 if the comment doesn't exist, 400 on unknown reaction
/// type.
pub async fn add_reaction_handler(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Path(comment_id): Path<String>,
    Json(body): Json<ReactionBody>,
) -> Result<StatusCode, (StatusCode, String)> {
    // Resolving the comment also gives a clean 404 instead of an FK 500.
    let (checklist_id, _) = comment_scope(state.pool.as_ref(), &comment_id)
        .await
        .map_err(err_500)?
        .ok_or_else(err_404)?;
    require_write(&state, &user, &checklist_id).await?;
    if !is_allowed_reaction(&body.reaction) {
        return Err(err_400("Unknown reaction type"));
    }

    sqlx::query(
        r#"
        INSERT INTO comment_reactions (comment_id, user_id, reaction)
        VALUES ($1, $2, $3)
        ON CONFLICT DO NOTHING
        "#,
    )
    .bind(&comment_id)
    .bind(&user.id)
    .bind(&body.reaction)
    .execute(state.pool.as_ref())
    .await
    .map_err(err_500)?;

    Ok(StatusCode::NO_CONTENT)
}

/// DELETE /api/comments/:id/reactions/:reaction — remove the caller's
/// reaction. Requires `write` on the asset (403); 404 if the comment doesn't
/// exist. Idempotent (204 even if no reaction row matched).
pub async fn remove_reaction_handler(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Path((comment_id, reaction)): Path<(String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    let (checklist_id, _) = comment_scope(state.pool.as_ref(), &comment_id)
        .await
        .map_err(err_500)?
        .ok_or_else(err_404)?;
    require_write(&state, &user, &checklist_id).await?;
    if !is_allowed_reaction(&reaction) {
        return Err(err_400("Unknown reaction type"));
    }

    sqlx::query(
        r#"
        DELETE FROM comment_reactions
        WHERE comment_id = $1 AND user_id = $2 AND reaction = $3
        "#,
    )
    .bind(&comment_id)
    .bind(&user.id)
    .bind(&reaction)
    .execute(state.pool.as_ref())
    .await
    .map_err(err_500)?;

    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixtures::{
        app_state, auth, seed_acl, seed_asset, seed_checklist, seed_user, RULES, STIG_ID,
    };
    use sqlx::PgPool;

    async fn base(pool: &PgPool) -> (AppState, crate::test_fixtures::StigDir) {
        for u in ["owner", "writer", "reader", "nosy"] {
            seed_user(pool, u).await;
        }
        seed_asset(pool, "a1", "owner", false).await;
        seed_acl(pool, "a1", "writer", "write").await;
        seed_acl(pool, "a1", "reader", "read").await;
        seed_checklist(pool, "c1", "a1", STIG_ID).await;
        app_state(pool.clone())
    }

    async fn post(
        state: &AppState,
        user: AuthUser,
        text: &str,
    ) -> Result<(StatusCode, Json<RuleCommentRow>), (StatusCode, String)> {
        create_handler(
            State(state.clone()),
            Extension(user),
            Path(("c1".into(), RULES[0].into())),
            Json(CommentBody { body: text.into() }),
        )
        .await
    }

    async fn count(pool: &PgPool, table: &str) -> i64 {
        sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table}"))
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[test]
    fn err_500_hides_detail() {
        let (status, body) = err_500("secret detail");
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(body.is_empty());
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn create_requires_write(pool: PgPool) {
        let (state, _dir) = base(&pool).await;
        for u in ["nosy", "reader"] {
            let err = post(&state, auth(u, "author"), "hi").await.unwrap_err();
            assert_eq!(err, (StatusCode::FORBIDDEN, String::new()), "{u}");
        }
        assert_eq!(count(&pool, "rule_comments").await, 0);
        for u in [
            auth("owner", "author"),
            auth("writer", "author"),
            auth("x", "admin"),
        ] {
            if u.id == "x" {
                seed_user(&pool, "x").await;
            }
            let (status, _) = post(&state, u, "hi").await.unwrap();
            assert_eq!(status, StatusCode::CREATED);
        }
        assert_eq!(count(&pool, "rule_comments").await, 3);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn denied_create_records_no_mention(pool: PgPool) {
        let (state, _dir) = base(&pool).await;
        let err = post(&state, auth("nosy", "author"), "@owner hi")
            .await
            .unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        assert_eq!(count(&pool, "comment_mentions").await, 0);
        assert_eq!(count(&pool, "rule_comments").await, 0);
        let _ = post(&state, auth("writer", "author"), "@owner hi")
            .await
            .unwrap();
        assert_eq!(count(&pool, "comment_mentions").await, 1);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn create_missing_checklist_or_rule_is_404(pool: PgPool) {
        let (state, _dir) = base(&pool).await;
        let missing_cl = create_handler(
            State(state.clone()),
            Extension(auth("owner", "author")),
            Path(("nope".into(), RULES[0].into())),
            Json(CommentBody { body: "hi".into() }),
        )
        .await
        .unwrap_err();
        assert_eq!(missing_cl.0, StatusCode::NOT_FOUND);
        let missing_rule = create_handler(
            State(state.clone()),
            Extension(auth("owner", "author")),
            Path(("c1".into(), "SV-999r1_rule".into())),
            Json(CommentBody { body: "hi".into() }),
        )
        .await
        .unwrap_err();
        assert_eq!(missing_rule.0, StatusCode::NOT_FOUND);
        assert_eq!(count(&pool, "rule_comments").await, 0);
    }

    async fn react(
        state: &AppState,
        u: &str,
        id: &str,
    ) -> Result<StatusCode, (StatusCode, String)> {
        add_reaction_handler(
            State(state.clone()),
            Extension(auth(u, "author")),
            Path(id.into()),
            Json(ReactionBody {
                reaction: "check".into(),
            }),
        )
        .await
    }

    async fn unreact(
        state: &AppState,
        u: &str,
        id: &str,
    ) -> Result<StatusCode, (StatusCode, String)> {
        remove_reaction_handler(
            State(state.clone()),
            Extension(auth(u, "author")),
            Path((id.into(), "check".into())),
        )
        .await
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn reactions_require_write(pool: PgPool) {
        let (state, _dir) = base(&pool).await;
        let (_, Json(c)) = post(&state, auth("owner", "author"), "hi").await.unwrap();
        for u in ["nosy", "reader"] {
            assert_eq!(
                react(&state, u, &c.id).await.unwrap_err().0,
                StatusCode::FORBIDDEN
            );
            assert_eq!(
                unreact(&state, u, &c.id).await.unwrap_err().0,
                StatusCode::FORBIDDEN
            );
        }
        assert_eq!(count(&pool, "comment_reactions").await, 0);
        assert_eq!(
            react(&state, "writer", &c.id).await.unwrap(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(count(&pool, "comment_reactions").await, 1);
        // Denied removal leaves the row alone.
        assert!(unreact(&state, "nosy", &c.id).await.is_err());
        assert_eq!(count(&pool, "comment_reactions").await, 1);
        assert_eq!(
            unreact(&state, "writer", &c.id).await.unwrap(),
            StatusCode::NO_CONTENT
        );
        // Removing an absent reaction on a real comment stays 204.
        assert_eq!(
            unreact(&state, "writer", &c.id).await.unwrap(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            react(&state, "writer", "nope").await.unwrap_err().0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            unreact(&state, "writer", "nope").await.unwrap_err().0,
            StatusCode::NOT_FOUND
        );
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn edit_delete_require_author_and_write(pool: PgPool) {
        let (state, _dir) = base(&pool).await;
        let (_, Json(c)) = post(&state, auth("writer", "author"), "orig")
            .await
            .unwrap();
        let edit = |u: &'static str| {
            let state = state.clone();
            let id = c.id.clone();
            async move {
                update_handler(
                    State(state),
                    Extension(auth(u, "author")),
                    Path(id),
                    Json(CommentBody { body: "new".into() }),
                )
                .await
            }
        };
        let del = |u: &'static str| {
            let state = state.clone();
            let id = c.id.clone();
            async move { delete_handler(State(state), Extension(auth(u, "author")), Path(id)).await }
        };
        sqlx::query("DELETE FROM asset_acl WHERE asset_id = 'a1' AND user_id = 'writer'")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            edit("writer").await.unwrap_err(),
            (StatusCode::FORBIDDEN, String::new())
        );
        assert_eq!(
            del("writer").await.unwrap_err(),
            (StatusCode::FORBIDDEN, String::new())
        );
        let body: String = sqlx::query_scalar("SELECT body FROM rule_comments WHERE id = $1")
            .bind(&c.id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(body, "orig");
        seed_acl(&pool, "a1", "writer", "write").await;
        // Owner has write but is not the author.
        let e = edit("owner").await.unwrap_err();
        assert_eq!(e.0, StatusCode::FORBIDDEN);
        assert!(e.1.contains("author"));
        assert_eq!(del("owner").await.unwrap_err().0, StatusCode::FORBIDDEN);
        let _ = edit("writer").await.unwrap();
        assert_eq!(del("writer").await.unwrap(), StatusCode::NO_CONTENT);
        assert_eq!(count(&pool, "rule_comments").await, 0);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn missing_comment_edit_delete_are_404(pool: PgPool) {
        let (state, _dir) = base(&pool).await;
        let e = update_handler(
            State(state.clone()),
            Extension(auth("owner", "author")),
            Path("nope".into()),
            Json(CommentBody { body: "x".into() }),
        )
        .await
        .unwrap_err();
        assert_eq!(e.0, StatusCode::NOT_FOUND);
        let d = delete_handler(
            State(state.clone()),
            Extension(auth("owner", "author")),
            Path("nope".into()),
        )
        .await
        .unwrap_err();
        assert_eq!(d.0, StatusCode::NOT_FOUND);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn invalid_input_from_a_writer_is_400_and_writes_nothing(pool: PgPool) {
        let (state, _dir) = base(&pool).await;
        let w = || auth("writer", "author");
        assert_eq!(
            post(&state, w(), "   ").await.unwrap_err().0,
            StatusCode::BAD_REQUEST
        );
        let long = "x".repeat(crate::api::checklist_save::MAX_TEXT_BYTES + 1);
        assert_eq!(
            post(&state, w(), &long).await.unwrap_err().0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(count(&pool, "rule_comments").await, 0);
        let max = "x".repeat(crate::api::checklist_save::MAX_TEXT_BYTES);
        let (_, Json(c)) = post(&state, w(), &max).await.unwrap();
        // Oversized edit is rejected and leaves the body alone.
        let e = update_handler(
            State(state.clone()),
            Extension(w()),
            Path(c.id.clone()),
            Json(CommentBody { body: long }),
        )
        .await
        .unwrap_err();
        assert_eq!(e.0, StatusCode::BAD_REQUEST);
        let len: i32 = sqlx::query_scalar("SELECT LENGTH(body) FROM rule_comments WHERE id = $1")
            .bind(&c.id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(len as usize, max.len());
        // Unknown reaction values are 400 and write nothing.
        let r = add_reaction_handler(
            State(state.clone()),
            Extension(w()),
            Path(c.id.clone()),
            Json(ReactionBody {
                reaction: "fire".into(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(r.0, StatusCode::BAD_REQUEST);
        let r = remove_reaction_handler(
            State(state.clone()),
            Extension(w()),
            Path((c.id.clone(), "fire".into())),
        )
        .await
        .unwrap_err();
        assert_eq!(r.0, StatusCode::BAD_REQUEST);
        assert_eq!(count(&pool, "comment_reactions").await, 0);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn list_is_open(pool: PgPool) {
        let (state, _dir) = base(&pool).await;
        let _ = post(&state, auth("owner", "author"), "hi").await.unwrap();
        for u in [auth("nosy", "author"), auth("v", "viewer")] {
            let Json(rows) = list_handler(
                State(state.clone()),
                Extension(u),
                Path(("c1".into(), RULES[0].into())),
            )
            .await
            .unwrap();
            assert_eq!(rows.len(), 1);
        }
    }
}
