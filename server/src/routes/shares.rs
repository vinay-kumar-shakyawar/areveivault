//! Sharing single items by email, with people inside or outside the organization.
//!
//! The server only routes: it stores who an item is shared with and the share key sealed
//! to each recipient (a `KeyGrant` made by the sharer's client). It never sees the key.
//!
//! A share goes straight to the account that uses the address, the way a shared document
//! does: the recipient is told by email and finds the item under "Shared with me". When no
//! account uses the address yet, the share waits and is picked up when one is created with it.
//!
//! A whole project can be shared the same way (`vault_shares`): a standing rule that gives
//! the address an item share for every item in the vault, now and later.

use arevei_core::share::KeyGrant;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use super::items::{check_share_grant, store_share_grant};
use super::{bump_revision, item_json, normalize_email, nudge_orgs, share_recipient_orgs, vault_access, Body, ItemDbRow, ITEM_COLUMNS, P};
use crate::audit::{self, Actor, Event};
use crate::auth::{hash_token, new_token, AuthUser, ReqMeta};
use crate::error::{ApiResult, AppError};
use crate::state::{AppState, Tx};
use crate::{mail, ratelimit};

/// An acceptance link works this long after the share was made.
const CLAIM_TTL: i64 = 30 * 24 * 3600;
const MAX_SHARES_PER_ITEM: i64 = 50;
const MAX_PAYLOAD: usize = 1_500_000;

fn valid_role(role: &str) -> ApiResult<()> {
    if matches!(role, "viewer" | "editor") {
        Ok(())
    } else {
        Err(AppError::bad_request("role must be viewer or editor"))
    }
}

/// The item, locked, if the caller may manage who it is shared with. Returns (vault, share key version).
async fn shareable_item(tx: &mut Tx, user: &AuthUser, item_id: Uuid) -> ApiResult<(Uuid, i32)> {
    let row: Option<(Uuid, i32)> = sqlx::query_as("SELECT vault_id, share_key_version FROM items WHERE id = $1 AND deleted_at IS NULL FOR UPDATE")
        .bind(item_id)
        .fetch_optional(&mut **tx)
        .await?;
    let (vault_id, share_key_version) = row.ok_or_else(AppError::not_found)?;
    vault_access(tx, user, vault_id).await?.require_share()?;
    Ok((vault_id, share_key_version))
}

type ShareDbRow = (Uuid, Uuid, String, Option<Uuid>, String, i32, i64, String, Option<Value>, Option<String>);

/// Shares as listed to people who can see the item. Public keys only for accounts that have accepted.
pub const SHARE_SELECT: &str = "SELECT s.id, s.item_id, s.recipient_email, s.recipient_id, s.role, s.key_version, s.created_at,
            su.email, k.keyset->'public_keys', s.note
     FROM item_shares s
     JOIN users su ON su.id = s.shared_by
     LEFT JOIN users ru ON ru.id = s.recipient_id AND ru.status = 'active'
     LEFT JOIN keysets k ON k.user_id = ru.id";

pub fn share_json(r: &ShareDbRow) -> Value {
    json!({
        "id": r.0, "item_id": r.1, "recipient_email": r.2, "recipient_id": r.3, "role": r.4,
        "key_version": r.5, "created_at": r.6, "shared_by": r.7, "public_keys": r.8, "note": r.9,
    })
}

pub async fn shares_for_vaults(tx: &mut Tx, vault_ids: &[Uuid]) -> ApiResult<Vec<Value>> {
    let rows: Vec<ShareDbRow> = sqlx::query_as(&format!(
        "{SHARE_SELECT} JOIN items i ON i.id = s.item_id WHERE i.vault_id = ANY($1) ORDER BY s.created_at, s.id"
    ))
    .bind(vault_ids)
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows.iter().map(share_json).collect())
}

async fn one_share(tx: &mut Tx, share_id: Uuid) -> ApiResult<Value> {
    let row: ShareDbRow = sqlx::query_as(&format!("{SHARE_SELECT} WHERE s.id = $1")).bind(share_id).fetch_one(&mut **tx).await?;
    Ok(share_json(&row))
}

/// A share as its recipient sees it: id, item, role, shared at, key version, sealed key,
/// signature, grantor, sharer's email, grantor's public keys.
type IncomingShareRow = (Uuid, Uuid, String, i64, i32, String, String, Uuid, String, Value, Option<String>);

/// Items shared with `user`, with the grant that opens each. Read across organizations, so
/// every row is filtered on the recipient here, not by row-level security.
pub async fn shared_with_me(st: &AppState, user_id: Uuid) -> ApiResult<Vec<Value>> {
    let mut tx = st.system_tx().await?;
    let shares: Vec<IncomingShareRow> = sqlx::query_as(
        "SELECT s.id, s.item_id, s.role, s.created_at, s.key_version, s.wrapped, s.signature, s.grantor_id, su.email, gk.keyset->'public_keys',
                COALESCE(s.note, vs.note)
         FROM item_shares s
         LEFT JOIN vault_shares vs ON vs.id = s.vault_share_id
         JOIN items i ON i.id = s.item_id
         JOIN users su ON su.id = s.shared_by
         JOIN keysets gk ON gk.user_id = s.grantor_id
         WHERE s.recipient_id = $1 AND s.wrapped IS NOT NULL AND s.key_version = i.share_key_version AND i.deleted_at IS NULL
         ORDER BY s.created_at, s.id",
    )
    .bind(user_id)
    .fetch_all(&mut *tx)
    .await?;
    let ids: Vec<Uuid> = shares.iter().map(|s| s.1).collect();
    let items: Vec<ItemDbRow> = sqlx::query_as(&format!(
        "SELECT {ITEM_COLUMNS} FROM items WHERE id = ANY($1) AND id IN (SELECT item_id FROM item_shares WHERE recipient_id = $2)"
    ))
    .bind(&ids)
    .bind(user_id)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(shares
        .into_iter()
        .filter_map(|(id, item_id, role, created_at, key_version, wrapped, signature, grantor, shared_by, grantor_pk, note)| {
            let item = items.iter().find(|i| i.0 == item_id)?;
            Some(json!({
                "share_id": id, "role": role, "shared_by": shared_by, "shared_at": created_at, "note": note,
                "grant": {
                    "keyring_id": format!("item:{item_id}"), "key_version": key_version, "recipient_id": user_id,
                    "grantor_id": grantor, "wrapped": wrapped, "signature": signature,
                },
                "grantor_public_keys": grantor_pk,
                "item": item_json(item),
            }))
        })
        .collect())
}

fn accept_link(st: &AppState, token: &str) -> String {
    format!("{}/signin#share={token}", st.cfg.public_origin)
}

#[derive(Deserialize)]
pub struct CreateShareReq {
    email: String,
    role: String,
    /// A message for the recipient, written by the sharer (e.g. what the login is for). It is
    /// sent in the notification email and shown under "Shared with me", so it is plain text the
    /// server can read: the web app says so next to the field.
    #[serde(default)]
    note: Option<String>,
}

pub const MAX_NOTE_CHARS: usize = 500;

/// The sharer's note, trimmed; `None` when empty.
pub fn clean_note(note: Option<&str>) -> ApiResult<Option<String>> {
    let n = note.unwrap_or_default().trim();
    if n.is_empty() {
        return Ok(None);
    }
    if n.chars().count() > MAX_NOTE_CHARS {
        return Err(AppError::bad_request(format!("the note can be at most {MAX_NOTE_CHARS} characters")));
    }
    // Line breaks stay; every other control character goes.
    Ok(Some(n.chars().filter(|c| *c == '\n' || !c.is_control()).collect()))
}

fn access(role: &str, many: bool) -> &'static str {
    match (role == "editor", many) {
        (true, false) => "Can view and edit it",
        (false, false) => "Can view it",
        (true, true) => "Can view and edit them",
        (false, true) => "Can view them",
    }
}

pub async fn create_share(
    State(st): State<AppState>,
    user: AuthUser,
    meta: ReqMeta,
    P(item_id): P<Uuid>,
    Body(r): Body<CreateShareReq>,
) -> ApiResult<Json<Value>> {
    // This sends email to an address the caller chooses.
    ratelimit::ip(&st, &meta, "share").await?;
    let email = normalize_email(&r.email)?;
    valid_role(&r.role)?;
    let note = clean_note(r.note.as_deref())?;
    if email == user.email {
        return Err(AppError::bad_request("this item is already yours"));
    }
    let now = st.now();
    let mut tx = st.org_tx(user.org_id).await?;
    let (vault_id, share_key_version) = shareable_item(&mut tx, &user, item_id).await?;
    if share_key_version == 0 {
        return Err(AppError::conflict("the item has no share key yet"));
    }

    let account = account_for(&mut tx, &st, &email).await?;
    // Straight to the account that uses the address; nothing for them to confirm.
    let direct = account;
    let existing: Option<(Uuid, Option<Uuid>)> = sqlx::query_as("SELECT id, recipient_id FROM item_shares WHERE item_id = $1 AND recipient_email = $2")
        .bind(item_id)
        .bind(&email)
        .fetch_optional(&mut *tx)
        .await?;

    let mut claim_token = None;
    // Whether the recipient is told: a new share, or one they have not accepted yet.
    let mut notify = true;
    let share_id = match existing {
        // Sharing again with someone who has it only changes what they may do.
        Some((id, Some(_))) => {
            notify = false;
            sqlx::query("UPDATE item_shares SET role = $2, note = COALESCE($3, note) WHERE id = $1").bind(id).bind(&r.role).bind(&note).execute(&mut *tx).await?;
            id
        }
        // Not accepted yet (the link was lost or ran out): start it over.
        Some((id, None)) => {
            if direct.is_none() {
                claim_token = Some(new_token());
            }
            sqlx::query("UPDATE item_shares SET role = $2, recipient_id = $3, claim_hash = $4, shared_by = $5, created_at = $6, note = $7 WHERE id = $1")
                .bind(id)
                .bind(&r.role)
                .bind(direct)
                .bind(claim_token.as_deref().map(hash_token))
                .bind(user.user_id)
                .bind(now)
                .bind(&note)
                .execute(&mut *tx)
                .await?;
            id
        }
        None => {
            let (count,): (i64,) = sqlx::query_as("SELECT count(*) FROM item_shares WHERE item_id = $1").bind(item_id).fetch_one(&mut *tx).await?;
            if count >= MAX_SHARES_PER_ITEM {
                return Err(AppError::conflict("this item is shared with too many people"));
            }
            let id = Uuid::new_v4();
            if direct.is_none() {
                claim_token = Some(new_token());
            }
            sqlx::query(
                "INSERT INTO item_shares (id, org_id, item_id, recipient_email, recipient_id, role, shared_by, claim_hash, created_at, note)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
            )
            .bind(id)
            .bind(user.org_id)
            .bind(item_id)
            .bind(&email)
            .bind(direct)
            .bind(&r.role)
            .bind(user.user_id)
            .bind(claim_token.as_deref().map(hash_token))
            .bind(now)
            .bind(&note)
            .execute(&mut *tx)
            .await?;
            audit::record(&mut tx, &st, &Actor::from(&user, &meta), Event::new("item_share", "item", item_id).vault(vault_id)).await?;
            id
        }
    };
    let rev = bump_revision(&mut tx, user.org_id).await?;
    let share = one_share(&mut tx, share_id).await?;
    tx.commit().await?;
    st.publish(user.org_id, rev);

    if notify {
        let mut msg = match &claim_token {
            Some(_) => mail::Msg::new(format!("{} wants to share an item with you on Arevei Vault", user.email), "An item is waiting for you")
                .preheader(note.clone().unwrap_or_else(|| format!("{} wants to share an item from their vault with you.", user.email)))
                .p(format!("{} wants to share an item from their Arevei Vault with you.", user.email)),
            None => mail::Msg::new(format!("{} shared an item with you on Arevei Vault", user.email), "An item was shared with you")
                .preheader(note.clone().unwrap_or_else(|| format!("{} shared an item from their vault with you.", user.email)))
                .p(format!("{} shared an item from their Arevei Vault with you.", user.email)),
        };
        if let Some(n) = &note {
            msg = msg.note(&user.email, n);
        }
        msg = msg.facts([("Shared by", user.email.as_str()), ("Access", access(&r.role, false))]);
        msg = match &claim_token {
            Some(token) => msg
                .p("Create a free Arevei Vault account with this email address and the item is waiting under \"Shared with me\".")
                .button("Create your free account", accept_link(&st, token))
                .small("The item stays encrypted end to end: only you and the sender can open it. If you do not know the sender, ignore this email."),
            None => msg
                .p("It is under \"Shared with me\" in your vault.")
                .button("Open Shared with me", format!("{}/signin", st.cfg.public_origin))
                .small("The item stays encrypted end to end: only you and the people it is shared with can open it."),
        };
        mail::send_to_user(&st, &email, msg);
    }
    Ok(Json(share))
}

#[derive(Deserialize)]
pub struct UpdateShareReq {
    #[serde(default)]
    role: Option<String>,
    /// The item's share key, sealed to the recipient by the caller's client.
    #[serde(default)]
    grant: Option<KeyGrant>,
}

pub async fn update_share(
    State(st): State<AppState>,
    user: AuthUser,
    meta: ReqMeta,
    P((item_id, share_id)): P<(Uuid, Uuid)>,
    Body(r): Body<UpdateShareReq>,
) -> ApiResult<Json<Value>> {
    let mut tx = st.org_tx(user.org_id).await?;
    let (vault_id, share_key_version) = shareable_item(&mut tx, &user, item_id).await?;
    let (recipient,): (Option<Uuid>,) = sqlx::query_as("SELECT recipient_id FROM item_shares WHERE id = $1 AND item_id = $2 FOR UPDATE")
        .bind(share_id)
        .bind(item_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(AppError::not_found)?;
    if let Some(role) = &r.role {
        valid_role(role)?;
        sqlx::query("UPDATE item_shares SET role = $2 WHERE id = $1").bind(share_id).bind(role).execute(&mut *tx).await?;
        audit::record(&mut tx, &st, &Actor::from(&user, &meta), Event::new("item_share_role", "item", item_id).vault(vault_id)).await?;
    }
    if let Some(g) = &r.grant {
        check_share_grant(g, item_id, share_key_version, recipient, user.user_id)?;
        store_share_grant(&mut tx, share_id, g, user.user_id).await?;
    }
    let rev = bump_revision(&mut tx, user.org_id).await?;
    let share = one_share(&mut tx, share_id).await?;
    let orgs = share_recipient_orgs(&mut tx, item_id, user.org_id).await?;
    tx.commit().await?;
    st.publish(user.org_id, rev);
    nudge_orgs(&st, &orgs).await?;
    Ok(Json(share))
}

pub async fn delete_share(
    State(st): State<AppState>,
    user: AuthUser,
    meta: ReqMeta,
    P((item_id, share_id)): P<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let mut tx = st.org_tx(user.org_id).await?;
    let (vault_id, _) = shareable_item(&mut tx, &user, item_id).await?;
    let orgs = share_recipient_orgs(&mut tx, item_id, user.org_id).await?;
    let gone: Option<(String, Option<Uuid>)> =
        sqlx::query_as("DELETE FROM item_shares WHERE id = $1 AND item_id = $2 RETURNING recipient_email, recipient_id")
            .bind(share_id)
            .bind(item_id)
            .fetch_optional(&mut *tx)
            .await?;
    let (email, recipient) = gone.ok_or_else(AppError::not_found)?;
    let rev = bump_revision(&mut tx, user.org_id).await?;
    audit::record(&mut tx, &st, &Actor::from(&user, &meta), Event::new("item_unshare", "item", item_id).vault(vault_id)).await?;
    tx.commit().await?;
    st.publish(user.org_id, rev);
    nudge_orgs(&st, &orgs).await?;
    // Someone who never accepted has nothing to lose and hears nothing more.
    if recipient.is_some() {
        mail::send_to_user(
            &st,
            &email,
            mail::Msg::new(format!("{} stopped sharing an item with you on Arevei Vault", user.email), "An item is no longer shared with you")
                .p(format!("{} no longer shares one of their Arevei Vault items with you. It is gone from \"Shared with me\".", user.email))
                .small("If you still need it, ask the sender to share it again."),
        );
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct ClaimReq {
    token: String,
}

/// The recipient opened the emailed link while signed in: the share becomes theirs, their
/// address counts as verified, and anything else waiting for that address comes along.
pub async fn claim(State(st): State<AppState>, user: AuthUser, meta: ReqMeta, Body(r): Body<ClaimReq>) -> ApiResult<Json<Value>> {
    ratelimit::ip(&st, &meta, "share-claim").await?;
    let now = st.now();
    let mut tx = st.system_tx().await?;
    let row: Option<(String, i64)> =
        sqlx::query_as("SELECT recipient_email, created_at FROM item_shares WHERE claim_hash = $1 AND recipient_id IS NULL FOR UPDATE")
            .bind(hash_token(&r.token))
            .fetch_optional(&mut *tx)
            .await?;
    let Some((email, _)) = row.filter(|(_, created)| now - created <= CLAIM_TTL) else {
        return Err(AppError::bad_request("This link has expired or was already used. Ask the sender to share the item again."));
    };
    if email != user.email {
        return Err(AppError::forbidden(format!("This item was shared with {email}. Sign in to that account to accept it.")));
    }
    sqlx::query("UPDATE users SET email_verified_at = COALESCE(email_verified_at, $2) WHERE id = $1")
        .bind(user.user_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    let orgs = attach_pending(&mut tx, user.user_id, &email, now).await?;
    tx.commit().await?;
    // The sharers' clients hand over the keys on their next sync.
    nudge_orgs(&st, &orgs).await?;
    Ok(Json(json!({ "accepted": true })))
}

/// Gives every share still waiting for `email` to the (verified) account. Returns the
/// organizations of the items, whose clients now have a key to hand over.
pub async fn attach_pending(tx: &mut Tx, user_id: Uuid, email: &str, now: i64) -> ApiResult<Vec<Uuid>> {
    let rows: Vec<(Uuid,)> = sqlx::query_as(
        "UPDATE item_shares SET recipient_id = $1, claim_hash = NULL
         WHERE recipient_email = $2 AND recipient_id IS NULL AND created_at >= $3 RETURNING org_id",
    )
    .bind(user_id)
    .bind(email)
    .bind(now - CLAIM_TTL)
    .fetch_all(&mut **tx)
    .await?;
    let mut orgs: Vec<Uuid> = rows.into_iter().map(|r| r.0).collect();
    orgs.sort();
    orgs.dedup();
    Ok(orgs)
}

/// The active account that uses `email`, if any. Without one, sharing only works on a server
/// where the recipient can create an account.
async fn account_for(tx: &mut Tx, st: &AppState, email: &str) -> ApiResult<Option<Uuid>> {
    let account: Option<(Uuid,)> =
        sqlx::query_as("SELECT id FROM users WHERE email = $1 AND status = 'active'").bind(email).fetch_optional(&mut **tx).await?;
    if account.is_none() && !st.cfg.allow_signup {
        return Err(AppError::bad_request("no Arevei Vault account uses this email address"));
    }
    Ok(account.map(|a| a.0))
}

// ---------------------------------------------------------------- whole projects

/// Brings an item's shares in line with the project shares of the vault it is in: called
/// when an item is created in a vault or moved into it.
pub async fn apply_vault_shares(tx: &mut Tx, item_id: Uuid, vault_id: Uuid, now: i64) -> ApiResult<()> {
    sqlx::query(
        "DELETE FROM item_shares WHERE item_id = $1 AND vault_share_id IS NOT NULL
           AND vault_share_id NOT IN (SELECT id FROM vault_shares WHERE vault_id = $2)",
    )
    .bind(item_id)
    .bind(vault_id)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO item_shares (id, org_id, item_id, recipient_email, recipient_id, role, shared_by, created_at, vault_share_id)
         SELECT gen_random_uuid(), vs.org_id, $1, vs.recipient_email, u.id, vs.role, vs.shared_by, $3, vs.id
         FROM vault_shares vs LEFT JOIN users u ON u.email = vs.recipient_email AND u.status = 'active'
         WHERE vs.vault_id = $2
         ON CONFLICT (item_id, recipient_email) DO NOTHING",
    )
    .bind(item_id)
    .bind(vault_id)
    .bind(now)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

type VaultShareRow = (Uuid, Uuid, String, String, i64, String, bool, Option<String>);

const VAULT_SHARE_SELECT: &str = "SELECT vs.id, vs.vault_id, vs.recipient_email, vs.role, vs.created_at, su.email,
            EXISTS (SELECT 1 FROM users ru WHERE ru.email = vs.recipient_email AND ru.status = 'active'), vs.note
     FROM vault_shares vs JOIN users su ON su.id = vs.shared_by";

fn vault_share_json(r: &VaultShareRow) -> Value {
    json!({
        "id": r.0, "vault_id": r.1, "recipient_email": r.2, "role": r.3, "created_at": r.4,
        "shared_by": r.5, "has_account": r.6, "note": r.7,
    })
}

/// Project shares of the vaults a member can see (part of every sync).
pub async fn vault_shares_for(tx: &mut Tx, vault_ids: &[Uuid]) -> ApiResult<Vec<Value>> {
    let rows: Vec<VaultShareRow> =
        sqlx::query_as(&format!("{VAULT_SHARE_SELECT} WHERE vs.vault_id = ANY($1) ORDER BY vs.created_at, vs.id"))
            .bind(vault_ids)
            .fetch_all(&mut **tx)
            .await?;
    Ok(rows.iter().map(vault_share_json).collect())
}

/// Organizations (other than the vault's) of the accounts a vault's items are shared with.
async fn vault_recipient_orgs(tx: &mut Tx, vault_id: Uuid, own_org: Uuid) -> ApiResult<Vec<Uuid>> {
    let rows: Vec<(Uuid,)> = sqlx::query_as(
        "SELECT DISTINCT u.org_id FROM item_shares s JOIN items i ON i.id = s.item_id JOIN users u ON u.id = s.recipient_id
         WHERE i.vault_id = $1 AND u.org_id <> $2",
    )
    .bind(vault_id)
    .bind(own_org)
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows.into_iter().map(|r| r.0).collect())
}

/// Share every item of a vault with an address, now and from here on. Sharing again with
/// the same address changes what they may do.
pub async fn create_vault_share(
    State(st): State<AppState>,
    user: AuthUser,
    meta: ReqMeta,
    P(vault_id): P<Uuid>,
    Body(r): Body<CreateShareReq>,
) -> ApiResult<Json<Value>> {
    ratelimit::ip(&st, &meta, "share").await?;
    let email = normalize_email(&r.email)?;
    valid_role(&r.role)?;
    let note = clean_note(r.note.as_deref())?;
    if email == user.email {
        return Err(AppError::bad_request("this project is already yours"));
    }
    let now = st.now();
    let mut tx = st.org_tx(user.org_id).await?;
    vault_access(&mut tx, &user, vault_id).await?.require_share()?;
    let account = account_for(&mut tx, &st, &email).await?;

    let existing: Option<(Uuid,)> = sqlx::query_as("SELECT id FROM vault_shares WHERE vault_id = $1 AND recipient_email = $2 FOR UPDATE")
        .bind(vault_id)
        .bind(&email)
        .fetch_optional(&mut *tx)
        .await?;
    let (share_id, new) = match existing {
        Some((id,)) => {
            sqlx::query("UPDATE vault_shares SET role = $2, note = COALESCE($3, note) WHERE id = $1").bind(id).bind(&r.role).bind(&note).execute(&mut *tx).await?;
            (id, false)
        }
        None => {
            let id = Uuid::new_v4();
            sqlx::query("INSERT INTO vault_shares (id, org_id, vault_id, recipient_email, role, shared_by, created_at, note) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)")
                .bind(id)
                .bind(user.org_id)
                .bind(vault_id)
                .bind(&email)
                .bind(&r.role)
                .bind(user.user_id)
                .bind(now)
                .bind(&note)
                .execute(&mut *tx)
                .await?;
            (id, true)
        }
    };
    // Every item in the vault: one that was already shared with them one by one joins the rule.
    sqlx::query(
        "INSERT INTO item_shares (id, org_id, item_id, recipient_email, recipient_id, role, shared_by, created_at, vault_share_id)
         SELECT gen_random_uuid(), i.org_id, i.id, $2, $3, $4, $5, $6, $7 FROM items i WHERE i.vault_id = $1 AND i.deleted_at IS NULL
         ON CONFLICT (item_id, recipient_email) DO UPDATE SET role = EXCLUDED.role, vault_share_id = EXCLUDED.vault_share_id",
    )
    .bind(vault_id)
    .bind(&email)
    .bind(account)
    .bind(&r.role)
    .bind(user.user_id)
    .bind(now)
    .bind(share_id)
    .execute(&mut *tx)
    .await?;
    let (items,): (i64,) = sqlx::query_as("SELECT count(*) FROM item_shares WHERE vault_share_id = $1").bind(share_id).fetch_one(&mut *tx).await?;
    if new {
        audit::record(&mut tx, &st, &Actor::from(&user, &meta), Event::new("vault_share", "vault", vault_id).vault(vault_id)).await?;
    }
    let rev = bump_revision(&mut tx, user.org_id).await?;
    let row: VaultShareRow = sqlx::query_as(&format!("{VAULT_SHARE_SELECT} WHERE vs.id = $1")).bind(share_id).fetch_one(&mut *tx).await?;
    let orgs = vault_recipient_orgs(&mut tx, vault_id, user.org_id).await?;
    tx.commit().await?;
    st.publish(user.org_id, rev);
    nudge_orgs(&st, &orgs).await?;

    if new {
        let count = format!("{items} {}", if items == 1 { "item" } else { "items" });
        let mut msg = mail::Msg::new(format!("{} shared a project with you on Arevei Vault", user.email), "A project was shared with you")
            .preheader(note.clone().unwrap_or_else(|| format!("{} shared a project ({count}) with you.", user.email)))
            .p(format!("{} shared a project from their Arevei Vault with you. Items added to it later are shared with you too.", user.email));
        if let Some(n) = &note {
            msg = msg.note(&user.email, n);
        }
        msg = msg.facts([("Shared by", user.email.clone()), ("Items", count), ("Access", access(&r.role, true).to_string())]);
        msg = if account.is_some() {
            msg.p("The items are under \"Shared with me\" in your vault.").button("Open Shared with me", format!("{}/signin", st.cfg.public_origin))
        } else {
            msg.p("Create a free Arevei Vault account with this email address and the items are waiting under \"Shared with me\".")
                .button("Create your free account", format!("{}/signin", st.cfg.public_origin))
        };
        mail::send_to_user(&st, &email, msg.small("Everything stays encrypted end to end. If you do not know the sender, ignore this email."));
    }
    Ok(Json(vault_share_json(&row)))
}

/// Stop sharing a project with an address: the rule and every item share it made go.
pub async fn delete_vault_share(
    State(st): State<AppState>,
    user: AuthUser,
    meta: ReqMeta,
    P((vault_id, share_id)): P<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let mut tx = st.org_tx(user.org_id).await?;
    vault_access(&mut tx, &user, vault_id).await?.require_share()?;
    let orgs = vault_recipient_orgs(&mut tx, vault_id, user.org_id).await?;
    sqlx::query("DELETE FROM item_shares WHERE vault_share_id = $1 AND item_id IN (SELECT id FROM items WHERE vault_id = $2)")
        .bind(share_id)
        .bind(vault_id)
        .execute(&mut *tx)
        .await?;
    let gone: Option<(String,)> = sqlx::query_as("DELETE FROM vault_shares WHERE id = $1 AND vault_id = $2 RETURNING recipient_email")
        .bind(share_id)
        .bind(vault_id)
        .fetch_optional(&mut *tx)
        .await?;
    let (email,) = gone.ok_or_else(AppError::not_found)?;
    let rev = bump_revision(&mut tx, user.org_id).await?;
    audit::record(&mut tx, &st, &Actor::from(&user, &meta), Event::new("vault_unshare", "vault", vault_id).vault(vault_id)).await?;
    tx.commit().await?;
    st.publish(user.org_id, rev);
    nudge_orgs(&st, &orgs).await?;
    mail::send_to_user(
        &st,
        &email,
        mail::Msg::new(format!("{} stopped sharing a project with you on Arevei Vault", user.email), "A project is no longer shared with you")
            .p(format!("{} no longer shares one of their Arevei Vault projects with you. Its items are gone from \"Shared with me\".", user.email))
            .small("If you still need them, ask the sender to share the project again."),
    );
    Ok(StatusCode::NO_CONTENT)
}

/// The recipient removes an item from their own "Shared with me".
pub async fn leave_share(State(st): State<AppState>, user: AuthUser, meta: ReqMeta, P(share_id): P<Uuid>) -> ApiResult<StatusCode> {
    let mut tx = st.system_tx().await?;
    let gone: Option<(Uuid, Uuid)> = sqlx::query_as("DELETE FROM item_shares WHERE id = $1 AND recipient_id = $2 RETURNING org_id, item_id")
        .bind(share_id)
        .bind(user.user_id)
        .fetch_optional(&mut *tx)
        .await?;
    let (org_id, item_id) = gone.ok_or_else(AppError::not_found)?;
    let rev = bump_revision(&mut tx, org_id).await?;
    let actor = Actor { org_id, user_id: Some(user.user_id), device_id: Some(user.device_id), ip: meta.ip.clone(), user_agent: meta.user_agent.clone() };
    audit::record(&mut tx, &st, &actor, Event::new("item_share_leave", "item", item_id)).await?;
    tx.commit().await?;
    st.publish(org_id, rev);
    if org_id != user.org_id {
        nudge_orgs(&st, &[user.org_id]).await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct PutSharedItemReq {
    version: i64,
    wrapped_key: String,
    payload: String,
    expected_version: i64,
}

/// An editor writes a new version of an item shared with them. They hold its share key, not
/// the vault key, so the vault, the share key and its version stay exactly as they are.
pub async fn put_shared_item(
    State(st): State<AppState>,
    user: AuthUser,
    meta: ReqMeta,
    P(id): P<Uuid>,
    Body(r): Body<PutSharedItemReq>,
) -> ApiResult<Json<Value>> {
    if r.payload.len() > MAX_PAYLOAD || r.wrapped_key.len() > 1024 {
        return Err(AppError::bad_request("item too large"));
    }
    let now = st.now();
    let mut tx = st.system_tx().await?;
    let share: Option<(String, i32)> = sqlx::query_as("SELECT role, key_version FROM item_shares WHERE item_id = $1 AND recipient_id = $2")
        .bind(id)
        .bind(user.user_id)
        .fetch_optional(&mut *tx)
        .await?;
    // No share: the item does not exist as far as this caller is concerned.
    let (role, key_version) = share.ok_or_else(AppError::not_found)?;
    let cur: ItemDbRow = sqlx::query_as(&format!("SELECT {ITEM_COLUMNS} FROM items WHERE id = $1 AND deleted_at IS NULL FOR UPDATE"))
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(AppError::not_found)?;
    if role != "editor" {
        return Err(AppError::forbidden("this item was shared with you to view, not to edit"));
    }
    if key_version != cur.13 || cur.13 == 0 {
        return Err(AppError::conflict("sharing of this item changed; sync and retry"));
    }
    if r.expected_version != cur.2 {
        return Err(AppError::conflict_with(item_json(&cur)));
    }
    if r.version != cur.2 + 1 {
        return Err(AppError::bad_request("version must be expected_version + 1"));
    }
    let (org_id,): (Uuid,) = sqlx::query_as("SELECT org_id FROM items WHERE id = $1").bind(id).fetch_one(&mut *tx).await?;
    let rev = bump_revision(&mut tx, org_id).await?;
    let row: ItemDbRow = sqlx::query_as(&format!(
        "UPDATE items SET version = $2, wrapped_key = $3, payload = $4, revision = $5, updated_at = $6, updated_by = $7
         WHERE id = $1 RETURNING {ITEM_COLUMNS}"
    ))
    .bind(id)
    .bind(r.version)
    .bind(&r.wrapped_key)
    .bind(&r.payload)
    .bind(rev)
    .bind(now)
    .bind(user.user_id)
    .fetch_one(&mut *tx)
    .await?;
    let actor = Actor { org_id, user_id: Some(user.user_id), device_id: Some(user.device_id), ip: meta.ip.clone(), user_agent: meta.user_agent.clone() };
    audit::record(&mut tx, &st, &actor, Event::new("item_update", "item", id).vault(cur.1)).await?;
    // Everyone else it is shared with, and the editor's own other devices.
    let mut orgs = share_recipient_orgs(&mut tx, id, org_id).await?;
    tx.commit().await?;
    st.publish(org_id, rev);
    if user.org_id != org_id && !orgs.contains(&user.org_id) {
        orgs.push(user.org_id);
    }
    nudge_orgs(&st, &orgs).await?;
    Ok(Json(item_json(&row)))
}
