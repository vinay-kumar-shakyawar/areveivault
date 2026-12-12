use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use super::{bump_revision, normalize_email, nudge_orgs, Body, P};
use crate::audit::{self, Actor, Event};
use crate::auth::{AuthUser, ReqMeta};
use crate::error::{ApiResult, AppError};
use crate::state::AppState;
use crate::{attachments_fs, mail};

pub async fn keyset(State(st): State<AppState>, user: AuthUser) -> ApiResult<Json<Value>> {
    let (ks,): (Value,) = sqlx::query_as("SELECT keyset FROM keysets WHERE user_id = $1").bind(user.user_id).fetch_one(&st.db).await?;
    Ok(Json(ks))
}

pub async fn get_prefs(State(st): State<AppState>, user: AuthUser) -> ApiResult<Json<Value>> {
    let row: Option<(String,)> = sqlx::query_as("SELECT blob FROM user_prefs WHERE user_id = $1").bind(user.user_id).fetch_optional(&st.db).await?;
    Ok(Json(json!({ "blob": row.map(|r| r.0) })))
}

#[derive(Deserialize)]
pub struct PrefsReq {
    blob: String,
}

pub async fn put_prefs(State(st): State<AppState>, user: AuthUser, Body(r): Body<PrefsReq>) -> ApiResult<Json<Value>> {
    if r.blob.len() > 256 * 1024 {
        return Err(AppError::bad_request("preferences too large"));
    }
    sqlx::query(
        "INSERT INTO user_prefs (user_id, blob, updated_at) VALUES ($1,$2,$3)
         ON CONFLICT (user_id) DO UPDATE SET blob = EXCLUDED.blob, updated_at = EXCLUDED.updated_at",
    )
    .bind(user.user_id)
    .bind(&r.blob)
    .bind(st.now())
    .execute(&st.db)
    .await?;
    Ok(Json(json!({ "blob": r.blob })))
}

pub async fn devices(State(st): State<AppState>, user: AuthUser) -> ApiResult<Json<Value>> {
    let rows: Vec<(Uuid, String, i64, i64)> =
        sqlx::query_as("SELECT id, name, created_at, last_seen_at FROM devices WHERE user_id = $1 ORDER BY last_seen_at DESC")
            .bind(user.user_id)
            .fetch_all(&st.db)
            .await?;
    Ok(Json(json!(rows
        .into_iter()
        .map(|(id, name, created_at, last_seen_at)| json!({
            "id": id, "name": name, "created_at": created_at, "last_seen_at": last_seen_at,
            "current": id == user.device_id,
        }))
        .collect::<Vec<_>>())))
}

pub async fn revoke_device(State(st): State<AppState>, user: AuthUser, P(id): P<Uuid>) -> ApiResult<StatusCode> {
    let r = sqlx::query("DELETE FROM devices WHERE id = $1 AND user_id = $2").bind(id).bind(user.user_id).execute(&st.db).await?;
    if r.rows_affected() == 0 {
        return Err(AppError::not_found());
    }
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------------ phone number

#[derive(Deserialize)]
pub struct PhoneReq {
    phone: String,
}

/// Set or clear the primary phone number support uses to confirm who someone is.
pub async fn put_phone(State(st): State<AppState>, user: AuthUser, meta: ReqMeta, Body(r): Body<PhoneReq>) -> ApiResult<Json<Value>> {
    let phone = super::auth::normalize_phone(&r.phone)?;
    sqlx::query("UPDATE users SET phone = $2, phone_verified_at = NULL WHERE id = $1 AND (phone IS DISTINCT FROM $2)")
        .bind(user.user_id)
        .bind(&phone)
        .execute(&st.db)
        .await?;
    super::auth::audit_auth_event(&st, user.user_id, "account_phone_change", &meta).await?;
    Ok(Json(json!({ "phone": phone })))
}

// ------------------------------------------------------------------ account deletion

#[derive(Deserialize)]
pub struct DeleteAccountReq {
    /// A fresh password step (`mfa_token`), as for every other sensitive change.
    proof: String,
    /// The account's email address, typed again by the person.
    confirm_email: String,
}

/// Deletes the signed-in account for good.
///
/// - Alone in its organization (the usual personal account): everything in the organization
///   goes, every item, project, client, share and attachment.
/// - In a team: the Personal Vault and everything in it go; projects, and the items the person
///   added to them, stay with the team. The last owner of a team with other members has to make
///   someone else an owner first.
///
/// Either way every secret the server holds for the account (OPAQUE record, keyset, two-step
/// seed, backup and recovery codes, preferences, sessions) is erased, items shared with the
/// account are dropped, and the email address is freed. The `users` row stays with a
/// placeholder address, because the append-only audit log and team items point at it.
pub async fn delete_account(State(st): State<AppState>, user: AuthUser, meta: ReqMeta, Body(r): Body<DeleteAccountReq>) -> ApiResult<StatusCode> {
    if normalize_email(&r.confirm_email).ok().as_deref() != Some(user.email.as_str()) {
        return Err(AppError::bad_request("Type your account's email address to confirm."));
    }
    super::recovery::require_password_proof(&st, &user, &r.proof).await?;
    let now = st.now();
    let me = user.user_id;
    let org = user.org_id;
    let mut tx = st.system_tx().await?;

    let (others,): (i64,) = sqlx::query_as("SELECT count(*) FROM org_memberships WHERE org_id = $1 AND user_id <> $2 AND status <> 'disabled'")
        .bind(org)
        .bind(me)
        .fetch_one(&mut *tx)
        .await?;
    if others > 0 && user.role == "owner" {
        let (owners,): (i64,) = sqlx::query_as(
            "SELECT count(*) FROM org_memberships WHERE org_id = $1 AND user_id <> $2 AND role = 'owner' AND status = 'active'",
        )
        .bind(org)
        .bind(me)
        .fetch_one(&mut *tx)
        .await?;
        if owners == 0 {
            return Err(AppError::conflict(
                "You are the only owner of a team with other members. Make another member an owner under Admin > Members first, or remove the other members.",
            ));
        }
    }
    let alone = others == 0;
    let rev = bump_revision(&mut tx, org).await?;

    // The items that go: the whole organization's when alone, otherwise the Personal Vault's.
    let items: Vec<(Uuid, Uuid)> = if alone {
        sqlx::query_as("SELECT id, vault_id FROM items WHERE org_id = $1").bind(org).fetch_all(&mut *tx).await?
    } else {
        sqlx::query_as("SELECT id, vault_id FROM items WHERE vault_id = $1").bind(me).fetch_all(&mut *tx).await?
    };
    let ids: Vec<Uuid> = items.iter().map(|i| i.0).collect();
    // Other organizations to tell: people these items were shared with, and people who shared items with me.
    let mut orgs: Vec<Uuid> = sqlx::query_as::<_, (Uuid,)>(
        "SELECT DISTINCT u.org_id FROM item_shares s JOIN users u ON u.id = s.recipient_id WHERE s.item_id = ANY($1)
         UNION SELECT DISTINCT s.org_id FROM item_shares s WHERE s.recipient_id = $2 OR s.recipient_email = $3
         UNION SELECT DISTINCT vs.org_id FROM vault_shares vs WHERE vs.recipient_email = $3",
    )
    .bind(&ids)
    .bind(me)
    .bind(&user.email)
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .map(|r| r.0)
    .filter(|o| *o != org)
    .collect();
    orgs.sort();
    orgs.dedup();

    let files = super::items::purge_items(&mut tx, org, &items, rev, now).await?;
    // Shares with this account or its address, from anyone.
    sqlx::query("DELETE FROM item_shares WHERE recipient_id = $1 OR recipient_email = $2").bind(me).bind(&user.email).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM vault_shares WHERE recipient_email = $1").bind(&user.email).execute(&mut *tx).await?;
    if alone {
        for table in ["vault_shares", "key_grants", "vault_permissions", "invites"] {
            sqlx::query(&format!("DELETE FROM {table} WHERE org_id = $1")).bind(org).execute(&mut *tx).await?;
        }
        sqlx::query("DELETE FROM vaults WHERE org_id = $1").bind(org).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM clients WHERE org_id = $1").bind(org).execute(&mut *tx).await?;
    } else {
        sqlx::query("DELETE FROM key_grants WHERE keyring_id = $1 OR recipient_id = $2").bind(me.to_string()).bind(me).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM vault_permissions WHERE user_id = $1").bind(me).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM vaults WHERE id = $1 AND owner_user_id = $1").bind(me).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM invites WHERE created_by = $1 AND used_at IS NULL").bind(me).execute(&mut *tx).await?;
    }
    sqlx::query("UPDATE org_memberships SET status = 'disabled', cert = NULL WHERE user_id = $1").bind(me).execute(&mut *tx).await?;
    for table in ["sessions", "devices", "opaque_records", "keysets", "mfa_totp", "mfa_backup_codes", "mfa_resets", "recovery_keys", "user_prefs"] {
        sqlx::query(&format!("DELETE FROM {table} WHERE user_id = $1")).bind(me).execute(&mut *tx).await?;
    }
    sqlx::query(
        "UPDATE users SET email = $2, status = 'disabled', phone = NULL, phone_verified_at = NULL, email_verified_at = NULL, deleted_at = $3
         WHERE id = $1",
    )
    .bind(me)
    .bind(format!("deleted-{me}@deleted.invalid"))
    .bind(now)
    .execute(&mut *tx)
    .await?;
    audit::record(&mut tx, &st, &Actor::from(&user, &meta), Event::new("account_delete", "user", me)).await?;
    tx.commit().await?;

    attachments_fs::remove_all(&st, org, &files).await;
    st.publish(org, rev);
    nudge_orgs(&st, &orgs).await?;
    let what = if alone {
        "Your account and everything in it were deleted: every item, project, attachment and share."
    } else {
        "Your account and your Personal Vault were deleted. Projects you worked on stay with your team."
    };
    mail::send_to_user(
        &st,
        &user.email,
        mail::Msg::new("Your Arevei Vault account was deleted", "Your account was deleted")
            .preheader("This cannot be undone.")
            .p(what)
            .p("Every key the server held for you was erased, you were signed out everywhere, and this email address is free to use again. This cannot be undone.")
            .p("Thank you for using Arevei Vault.")
            .alert("Someone had your master password and a signed-in device. Contact support straight away."),
    );
    Ok(StatusCode::NO_CONTENT)
}
