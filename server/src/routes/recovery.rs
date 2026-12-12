//! Account recovery (architecture §9).
//!
//! **Lost authenticator.** Two-step verification only guards the server's door; the vault stays
//! locked by the master password. So it can be replaced, as long as that is slow
//! and noisy when the usual proof is missing:
//! - a backup code stands in for the 6-digit code (`mfa::verify`, used by sign-in);
//! - a signed-in device can move to a new authenticator after proving the master password again;
//! - otherwise a reset is requested after the password step of sign-in, confirmed from the
//!   account's inbox, and takes effect `MFA_RESET_WAIT` later unless it is cancelled.
//!
//! **Forgotten master password.** The server never has it and cannot reset it. A user who created
//! a recovery code keeps a second copy of the ASK here, wrapped by a key derived from that code.
//! Recovery needs the emailed link, the code's `auth` value and a second factor. The client then
//! re-wraps the keyset under a new master password and registers OPAQUE
//! again. The server only ever swaps ciphertext for ciphertext of the same identity keys.

use arevei_core::encoding::{b64, unb64};
use arevei_core::kdf::KEYSET_PASSWORD_ONLY;
use arevei_core::keyset::EncryptedKeyset;
use arevei_core::opaque::opaque_ke::{RegistrationRequest, RegistrationUpload, ServerRegistration};
use arevei_core::opaque::Suite;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use redis::AsyncCommands;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::auth::{audit_auth_event, finish_login, PENDING_TTL};
use super::{normalize_email, parse_uuid, Body};
use crate::auth::{hash_token, new_token, AuthUser, ReqMeta};
use crate::error::{ApiResult, AppError};
use crate::mfa::{self, issuer_config};
use crate::state::AppState;
use crate::{mail, ratelimit, tokens};

/// How long a confirmed reset of two-step verification waits before it can be finished.
pub const MFA_RESET_WAIT: i64 = 7 * 24 * 3600;
/// The emailed confirmation link must be opened within this time.
const MFA_RESET_CONFIRM_TTL: i64 = 24 * 3600;
/// A reset that became ready and was never finished lapses after this long.
const MFA_RESET_USE_WITHIN: i64 = 7 * 24 * 3600;
/// A second request inside this window does not send another email.
const MFA_RESET_RESEND_AFTER: i64 = 600;
const RECOVERY_LINK_TTL: i64 = 3600;
/// Covers saving the new Emergency Kit between the two recovery steps.
const RECOVERY_TTL: i64 = 900;
const RECOVERY_MAIL_EVERY: i64 = 300;

/// Email links open the web app with the token in the fragment, which is never sent to a server.
fn link(st: &AppState, action: &str, token: &str) -> String {
    format!("{}/signin#{action}={token}", st.cfg.public_origin)
}

fn when(ts: i64) -> String {
    // Days since the epoch to a civil date (Howard Hinnant's algorithm); UTC.
    let days = ts.div_euclid(86400);
    let secs = ts.rem_euclid(86400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} UTC", secs / 3600, secs % 3600 / 60)
}

async fn user_email(st: &AppState, user_id: Uuid) -> ApiResult<Option<String>> {
    let row: Option<(String,)> = sqlx::query_as("SELECT email FROM users WHERE id = $1 AND status = 'active'")
        .bind(user_id)
        .fetch_optional(&st.db)
        .await?;
    Ok(row.map(|r| r.0))
}

/// The `mfa` token issued by `/auth/login/finish` proves the master password
/// (OPAQUE succeeded). A signed-in client runs that exchange again to authorize a sensitive
/// change, so a stolen session alone cannot make it. Single use.
pub(super) async fn require_password_proof(st: &AppState, user: &AuthUser, proof: &str) -> ApiResult<()> {
    let data = tokens::take(st, "mfa", proof).await?;
    match data {
        Some(d) if d["user_id"].as_str() == Some(user.user_id.to_string().as_str()) => Ok(()),
        _ => Err(AppError::forbidden("confirm your master password to continue")),
    }
}

/// The user behind a sign-in that has passed the password step, without consuming the token.
async fn password_step(st: &AppState, mfa_token: &str) -> ApiResult<(Uuid, String)> {
    let data = tokens::peek(st, "mfa", mfa_token).await?.ok_or_else(AppError::invalid_credentials)?;
    Ok((parse_uuid(data["user_id"].as_str().unwrap_or_default())?, data["email"].as_str().unwrap_or_default().to_string()))
}

// ------------------------------------------------------------------ status

pub async fn security(State(st): State<AppState>, user: AuthUser) -> ApiResult<Json<Value>> {
    let recovery: Option<(i64,)> = sqlx::query_as("SELECT created_at FROM recovery_keys WHERE user_id = $1")
        .bind(user.user_id)
        .fetch_optional(&st.db)
        .await?;
    let totp: Option<(i64,)> = sqlx::query_as("SELECT created_at FROM mfa_totp WHERE user_id = $1")
        .bind(user.user_id)
        .fetch_optional(&st.db)
        .await?;
    let (phone,): (Option<String>,) = sqlx::query_as("SELECT phone FROM users WHERE id = $1").bind(user.user_id).fetch_one(&st.db).await?;
    Ok(Json(json!({
        "phone": phone,
        "email_enabled": st.can_email(),
        "authenticator_since": totp.map(|t| t.0),
        "backup_codes": { "remaining": mfa::backup_codes_remaining(&st, user.user_id).await?, "total": mfa::BACKUP_CODE_COUNT },
        "recovery_code": recovery.map(|r| json!({ "created_at": r.0 })),
        "mfa_reset": mfa_reset_state(&st, user.user_id).await?,
    })))
}

// ------------------------------------------------------------------ backup codes

#[derive(Deserialize)]
pub struct ProofReq {
    proof: String,
}

pub async fn regenerate_backup_codes(
    State(st): State<AppState>,
    user: AuthUser,
    meta: ReqMeta,
    Body(r): Body<ProofReq>,
) -> ApiResult<Json<Value>> {
    require_password_proof(&st, &user, &r.proof).await?;
    let codes = mfa::new_backup_codes();
    let mut tx = st.db.begin().await?;
    mfa::store_backup_codes(&mut tx, user.user_id, &mfa::backup_code_hashes(&st, user.user_id, &codes), st.now()).await?;
    tx.commit().await?;
    audit_auth_event(&st, user.user_id, "mfa_backup_codes_created", &meta).await?;
    mail::send_to_user(
        &st,
        &user.email,
        mail::Msg::new("New backup codes were created for your Arevei Vault account", "New backup codes were created")
            .preheader("Your old backup codes no longer work.")
            .p("New two-step verification backup codes were just created for your account. The old codes no longer work.")
            .p("Keep the new codes with your Emergency Kit, printed or offline.")
            .alert("Sign in, check the devices in Settings, and contact support."),
    );
    Ok(Json(json!({ "backup_codes": codes })))
}

// ------------------------------------------------------------------ new authenticator

fn enrolment_json(st: &AppState, user_id: Uuid, email: &str, purpose: &str) -> (Value, Value) {
    let (secret, secret_enc) = mfa::new_seed(st, user_id);
    let data = json!({ "user_id": user_id, "email": email, "totp_enc": b64(&secret_enc), "purpose": purpose });
    let shown = json!({ "totp_secret": secret, "otpauth_uri": issuer_config(&secret, email).to_uri() });
    (data, shown)
}

/// Checks the first code from the new authenticator. Returns (user, email, seed ciphertext, step).
/// Failures are `400`, not `401`: a signed-in client treats `401` as the end of its session.
async fn check_enrolment(st: &AppState, enroll_token: &str, purpose: &str, code: &str) -> ApiResult<(Uuid, String, Vec<u8>, i64)> {
    let expired = || AppError::bad_request("This setup has expired. Start again.");
    let p = tokens::attempt(st, "mfa_enroll", enroll_token).await?.ok_or_else(expired)?;
    if p["purpose"].as_str() != Some(purpose) {
        return Err(expired());
    }
    let user_id = parse_uuid(p["user_id"].as_str().unwrap_or_default())?;
    let email = p["email"].as_str().unwrap_or_default().to_string();
    let secret_enc = unb64(p["totp_enc"].as_str().unwrap_or_default())?;
    let secret = mfa::open_seed(st, user_id, &secret_enc)?;
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    let step = issuer_config(&secret, &email)
        .verify(&code, st.now() as u64, 1)
        .ok_or_else(|| AppError::bad_request("That code is not correct. Check the time on your phone and try again."))?;
    Ok((user_id, email, secret_enc, step as i64))
}

pub async fn totp_change_start(State(st): State<AppState>, user: AuthUser, Body(r): Body<ProofReq>) -> ApiResult<Json<Value>> {
    require_password_proof(&st, &user, &r.proof).await?;
    let (data, mut shown) = enrolment_json(&st, user.user_id, &user.email, "change");
    shown["enroll_token"] = json!(tokens::create(&st, "mfa_enroll", &data, PENDING_TTL).await?);
    Ok(Json(shown))
}

#[derive(Deserialize)]
pub struct EnrolConfirmReq {
    enroll_token: String,
    code: String,
}

pub async fn totp_change_confirm(
    State(st): State<AppState>,
    user: AuthUser,
    meta: ReqMeta,
    Body(r): Body<EnrolConfirmReq>,
) -> ApiResult<Json<Value>> {
    let (user_id, _, secret_enc, step) = check_enrolment(&st, &r.enroll_token, "change", &r.code).await?;
    if user_id != user.user_id {
        return Err(AppError::forbidden("this setup belongs to another account"));
    }
    let mut tx = st.db.begin().await?;
    let codes = mfa::replace_totp(&st, &mut tx, user_id, &secret_enc, step).await?;
    sqlx::query("DELETE FROM mfa_resets WHERE user_id = $1").bind(user_id).execute(&mut *tx).await?;
    tx.commit().await?;
    tokens::delete(&st, &r.enroll_token).await?;
    audit_auth_event(&st, user_id, "mfa_changed", &meta).await?;
    mail::send_to_user(
        &st,
        &user.email,
        mail::Msg::new("Two-step verification was changed on your Arevei Vault account", "Your authenticator app was changed")
            .preheader("The old authenticator and backup codes no longer work.")
            .p("Your account was just moved to a new authenticator app from a signed-in device. The old authenticator and the old backup codes no longer work.")
            .alert("Someone has your master password and a signed-in device. Contact support straight away."),
    );
    Ok(Json(json!({ "backup_codes": codes })))
}

// ------------------------------------------------------------------ reset of two-step verification

fn cancel_token(st: &AppState, user_id: Uuid, requested_at: i64) -> String {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&*st.keys.links).expect("any key length");
    mac.update(b"mfa-reset-cancel");
    mac.update(user_id.as_bytes());
    mac.update(&requested_at.to_be_bytes());
    format!("{}.{}", user_id.simple(), URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
}

/// A confirmed reset, as shown to its owner: `pending` until `effective_at`, then `ready`.
pub async fn mfa_reset_state(st: &AppState, user_id: Uuid) -> ApiResult<Option<Value>> {
    let row: Option<(i64, i64)> =
        sqlx::query_as("SELECT confirmed_at, effective_at FROM mfa_resets WHERE user_id = $1 AND confirmed_at IS NOT NULL AND effective_at IS NOT NULL")
            .bind(user_id)
            .fetch_optional(&st.db)
            .await?;
    let now = st.now();
    Ok(row.filter(|(_, effective)| now < effective + MFA_RESET_USE_WITHIN).map(|(confirmed_at, effective_at)| {
        json!({
            "status": if now >= effective_at { "ready" } else { "pending" },
            "confirmed_at": confirmed_at,
            "effective_at": effective_at,
        })
    }))
}

/// Drop a requested or waiting reset, telling the account holder why.
pub async fn drop_mfa_reset(st: &AppState, user_id: Uuid, email: &str, meta: &ReqMeta, reason: &str) -> ApiResult<()> {
    let dropped = sqlx::query("DELETE FROM mfa_resets WHERE user_id = $1").bind(user_id).execute(&st.db).await?.rows_affected() > 0;
    if dropped {
        audit_auth_event(st, user_id, "mfa_reset_cancelled", meta).await?;
        mail::send_to_user(
            st,
            email,
            mail::Msg::new("The reset of two-step verification was cancelled", "The two-step verification reset was cancelled")
                .preheader("Your authenticator app and backup codes work as before.")
                .p(format!("The reset of two-step verification on your Arevei Vault account was cancelled: {reason}."))
                .p("Your authenticator app and backup codes work as before.")
                .alert("If you did not ask for the reset in the first place, someone knows your master password. Contact support."),
        );
    }
    Ok(())
}

#[derive(Deserialize)]
pub struct MfaTokenReq {
    mfa_token: String,
}

/// Step 1, from the code screen of sign-in: email a confirmation link to the account.
pub async fn mfa_reset_request(State(st): State<AppState>, meta: ReqMeta, Body(r): Body<MfaTokenReq>) -> ApiResult<Json<Value>> {
    ratelimit::ip(&st, &meta, "mfa_reset").await?;
    let (user_id, email) = password_step(&st, &r.mfa_token).await?;
    if let Some(state) = mfa_reset_state(&st, user_id).await? {
        return Ok(Json(state));
    }
    if !st.can_email() {
        return Err(AppError::bad_request(
            "This server cannot send email, so two-step verification cannot be reset from here. Ask your administrator.",
        ));
    }
    let now = st.now();
    let recent: Option<(i64,)> = sqlx::query_as("SELECT requested_at FROM mfa_resets WHERE user_id = $1 AND confirmed_at IS NULL")
        .bind(user_id)
        .fetch_optional(&st.db)
        .await?;
    if recent.is_some_and(|(at,)| now - at < MFA_RESET_RESEND_AFTER) {
        return Ok(Json(json!({ "status": "email_sent" })));
    }
    let confirm = new_token();
    sqlx::query(
        "INSERT INTO mfa_resets (user_id, confirm_hash, requested_at, ip) VALUES ($1,$2,$3,$4)
         ON CONFLICT (user_id) DO UPDATE SET confirm_hash = EXCLUDED.confirm_hash, requested_at = EXCLUDED.requested_at,
             confirmed_at = NULL, effective_at = NULL, reminded_at = NULL, ip = EXCLUDED.ip",
    )
    .bind(user_id)
    .bind(hash_token(&confirm))
    .bind(now)
    .bind(&meta.ip)
    .execute(&st.db)
    .await?;
    audit_auth_event(&st, user_id, "mfa_reset_requested", &meta).await?;
    mail::send_to_user(
        &st,
        &email,
        mail::Msg::new("Confirm the reset of two-step verification", "Confirm the two-step verification reset")
            .preheader("Open the link within 24 hours to go ahead.")
            .p("Someone signed in to your Arevei Vault account with your master password and asked to reset two-step verification, because the authenticator app is no longer available.")
            .p("To go ahead, confirm within 24 hours:")
            .button("Confirm the reset", link(&st, "mfa-reset-confirm", &confirm))
            .p("The reset then takes effect after 7 days. Until then you can cancel it, and it is cancelled automatically if you sign in with your authenticator app.")
            .alert("Do not open the link. Someone knows your master password: contact support."),
    );
    Ok(Json(json!({ "status": "email_sent" })))
}

#[derive(Deserialize)]
pub struct LinkReq {
    token: String,
}

/// Step 2, from the emailed link: start the waiting period.
pub async fn mfa_reset_confirm(State(st): State<AppState>, meta: ReqMeta, Body(r): Body<LinkReq>) -> ApiResult<Json<Value>> {
    ratelimit::ip(&st, &meta, "mfa_reset").await?;
    let now = st.now();
    let row: Option<(Uuid, i64)> = sqlx::query_as(
        "UPDATE mfa_resets SET confirmed_at = $2, effective_at = $3
         WHERE confirm_hash = $1 AND confirmed_at IS NULL AND requested_at > $4 RETURNING user_id, requested_at",
    )
    .bind(hash_token(&r.token))
    .bind(now)
    .bind(now + MFA_RESET_WAIT)
    .bind(now - MFA_RESET_CONFIRM_TTL)
    .fetch_optional(&st.db)
    .await?;
    let Some((user_id, requested_at)) = row else {
        return Err(AppError::bad_request("This link has expired or was already used."));
    };
    audit_auth_event(&st, user_id, "mfa_reset_scheduled", &meta).await?;
    if let Some(email) = user_email(&st, user_id).await? {
        mail::send_to_user(
            &st,
            &email,
            mail::Msg::new("Two-step verification will be reset in 7 days", "Two-step verification will be reset in 7 days")
                .preheader(format!("The reset takes effect on {}.", when(now + MFA_RESET_WAIT)))
                .p("The reset of two-step verification on your Arevei Vault account is confirmed.")
                .facts([("Takes effect", when(now + MFA_RESET_WAIT))])
                .p("After that, sign in with your master password and you will be asked to set up a new authenticator app.")
                .p("To cancel the reset, use this link, or sign in with your authenticator app:")
                .button("Cancel the reset", link(&st, "mfa-reset-cancel", &cancel_token(&st, user_id, requested_at))),
        );
    }
    Ok(Json(json!({ "status": "pending", "effective_at": now + MFA_RESET_WAIT })))
}

/// The cancel link from an email. Needs no sign-in: stopping a reset is always safe.
pub async fn mfa_reset_cancel(State(st): State<AppState>, meta: ReqMeta, Body(r): Body<LinkReq>) -> ApiResult<StatusCode> {
    ratelimit::ip(&st, &meta, "mfa_reset").await?;
    let invalid = || AppError::bad_request("This link is not valid.");
    let (id, mac) = r.token.split_once('.').ok_or_else(invalid)?;
    let user_id = Uuid::parse_str(id).map_err(|_| invalid())?;
    let mac = URL_SAFE_NO_PAD.decode(mac).map_err(|_| invalid())?;
    let row: Option<(i64,)> = sqlx::query_as("SELECT requested_at FROM mfa_resets WHERE user_id = $1").bind(user_id).fetch_optional(&st.db).await?;
    // The token is checked against the reset it was issued for; with no reset there is nothing to cancel.
    let Some((requested_at,)) = row else { return Ok(StatusCode::NO_CONTENT) };
    let expected = cancel_token(&st, user_id, requested_at);
    let expected = URL_SAFE_NO_PAD.decode(expected.split_once('.').map(|p| p.1).unwrap_or_default()).map_err(|_| AppError::internal())?;
    // Both sides are hashed first so the comparison does not depend on where they differ.
    if Sha256::digest(&mac) != Sha256::digest(&expected) {
        return Err(invalid());
    }
    if let Some(email) = user_email(&st, user_id).await? {
        drop_mfa_reset(&st, user_id, &email, &meta, "the cancel link in the email was used").await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn mfa_reset_cancel_signed_in(State(st): State<AppState>, user: AuthUser, meta: ReqMeta) -> ApiResult<StatusCode> {
    drop_mfa_reset(&st, user.user_id, &user.email, &meta, "it was cancelled from a signed-in device").await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn require_ready_reset(st: &AppState, user_id: Uuid) -> ApiResult<()> {
    match mfa_reset_state(st, user_id).await? {
        Some(s) if s["status"] == "ready" => Ok(()),
        _ => Err(AppError::forbidden("two-step verification cannot be reset yet")),
    }
}

/// Step 3, after the waiting period and the password step of sign-in: show a new authenticator seed.
pub async fn mfa_reset_start(State(st): State<AppState>, meta: ReqMeta, Body(r): Body<MfaTokenReq>) -> ApiResult<Json<Value>> {
    ratelimit::ip(&st, &meta, "mfa_reset").await?;
    let (user_id, email) = password_step(&st, &r.mfa_token).await?;
    require_ready_reset(&st, user_id).await?;
    let (data, mut shown) = enrolment_json(&st, user_id, &email, "reset");
    shown["enroll_token"] = json!(tokens::create(&st, "mfa_enroll", &data, PENDING_TTL).await?);
    Ok(Json(shown))
}

#[derive(Deserialize)]
pub struct MfaResetFinishReq {
    /// Issued by `/auth/mfa/reset/start` after the password step, so it carries that proof.
    enroll_token: String,
    code: String,
    #[serde(default)]
    device_name: String,
    #[serde(default)]
    persistent: bool,
}

/// Step 4: the first code from the new authenticator replaces the old one and signs in.
pub async fn mfa_reset_finish(State(st): State<AppState>, meta: ReqMeta, Body(r): Body<MfaResetFinishReq>) -> ApiResult<Response> {
    let (user_id, email, secret_enc, step) = check_enrolment(&st, &r.enroll_token, "reset", &r.code).await?;
    require_ready_reset(&st, user_id).await?;
    let mut tx = st.db.begin().await?;
    let cleared = sqlx::query("DELETE FROM mfa_resets WHERE user_id = $1").bind(user_id).execute(&mut *tx).await?.rows_affected();
    if cleared != 1 {
        return Err(AppError::forbidden("two-step verification cannot be reset yet"));
    }
    let codes = mfa::replace_totp(&st, &mut tx, user_id, &secret_enc, step).await?;
    tx.commit().await?;
    tokens::delete(&st, &r.enroll_token).await?;
    ratelimit::account_reset(&st, &email).await?;
    audit_auth_event(&st, user_id, "mfa_reset_completed", &meta).await?;
    mail::send_to_user(
        &st,
        &email,
        mail::Msg::new("Two-step verification was reset on your Arevei Vault account", "Two-step verification was reset")
            .preheader("A new authenticator app was set up for your account.")
            .p("The waiting period ended and a new authenticator app was set up for your account. The old authenticator and the old backup codes no longer work.")
            .alert("Contact support straight away."),
    );
    finish_login(&st, user_id, &r.device_name, &meta, true, r.persistent, Some(json!({ "backup_codes": codes }))).await
}

// ------------------------------------------------------------------ recovery code

#[derive(Deserialize)]
pub struct RecoveryCodeReq {
    proof: String,
    /// The code's auth value (32 bytes, base64). Only its hash is stored.
    auth: String,
    wrapped_ask: String,
}

pub async fn put_recovery_code(
    State(st): State<AppState>,
    user: AuthUser,
    meta: ReqMeta,
    Body(r): Body<RecoveryCodeReq>,
) -> ApiResult<StatusCode> {
    let auth: [u8; 32] = arevei_core::encoding::unb64_array(&r.auth)?;
    if r.wrapped_ask.len() > 512 || unb64(&r.wrapped_ask)?.len() < 48 {
        return Err(AppError::bad_request("invalid wrapped key"));
    }
    require_password_proof(&st, &user, &r.proof).await?;
    sqlx::query(
        "INSERT INTO recovery_keys (user_id, auth_hash, wrapped_ask, created_at) VALUES ($1,$2,$3,$4)
         ON CONFLICT (user_id) DO UPDATE SET auth_hash = EXCLUDED.auth_hash, wrapped_ask = EXCLUDED.wrapped_ask, created_at = EXCLUDED.created_at",
    )
    .bind(user.user_id)
    .bind(Sha256::digest(auth).to_vec())
    .bind(&r.wrapped_ask)
    .bind(st.now())
    .execute(&st.db)
    .await?;
    audit_auth_event(&st, user.user_id, "recovery_code_created", &meta).await?;
    mail::send_to_user(
        &st,
        &user.email,
        mail::Msg::new("A recovery code was created for your Arevei Vault account", "A recovery code was created")
            .preheader("Keep it apart from your Emergency Kit.")
            .p("A recovery code was just created for your account. With it, this inbox and a two-step code, the master password can be replaced. Any earlier recovery code no longer works.")
            .p("Keep the code away from your Emergency Kit.")
            .alert("Sign in, remove the recovery code in Settings, and contact support."),
    );
    Ok(StatusCode::NO_CONTENT)
}

pub async fn delete_recovery_code(State(st): State<AppState>, user: AuthUser, meta: ReqMeta) -> ApiResult<StatusCode> {
    let removed = sqlx::query("DELETE FROM recovery_keys WHERE user_id = $1").bind(user.user_id).execute(&st.db).await?.rows_affected() > 0;
    if removed {
        audit_auth_event(&st, user.user_id, "recovery_code_removed", &meta).await?;
        mail::send_to_user(
            &st,
            &user.email,
            mail::Msg::new("The recovery code was removed from your Arevei Vault account", "Your recovery code was removed")
                .p("The recovery code for your account was removed from a signed-in device. A forgotten master password can no longer be replaced until you create a new code.")
                .alert("Sign in, create a new recovery code, and contact support."),
        );
    }
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------------ forgotten master password

#[derive(Deserialize)]
pub struct RecoveryRequestReq {
    email: String,
}

/// Step 1: email a recovery link. Always `204`, whether or not the account exists or has a
/// recovery code, so the answer says nothing about either.
pub async fn recovery_request(State(st): State<AppState>, meta: ReqMeta, Body(r): Body<RecoveryRequestReq>) -> ApiResult<StatusCode> {
    ratelimit::ip(&st, &meta, "recovery").await?;
    let email = normalize_email(&r.email)?;
    // At most one email per account per window, whoever is asking.
    let mut redis = st.redis.clone();
    let window = st.now() / RECOVERY_MAIL_EVERY;
    let key = st.redis_key(&["recovery-mail", &email, &window.to_string()]);
    let n: u64 = redis.incr(&key, 1).await?;
    if n > 1 {
        return Ok(StatusCode::NO_CONTENT);
    }
    let _: () = redis.expire(&key, RECOVERY_MAIL_EVERY + 10).await?;
    let row: Option<(Uuid,)> = sqlx::query_as(
        "SELECT u.id FROM users u JOIN recovery_keys k ON k.user_id = u.id WHERE u.email = $1 AND u.status = 'active'",
    )
    .bind(&email)
    .fetch_optional(&st.db)
    .await?;
    if let Some((user_id,)) = row {
        let token = tokens::create(&st, "recovery_email", &json!({ "user_id": user_id, "email": email }), RECOVERY_LINK_TTL).await?;
        audit_auth_event(&st, user_id, "recovery_requested", &meta).await?;
        mail::send_to_user(
            &st,
            &email,
            mail::Msg::new("Recover your Arevei Vault account", "Recover your account")
                .preheader("The link works for 1 hour.")
                .p("Someone asked to recover your Arevei Vault account because the master password was forgotten.")
                .p("To continue, open this link within 1 hour. You will need your recovery code and a two-step code:")
                .button("Recover my account", link(&st, "recover", &token))
                .small("If this was not you, ignore this email. Nothing changes without your recovery code.")
                .small(format!("No recovery code? Contact support: {}/support", st.cfg.public_origin)),
        );
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct RecoveryStartReq {
    token: String,
    auth: String,
    /// Authenticator code or a backup code.
    code: String,
    /// OPAQUE registration request for the new master password.
    registration_request: String,
}

/// Step 2: the emailed token, the recovery code's auth value and a second factor release the
/// keyset and the recovery copy of the ASK (both ciphertext) and start a new OPAQUE registration.
pub async fn recovery_start(State(st): State<AppState>, meta: ReqMeta, Body(r): Body<RecoveryStartReq>) -> ApiResult<Json<Value>> {
    ratelimit::ip(&st, &meta, "recovery").await?;
    let data = tokens::attempt(&st, "recovery_email", &r.token)
        .await?
        .ok_or_else(|| AppError::bad_request("This recovery link has expired or was already used. Ask for a new one."))?;
    let user_id = parse_uuid(data["user_id"].as_str().unwrap_or_default())?;
    let email = data["email"].as_str().unwrap_or_default().to_string();
    ratelimit::account_check(&st, &email).await?;
    let auth = unb64(&r.auth)?;
    let row: Option<(Vec<u8>, String, Value)> = sqlx::query_as(
        "SELECT k.auth_hash, k.wrapped_ask, s.keyset FROM recovery_keys k
         JOIN keysets s ON s.user_id = k.user_id JOIN users u ON u.id = k.user_id
         WHERE k.user_id = $1 AND u.status = 'active'",
    )
    .bind(user_id)
    .fetch_optional(&st.db)
    .await?;
    // `auth` is 256 random bits, so comparing hashes leaks nothing an attacker could use.
    let known = row.filter(|(hash, _, _)| hash.as_slice() == Sha256::digest(&auth).as_slice());
    let factor = match &known {
        Some(_) => mfa::verify(&st, user_id, &email, &r.code).await?,
        None => None,
    };
    let (Some((_, wrapped_ask, keyset)), Some(_)) = (known, factor) else {
        ratelimit::account_fail(&st, &email).await?;
        audit_auth_event(&st, user_id, "recovery_failed", &meta).await?;
        return Err(AppError::invalid_credentials());
    };
    let req = RegistrationRequest::<Suite>::deserialize(&unb64(&r.registration_request)?)
        .map_err(|_| AppError::bad_request("invalid registration request"))?;
    let resp = ServerRegistration::<Suite>::start(&st.opaque, req, email.as_bytes())
        .map_err(|_| AppError::bad_request("invalid registration request"))?;
    tokens::delete(&st, &r.token).await?;
    let recovery_token = tokens::create(&st, "recovery", &json!({ "user_id": user_id, "email": email }), RECOVERY_TTL).await?;
    Ok(Json(json!({
        "recovery_token": recovery_token,
        "email": email,
        "keyset": keyset,
        "wrapped_ask": wrapped_ask,
        "registration_response": b64(&resp.message.serialize()),
    })))
}

#[derive(Deserialize)]
pub struct RecoveryFinishReq {
    recovery_token: String,
    registration_upload: String,
    keyset: EncryptedKeyset,
    #[serde(default)]
    device_name: String,
}

/// Step 3: store the keyset re-wrapped under the new secrets and the new OPAQUE record, end
/// every other session, retire the recovery code, and sign in.
pub async fn recovery_finish(State(st): State<AppState>, meta: ReqMeta, Body(r): Body<RecoveryFinishReq>) -> ApiResult<Response> {
    // Consumed only once everything is stored, so a rejected request can be corrected and sent again.
    let data = tokens::peek(&st, "recovery", &r.recovery_token)
        .await?
        .ok_or_else(|| AppError::bad_request("This recovery took too long. Ask for a new recovery link."))?;
    let user_id = parse_uuid(data["user_id"].as_str().unwrap_or_default())?;
    let email = data["email"].as_str().unwrap_or_default().to_string();

    let (old,): (Value,) = sqlx::query_as("SELECT keyset FROM keysets WHERE user_id = $1").bind(user_id).fetch_one(&st.db).await?;
    let old: EncryptedKeyset = serde_json::from_value(old).map_err(|_| AppError::internal())?;
    let record = rewrapped_credentials(&old, &r.keyset, user_id, &r.registration_upload)?;

    let now = st.now();
    let mut tx = st.db.begin().await?;
    sqlx::query("UPDATE opaque_records SET record = $2, updated_at = $3 WHERE user_id = $1")
        .bind(user_id)
        .bind(&record)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE keysets SET keyset = $2, updated_at = $3 WHERE user_id = $1")
        .bind(user_id)
        .bind(serde_json::to_value(&r.keyset).map_err(|_| AppError::internal())?)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM recovery_keys WHERE user_id = $1").bind(user_id).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM mfa_resets WHERE user_id = $1").bind(user_id).execute(&mut *tx).await?;
    // Every device is signed out: their sessions cascade with the device rows.
    sqlx::query("DELETE FROM devices WHERE user_id = $1").bind(user_id).execute(&mut *tx).await?;
    tx.commit().await?;
    tokens::delete(&st, &r.recovery_token).await?;
    ratelimit::account_reset(&st, &email).await?;
    audit_auth_event(&st, user_id, "account_recovered", &meta).await?;
    mail::send_to_user(
        &st,
        &email,
        mail::Msg::new("Your Arevei Vault master password was replaced", "Your master password was replaced")
            .preheader("Every other device was signed out.")
            .p("Your account was recovered with its recovery code. It now has a new master password, every other device was signed out, and the recovery code that was used no longer works.")
            .p("Create a new recovery code under Settings > Account recovery.")
            .alert("Contact support straight away."),
    );
    finish_login(&st, user_id, &r.device_name, &meta, false, false, None).await
}

/// Checks a keyset that replaces `old` and turns the OPAQUE upload into the record to store.
/// Re-wrapping keeps the same keys: it never changes who the account is to its organization.
/// The result is always opened by the master password alone.
fn rewrapped_credentials(old: &EncryptedKeyset, new: &EncryptedKeyset, user_id: Uuid, upload: &str) -> ApiResult<Vec<u8>> {
    if new.version != KEYSET_PASSWORD_ONLY || new.user_id != user_id.to_string() || new.public_keys != old.public_keys {
        return Err(AppError::bad_request("keyset does not belong to this account"));
    }
    new.kdf.validate()?;
    new.salt_bytes()?;
    if new.wrapped_ask.len() > 512 || new.private_keys.len() > 1024 {
        return Err(AppError::bad_request("keyset too large"));
    }
    let upload = RegistrationUpload::<Suite>::deserialize(&unb64(upload)?).map_err(|_| AppError::bad_request("invalid registration upload"))?;
    Ok(ServerRegistration::<Suite>::finish(upload).serialize().to_vec())
}

// ------------------------------------------------------------------ new unlock secrets (signed in)

#[derive(Deserialize)]
pub struct RekeyStartReq {
    proof: String,
    /// OPAQUE registration request for the new secrets.
    registration_request: String,
}

/// A signed-in account replaces what unlocks it. Used to move an account created with a
/// Secret Key to the master password alone. The proof (a fresh password step with the
/// current secrets) keeps a stolen session from doing this.
pub async fn rekey_start(State(st): State<AppState>, user: AuthUser, Body(r): Body<RekeyStartReq>) -> ApiResult<Json<Value>> {
    require_password_proof(&st, &user, &r.proof).await?;
    let req = RegistrationRequest::<Suite>::deserialize(&unb64(&r.registration_request)?)
        .map_err(|_| AppError::bad_request("invalid registration request"))?;
    let resp = ServerRegistration::<Suite>::start(&st.opaque, req, user.email.as_bytes())
        .map_err(|_| AppError::bad_request("invalid registration request"))?;
    let rekey_token = tokens::create(&st, "rekey", &json!({ "user_id": user.user_id }), RECOVERY_TTL).await?;
    Ok(Json(json!({ "rekey_token": rekey_token, "registration_response": b64(&resp.message.serialize()) })))
}

#[derive(Deserialize)]
pub struct RekeyFinishReq {
    rekey_token: String,
    registration_upload: String,
    keyset: EncryptedKeyset,
}

/// Stores the re-wrapped keyset and the new OPAQUE record together. Sessions stay: the
/// vault's keys are the same, only what unlocks them changed.
pub async fn rekey_finish(State(st): State<AppState>, user: AuthUser, meta: ReqMeta, Body(r): Body<RekeyFinishReq>) -> ApiResult<StatusCode> {
    let data = tokens::take(&st, "rekey", &r.rekey_token).await?;
    if data.and_then(|d| d["user_id"].as_str().map(String::from)) != Some(user.user_id.to_string()) {
        return Err(AppError::forbidden("confirm your master password to continue"));
    }
    let (old,): (Value,) = sqlx::query_as("SELECT keyset FROM keysets WHERE user_id = $1").bind(user.user_id).fetch_one(&st.db).await?;
    let old: EncryptedKeyset = serde_json::from_value(old).map_err(|_| AppError::internal())?;
    let had_secret_key = old.version != KEYSET_PASSWORD_ONLY;
    let record = rewrapped_credentials(&old, &r.keyset, user.user_id, &r.registration_upload)?;
    let now = st.now();
    let mut tx = st.db.begin().await?;
    sqlx::query("UPDATE opaque_records SET record = $2, updated_at = $3 WHERE user_id = $1")
        .bind(user.user_id)
        .bind(&record)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE keysets SET keyset = $2, updated_at = $3 WHERE user_id = $1")
        .bind(user.user_id)
        .bind(serde_json::to_value(&r.keyset).map_err(|_| AppError::internal())?)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    audit_auth_event(&st, user.user_id, "credentials_changed", &meta).await?;
    if had_secret_key {
        mail::send_to_user(
            &st,
            &user.email,
            mail::Msg::new("Your Arevei Vault account no longer needs a Secret Key", "You no longer need a Secret Key")
                .preheader("Sign in with your email, master password and two-step code.")
                .p("Arevei Vault no longer uses a Secret Key. Your account was just updated: from now on you sign in with your email, your master password and your two-step code.")
                .p("Nothing else changed. Your items, your backup codes and your recovery code are the same, and the Secret Key on an old Emergency Kit can be ignored.")
                .alert("If you did not just sign in, contact support straight away."),
        );
    }
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------------ maintenance

/// Hourly: drop resets that were never confirmed or never finished, and remind the account
/// holder one day before a reset takes effect.
pub async fn maintain(st: &AppState) -> ApiResult<()> {
    let now = st.now();
    sqlx::query("DELETE FROM mfa_resets WHERE (confirmed_at IS NULL AND requested_at < $1) OR (effective_at IS NOT NULL AND effective_at < $2)")
        .bind(now - MFA_RESET_CONFIRM_TTL)
        .bind(now - MFA_RESET_USE_WITHIN)
        .execute(&st.db)
        .await?;
    let due: Vec<(Uuid, i64, i64, String)> = sqlx::query_as(
        "UPDATE mfa_resets r SET reminded_at = $1 FROM users u
         WHERE u.id = r.user_id AND u.status = 'active' AND r.reminded_at IS NULL AND r.effective_at > $1 AND r.effective_at <= $2
         RETURNING r.user_id, r.requested_at, r.effective_at, u.email",
    )
    .bind(now)
    .bind(now + 24 * 3600)
    .fetch_all(&st.db)
    .await?;
    for (user_id, requested_at, effective_at, email) in due {
        mail::send_to_user(
            st,
            &email,
            mail::Msg::new("Two-step verification will be reset tomorrow", "Two-step verification will be reset tomorrow")
                .preheader(format!("The reset takes effect on {}.", when(effective_at)))
                .p("Reminder: two-step verification on your Arevei Vault account is about to be reset.")
                .facts([("Takes effect", when(effective_at))])
                .p("If you did not ask for this, cancel it now with this link, or by signing in with your authenticator app:")
                .button("Cancel the reset", link(st, "mfa-reset-cancel", &cancel_token(st, user_id, requested_at))),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::when;

    #[test]
    fn dates() {
        assert_eq!(when(0), "1970-01-01 00:00 UTC");
        assert_eq!(when(1_798_156_800), "2026-12-25 00:00 UTC");
        assert_eq!(when(1_709_210_096), "2024-02-29 12:34 UTC");
    }
}
