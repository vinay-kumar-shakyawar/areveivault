//! Invitations, member approval (certificate issued client-side by an admin),
//! role changes and offboarding.

use arevei_core::share::KeyGrant;
use arevei_core::sign::MembershipCert;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use super::{bump_revision, normalize_email, org_keyring_ok, store_grant, Body, P};
use crate::attachments_fs;
use crate::audit::{self, Actor, Event};
use crate::mail;
use crate::auth::{hash_token, new_token, AuthUser, ReqMeta};
use crate::error::{ApiResult, AppError};
use crate::notify::Notice;
use crate::state::AppState;

const INVITE_TTL: i64 = 7 * 24 * 3600;

#[derive(Deserialize)]
pub struct InviteReq {
    email: String,
    role: String,
}

pub async fn create_invite(State(st): State<AppState>, user: AuthUser, meta: ReqMeta, Body(r): Body<InviteReq>) -> ApiResult<Json<Value>> {
    user.require_admin()?;
    let email = normalize_email(&r.email)?;
    match r.role.as_str() {
        "member" => {}
        "admin" if user.is_owner() => {}
        "admin" => return Err(AppError::forbidden("only owners can invite administrators")),
        _ => return Err(AppError::bad_request("role must be member or admin")),
    }
    // Someone who already has an account can join too, as long as they are not here already
    // (see `accept_invite`).
    let exists: Option<(Uuid,)> = sqlx::query_as("SELECT org_id FROM users WHERE email = $1").bind(&email).fetch_optional(&st.db).await?;
    if exists.is_some_and(|(org,)| org == user.org_id) {
        return Err(AppError::conflict("this person is already in your organization"));
    }
    let token = new_token();
    let id = Uuid::new_v4();
    let now = st.now();
    let mut tx = st.org_tx(user.org_id).await?;
    sqlx::query(
        "INSERT INTO invites (id, org_id, token_hash, email, role, created_by, created_at, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(id)
    .bind(user.org_id)
    .bind(hash_token(&token))
    .bind(&email)
    .bind(&r.role)
    .bind(user.user_id)
    .bind(now)
    .bind(now + INVITE_TTL)
    .execute(&mut *tx)
    .await?;
    audit::record(&mut tx, &st, &Actor::from(&user, &meta), Event::new("invite_create", "invite", id)).await?;
    tx.commit().await?;
    st.notifier.notify(&email, Notice::Invited, &format!("invited to Arevei Vault by {}", user.email));
    let link = format!("{}/signup?invite={token}", st.cfg.public_origin);
    let (how, label) = if exists.is_some() {
        (
            "You already have an Arevei Vault account with this email address: open the link, sign in, and choose to join. Your own items come with you and stay private to you.",
            "Sign in and join the team",
        )
    } else {
        ("Open the link and create your account with this email address.", "Accept the invitation")
    };
    mail::send_to_user(
        &st,
        &email,
        mail::Msg::new(format!("{} invited you to their team on Arevei Vault", user.email), "You're invited to a team")
            .preheader(format!("{} wants to share passwords with you on Arevei Vault.", user.email))
            .p(format!("{} invited you to join their team on Arevei Vault, to share passwords for the projects you work on together.", user.email))
            .facts([("Invited by", user.email.as_str()), ("Role", if r.role == "admin" { "Administrator" } else { "Member" })])
            .p(how)
            .button(label, &link)
            .small("The invitation works once, for 7 days. An administrator of the team confirms your account after you join. If you don't know the sender, ignore this email."),
    );
    Ok(Json(json!({ "id": id, "invite_token": token, "expires_at": now + INVITE_TTL, "has_account": exists.is_some() })))
}

pub async fn list_invites(State(st): State<AppState>, user: AuthUser) -> ApiResult<Json<Value>> {
    user.require_admin()?;
    let mut tx = st.org_tx(user.org_id).await?;
    let rows: Vec<(Uuid, String, String, i64, i64, Option<i64>)> =
        sqlx::query_as("SELECT id, email, role, created_at, expires_at, used_at FROM invites ORDER BY created_at DESC")
            .fetch_all(&mut *tx)
            .await?;
    tx.commit().await?;
    Ok(Json(json!(rows
        .into_iter()
        .map(|(id, email, role, c, e, u)| json!({ "id": id, "email": email, "role": role, "created_at": c, "expires_at": e, "used_at": u }))
        .collect::<Vec<_>>())))
}

pub async fn delete_invite(State(st): State<AppState>, user: AuthUser, P(id): P<Uuid>) -> ApiResult<StatusCode> {
    user.require_admin()?;
    let mut tx = st.org_tx(user.org_id).await?;
    let n = sqlx::query("DELETE FROM invites WHERE id = $1 AND used_at IS NULL").bind(id).execute(&mut *tx).await?;
    tx.commit().await?;
    if n.rows_affected() == 0 {
        return Err(AppError::not_found());
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct AcceptInviteReq {
    invite_token: String,
}

/// Someone who already has an account joins the organization that invited them.
///
/// An account belongs to exactly one organization, so joining moves it: the account, its
/// personal vault and everything in it change organization, and it then waits for an
/// administrator's approval like any invited member. The personal vault stays private to
/// its owner throughout (nobody else ever holds its key). This is only possible while the
/// account is alone in the organization it came from: one that has other members, clients
/// or projects is a team of its own and stays where it is.
pub async fn accept_invite(State(st): State<AppState>, user: AuthUser, meta: ReqMeta, Body(r): Body<AcceptInviteReq>) -> ApiResult<Json<Value>> {
    let now = st.now();
    let me = user.user_id;
    let old_org = user.org_id;
    let mut tx = st.system_tx().await?;
    let inv: Option<(Uuid, Uuid, String, String)> = sqlx::query_as(
        "SELECT id, org_id, email, role FROM invites WHERE token_hash = $1 AND used_at IS NULL AND expires_at > $2 FOR UPDATE",
    )
    .bind(hash_token(&r.invite_token))
    .bind(now)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((invite_id, new_org, _, role)) = inv.filter(|(_, _, email, _)| *email == user.email) else {
        return Err(AppError::forbidden("This invitation is not valid for this account, has expired, or was already used."));
    };
    if new_org == old_org {
        return Err(AppError::conflict("you are already in this organization"));
    }
    // Both organizations' revision rows are locked from here on (always in the same order).
    let (first, second) = if old_org < new_org { (old_org, new_org) } else { (new_org, old_org) };
    let rev_first = bump_revision(&mut tx, first).await?;
    let rev_second = bump_revision(&mut tx, second).await?;
    let rev = if first == new_org { rev_first } else { rev_second };

    // Alone in its organization, the account takes everything it has along. With other
    // members it is their team too, and stays.
    let (others,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM org_memberships WHERE org_id = $1 AND user_id <> $2 AND status <> 'disabled'")
            .bind(old_org)
            .bind(me)
            .fetch_one(&mut *tx)
            .await?;
    if others > 0 {
        return Err(AppError::conflict(
            "This account's own team has other members, so it cannot join another team. Ask the inviter to share the project with you instead: that works without joining.",
        ));
    }

    sqlx::query("UPDATE users SET org_id = $2 WHERE id = $1").bind(me).bind(new_org).execute(&mut *tx).await?;
    sqlx::query(
        "UPDATE org_memberships SET org_id = $2, role = $3, status = 'pending_approval', cert = NULL, created_at = $4, approved_at = NULL
         WHERE user_id = $1",
    )
    .bind(me)
    .bind(new_org)
    .bind(&role)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    // The personal vault (its id is the user's id) and the account's own projects, with
    // everything that hangs off them. Projects arrive without a client folder (client names
    // are encrypted for the organization left behind) and without the old admin escrow.
    let vaults: Vec<(Uuid,)> = sqlx::query_as(
        "UPDATE vaults SET org_id = $3, revision = $4, client_id = NULL, admin_wrapped_key = NULL
         WHERE org_id = $1 AND (kind = 'project' OR id = $2) RETURNING id",
    )
    .bind(old_org)
    .bind(me)
    .bind(new_org)
    .bind(rev)
    .fetch_all(&mut *tx)
    .await?;
    let vaults: Vec<Uuid> = vaults.into_iter().map(|v| v.0).collect();
    let keyrings: Vec<String> = vaults.iter().map(Uuid::to_string).collect();
    sqlx::query("UPDATE items SET org_id = $2, revision = $3 WHERE vault_id = ANY($1)").bind(&vaults).bind(new_org).bind(rev).execute(&mut *tx).await?;
    sqlx::query("UPDATE item_tombstones SET org_id = $2, revision = $3 WHERE vault_id = ANY($1)").bind(&vaults).bind(new_org).bind(rev).execute(&mut *tx).await?;
    sqlx::query("UPDATE item_shares SET org_id = $2 WHERE item_id IN (SELECT id FROM items WHERE vault_id = ANY($1))").bind(&vaults).bind(new_org).execute(&mut *tx).await?;
    sqlx::query("UPDATE vault_shares SET org_id = $2 WHERE vault_id = ANY($1)").bind(&vaults).bind(new_org).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM vault_permissions WHERE vault_id = ANY($1) AND user_id <> $2").bind(&vaults).bind(me).execute(&mut *tx).await?;
    sqlx::query("UPDATE vault_permissions SET org_id = $2 WHERE vault_id = ANY($1)").bind(&vaults).bind(new_org).execute(&mut *tx).await?;
    // Keys: the account keeps its own keys to the vaults that move; everything else belonged
    // to the organization left behind.
    sqlx::query("DELETE FROM key_grants WHERE (recipient_id = $1 AND NOT (keyring_id = ANY($2))) OR (keyring_id = ANY($2) AND recipient_id <> $1)")
        .bind(me)
        .bind(&keyrings)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE key_grants SET org_id = $2 WHERE recipient_id = $1").bind(me).bind(new_org).execute(&mut *tx).await?;
    let files: Vec<(Uuid,)> = sqlx::query_as(
        "UPDATE attachments SET org_id = $2 WHERE item_id IN (SELECT id FROM items WHERE vault_id = ANY($1)) RETURNING id",
    )
    .bind(&vaults)
    .bind(new_org)
    .fetch_all(&mut *tx)
    .await?;
    sqlx::query("UPDATE invites SET used_at = $2, used_by = $3 WHERE id = $1").bind(invite_id).bind(now).bind(me).execute(&mut *tx).await?;
    let actor = Actor { org_id: new_org, user_id: Some(me), device_id: Some(user.device_id), ip: meta.ip.clone(), user_agent: meta.user_agent.clone() };
    audit::record(&mut tx, &st, &actor, Event::new("member_join", "user", me)).await?;

    // Attachment files live in a folder per organization. Moved before the commit, so a
    // failure leaves the account where it was; moved back if the commit itself fails.
    let moved = move_attachments(&st, &files, old_org, new_org).await;
    if moved.is_err() {
        let _ = move_attachments(&st, &files, new_org, old_org).await;
        return Err(AppError::internal());
    }
    if let Err(e) = tx.commit().await {
        let _ = move_attachments(&st, &files, new_org, old_org).await;
        return Err(e.into());
    }
    st.publish(new_org, rev);
    st.publish(old_org, if first == old_org { rev_first } else { rev_second });
    Ok(Json(json!({ "org_id": new_org, "role": role, "status": "pending_approval" })))
}

async fn move_attachments(st: &AppState, files: &[(Uuid,)], from: Uuid, to: Uuid) -> std::io::Result<()> {
    for (id,) in files {
        let src = attachments_fs::path(st, from, *id);
        let dst = attachments_fs::path(st, to, *id);
        if !tokio::fs::try_exists(&src).await.unwrap_or(false) {
            continue;
        }
        tokio::fs::create_dir_all(dst.parent().unwrap()).await?;
        tokio::fs::rename(&src, &dst).await?;
    }
    Ok(())
}

#[derive(Deserialize)]
pub struct ApproveReq {
    cert: MembershipCert,
    #[serde(default)]
    grants: Vec<KeyGrant>,
}

fn validate_member_grants(grants: &[KeyGrant], org_id: Uuid, member: Uuid, grantor: Uuid) -> ApiResult<()> {
    for g in grants {
        if g.recipient_id != member.to_string() || g.grantor_id != grantor.to_string() || !org_keyring_ok(&g.keyring_id, org_id) {
            return Err(AppError::bad_request("grants must give organization keys to this member"));
        }
    }
    Ok(())
}

pub async fn approve(
    State(st): State<AppState>,
    user: AuthUser,
    meta: ReqMeta,
    P(member): P<Uuid>,
    Body(r): Body<ApproveReq>,
) -> ApiResult<Json<Value>> {
    user.require_admin()?;
    let now = st.now();
    let mut tx = st.org_tx(user.org_id).await?;
    let row: Option<(String, String)> = sqlx::query_as("SELECT role, status FROM org_memberships WHERE user_id = $1 FOR UPDATE")
        .bind(member)
        .fetch_optional(&mut *tx)
        .await?;
    let (role, status) = row.ok_or_else(AppError::not_found)?;
    if status != "pending_approval" {
        return Err(AppError::conflict("member is not awaiting approval"));
    }
    if role == "admin" && !user.is_owner() {
        return Err(AppError::forbidden("only owners can approve administrators"));
    }
    // The server can and does check the certificate it is about to store.
    let (org_pk, email, ks): (String, String, Value) = sqlx::query_as(
        "SELECT o.org_sign_pk, u.email, k.keyset FROM organizations o, users u JOIN keysets k ON k.user_id = u.id WHERE o.id = $1 AND u.id = $2",
    )
    .bind(user.org_id)
    .bind(member)
    .fetch_one(&mut *tx)
    .await?;
    let org_pk: [u8; 32] = arevei_core::encoding::unb64_array(&org_pk)?;
    let c = &r.cert;
    c.verify(&org_pk).map_err(|_| AppError::bad_request("certificate signature is invalid"))?;
    if c.org_id != user.org_id.to_string()
        || c.user_id != member.to_string()
        || c.email != email
        || c.issuer_id != user.user_id.to_string()
        || Some(c.x25519.as_str()) != ks["public_keys"]["x25519"].as_str()
        || Some(c.ed25519.as_str()) != ks["public_keys"]["ed25519"].as_str()
    {
        return Err(AppError::bad_request("certificate does not match this member"));
    }
    validate_member_grants(&r.grants, user.org_id, member, user.user_id)?;
    sqlx::query("UPDATE org_memberships SET status = 'active', cert = $2, approved_at = $3 WHERE user_id = $1")
        .bind(member)
        .bind(serde_json::to_value(&r.cert).map_err(|_| AppError::internal())?)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    for g in &r.grants {
        store_grant(&mut tx, user.org_id, g, now).await?;
    }
    let rev = bump_revision(&mut tx, user.org_id).await?;
    audit::record(&mut tx, &st, &Actor::from(&user, &meta), Event::new("member_approve", "user", member)).await?;
    tx.commit().await?;
    st.publish(user.org_id, rev);
    st.notifier.notify(&email, Notice::AccountApproved, "your Arevei Vault account was approved");
    Ok(Json(json!({ "user_id": member, "status": "active", "role": role })))
}

#[derive(Deserialize)]
pub struct UpdateMemberReq {
    role: String,
    #[serde(default)]
    grants: Vec<KeyGrant>,
}

pub async fn update_member(
    State(st): State<AppState>,
    user: AuthUser,
    meta: ReqMeta,
    P(member): P<Uuid>,
    Body(r): Body<UpdateMemberReq>,
) -> ApiResult<Json<Value>> {
    user.require_admin()?;
    if !matches!(r.role.as_str(), "owner" | "admin" | "member") {
        return Err(AppError::bad_request("invalid role"));
    }
    let now = st.now();
    let mut tx = st.org_tx(user.org_id).await?;
    let (cur_role, status): (String, String) = sqlx::query_as("SELECT role, status FROM org_memberships WHERE user_id = $1 FOR UPDATE")
        .bind(member)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(AppError::not_found)?;
    if status == "disabled" {
        return Err(AppError::conflict("member is offboarded"));
    }
    let touches_privileged = cur_role != "member" || r.role != "member";
    if touches_privileged && !user.is_owner() {
        return Err(AppError::forbidden("only owners can change owner or administrator roles"));
    }
    if cur_role == "owner" && r.role != "owner" {
        let (owners,): (i64,) = sqlx::query_as("SELECT count(*) FROM org_memberships WHERE role = 'owner' AND status = 'active'")
            .fetch_one(&mut *tx)
            .await?;
        if owners <= 1 {
            return Err(AppError::conflict("the organization must keep at least one owner"));
        }
    }
    validate_member_grants(&r.grants, user.org_id, member, user.user_id)?;
    sqlx::query("UPDATE org_memberships SET role = $2 WHERE user_id = $1").bind(member).bind(&r.role).execute(&mut *tx).await?;
    if r.role == "member" && cur_role != "member" {
        // Demoted: drop the org admin key grant (rotation of the admin key is a client follow-up).
        sqlx::query("DELETE FROM key_grants WHERE keyring_id = $1 AND recipient_id = $2")
            .bind(format!("org-admin:{}", user.org_id))
            .bind(member)
            .execute(&mut *tx)
            .await?;
    }
    for g in &r.grants {
        store_grant(&mut tx, user.org_id, g, now).await?;
    }
    let rev = bump_revision(&mut tx, user.org_id).await?;
    audit::record(&mut tx, &st, &Actor::from(&user, &meta), Event::new("member_role_change", "user", member)).await?;
    tx.commit().await?;
    st.publish(user.org_id, rev);
    Ok(Json(json!({ "user_id": member, "role": r.role })))
}

/// One-action offboarding: disable, kill sessions, drop every permission and grant.
/// Returns the vaults the user could decrypt so the admin's client can rotate them.
pub async fn offboard(State(st): State<AppState>, user: AuthUser, meta: ReqMeta, P(member): P<Uuid>) -> ApiResult<Json<Value>> {
    user.require_admin()?;
    if member == user.user_id {
        return Err(AppError::bad_request("you cannot offboard yourself"));
    }
    let mut tx = st.org_tx(user.org_id).await?;
    let (role,): (String,) = sqlx::query_as("SELECT role FROM org_memberships WHERE user_id = $1 FOR UPDATE")
        .bind(member)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(AppError::not_found)?;
    if role != "member" && !user.is_owner() {
        return Err(AppError::forbidden("only owners can offboard administrators"));
    }
    let affected: Vec<(Uuid,)> = if role == "member" {
        sqlx::query_as("SELECT vault_id FROM vault_permissions WHERE user_id = $1").bind(member).fetch_all(&mut *tx).await?
    } else {
        // Admins held the org admin key, i.e. every project key.
        sqlx::query_as("SELECT id FROM vaults WHERE kind = 'project'").fetch_all(&mut *tx).await?
    };
    sqlx::query("UPDATE org_memberships SET status = 'disabled' WHERE user_id = $1").bind(member).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM vault_permissions WHERE user_id = $1").bind(member).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM key_grants WHERE recipient_id = $1").bind(member).execute(&mut *tx).await?;
    let rev = bump_revision(&mut tx, user.org_id).await?;
    audit::record(&mut tx, &st, &Actor::from(&user, &meta), Event::new("member_offboard", "user", member)).await?;
    tx.commit().await?;
    sqlx::query("UPDATE users SET status = 'disabled' WHERE id = $1").bind(member).execute(&st.db).await?;
    sqlx::query("DELETE FROM sessions WHERE user_id = $1").bind(member).execute(&st.db).await?;
    st.publish(user.org_id, rev);
    let email: Option<(String,)> = sqlx::query_as("SELECT email FROM users WHERE id = $1").bind(member).fetch_optional(&st.db).await?;
    if let Some((e,)) = email {
        st.notifier.notify(&e, Notice::AccountOffboarded, "your Arevei Vault access was removed");
    }
    Ok(Json(json!({ "affected_vault_ids": affected.into_iter().map(|a| a.0).collect::<Vec<_>>() })))
}
