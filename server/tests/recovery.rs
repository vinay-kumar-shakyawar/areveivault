//! Account recovery (architecture §9) against real Postgres + Redis: backup codes, moving to a
//! new authenticator, the delayed reset of two-step verification, and the recovery code.

mod common;

use arevei_core::engine::Engine;
use arevei_server::routes::recovery::MFA_RESET_WAIT;
use axum::http::StatusCode;
use common::*;
use serde_json::{json, Value};

async fn security(app: &TestApp, token: &str) -> Value {
    let r = app.call("GET", "/account/security", Some(token), None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    r.body
}

async fn verify(app: &TestApp, mfa_token: &Value, code: &str) -> Resp {
    app.call("POST", "/auth/mfa/verify", None, Some(json!({"mfa_token": mfa_token, "code": code, "device_name": "t"}))).await
}

/// Password step, then the given second factor.
async fn sign_in(app: &TestApp, u: &User, code: &str) -> Resp {
    let (_, step) = password_step(app, &u.email, PASSWORD, &u.secret_key).await.expect("password step");
    verify(app, &step["mfa_token"], code).await
}

#[tokio::test]
async fn backup_code_signs_in_once() {
    let app = spawn().await;
    app.state.capture_mail();
    let owner = signup(&app, "owner@arevei.com", None, true).await;
    assert_eq!(owner.backup_codes.len(), 10);
    assert_eq!(security(&app, &owner.token).await["backup_codes"], json!({"remaining": 10, "total": 10}));

    // Typed the way people type: upper case, no dash.
    let typed = owner.backup_codes[0].to_uppercase().replace('-', "");
    let r = sign_in(&app, &owner, &typed).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let token = r.body["session_token"].as_str().unwrap().to_string();
    assert_eq!(security(&app, &token).await["backup_codes"]["remaining"], 9);
    assert!(app.state.take_mail().iter().any(|m| m.to == owner.email && m.subject.contains("backup code was used")));

    // Single use, and a made-up code is no better than a wrong 6-digit code.
    assert_eq!(sign_in(&app, &owner, &owner.backup_codes[0]).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(sign_in(&app, &owner, "aaaaa-bbbbb").await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(sign_in(&app, &owner, "").await.status, StatusCode::UNAUTHORIZED);
    // The authenticator still works, and so does another code.
    assert_eq!(sign_in(&app, &owner, &next_totp(&app, &owner.totp_secret)).await.status, StatusCode::OK);
    assert_eq!(sign_in(&app, &owner, &owner.backup_codes[1]).await.status, StatusCode::OK);
}

#[tokio::test]
async fn new_codes_and_new_authenticator_need_the_master_password() {
    let app = spawn_with(|c| c.allow_signup = true).await;
    app.state.capture_mail();
    let mut owner = signup(&app, "owner@arevei.com", None, true).await;
    let other = signup(&app, "other@example.com", None, true).await;

    // No proof, a made-up proof, and another account's proof are all refused.
    for bad in [json!("nope"), json!(proof(&app, &other).await)] {
        let r = app.call("POST", "/account/mfa/backup-codes", Some(&owner.token), Some(json!({"proof": bad}))).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
        let r = app.call("POST", "/account/mfa/totp/start", Some(&owner.token), Some(json!({"proof": bad}))).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    }
    assert_eq!(app.call("POST", "/account/mfa/backup-codes", None, Some(json!({"proof": "x"}))).await.status, StatusCode::UNAUTHORIZED);

    // New backup codes replace the old set.
    let p = proof(&app, &owner).await;
    let r = app.call("POST", "/account/mfa/backup-codes", Some(&owner.token), Some(json!({"proof": p}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let fresh = strings(&r.body["backup_codes"]);
    assert_eq!(fresh.len(), 10);
    // A proof works once.
    assert_eq!(app.call("POST", "/account/mfa/backup-codes", Some(&owner.token), Some(json!({"proof": p}))).await.status, StatusCode::FORBIDDEN);
    assert_eq!(sign_in(&app, &owner, &owner.backup_codes[0]).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(sign_in(&app, &owner, &fresh[0]).await.status, StatusCode::OK);

    // Move to a new authenticator.
    let p = proof(&app, &owner).await;
    let s = app.call("POST", "/account/mfa/totp/start", Some(&owner.token), Some(json!({"proof": p}))).await;
    assert_eq!(s.status, StatusCode::OK, "{}", s.body);
    let new_secret = s.body["totp_secret"].as_str().unwrap().to_string();
    assert_ne!(new_secret, owner.totp_secret);
    // A wrong code is a 400 (a 401 would end the signed-in client's session), and changes nothing.
    let wrong = app.call("POST", "/account/mfa/totp/confirm", Some(&owner.token), Some(json!({"enroll_token": s.body["enroll_token"], "code": "000000"}))).await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST, "{}", wrong.body);
    // Another signed-in account cannot finish this enrolment.
    let code = next_totp(&app, &new_secret);
    let stolen = app.call("POST", "/account/mfa/totp/confirm", Some(&other.token), Some(json!({"enroll_token": s.body["enroll_token"], "code": code}))).await;
    assert_eq!(stolen.status, StatusCode::FORBIDDEN, "{}", stolen.body);
    let ok = app
        .call("POST", "/account/mfa/totp/confirm", Some(&owner.token), Some(json!({"enroll_token": s.body["enroll_token"], "code": next_totp(&app, &new_secret)})))
        .await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.body);
    let after_move = strings(&ok.body["backup_codes"]);
    assert_eq!(after_move.len(), 10);

    // Old authenticator and old backup codes are dead; the new ones work.
    assert_eq!(sign_in(&app, &owner, &next_totp(&app, &owner.totp_secret)).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(sign_in(&app, &owner, &fresh[1]).await.status, StatusCode::UNAUTHORIZED);
    owner.totp_secret = new_secret;
    assert!(login(&app, &owner).await.is_ok());
    assert_eq!(sign_in(&app, &owner, &after_move[0]).await.status, StatusCode::OK);
    let subjects: Vec<String> = app.state.take_mail().into_iter().filter(|m| m.to == owner.email).map(|m| m.subject).collect();
    assert!(subjects.iter().any(|s| s.contains("New backup codes")), "{subjects:?}");
    assert!(subjects.iter().any(|s| s.contains("Two-step verification was changed")), "{subjects:?}");
}

/// Request + confirm a reset of two-step verification. Returns the cancel token from the email.
async fn schedule_reset(app: &TestApp, u: &User) -> String {
    let (_, step) = password_step(app, &u.email, PASSWORD, &u.secret_key).await.expect("password step");
    let r = app.call("POST", "/auth/mfa/reset/request", None, Some(json!({"mfa_token": step["mfa_token"]}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["status"], "email_sent");
    let confirm = mailed_token(&app.state.take_mail(), "mfa-reset-confirm");
    let c = app.call("POST", "/auth/mfa/reset/confirm", None, Some(json!({"token": confirm}))).await;
    assert_eq!(c.status, StatusCode::OK, "{}", c.body);
    assert_eq!(c.body["status"], "pending");
    // The link works once.
    assert_eq!(app.call("POST", "/auth/mfa/reset/confirm", None, Some(json!({"token": confirm}))).await.status, StatusCode::BAD_REQUEST);
    mailed_token(&app.state.take_mail(), "mfa-reset-cancel")
}

#[tokio::test]
async fn lost_authenticator_is_reset_after_the_waiting_period() {
    let app = spawn().await;
    app.state.capture_mail();
    let owner = signup(&app, "owner@arevei.com", None, true).await;

    // The request needs the password step; an invented token gets nowhere.
    assert_eq!(app.call("POST", "/auth/mfa/reset/request", None, Some(json!({"mfa_token": "nope"}))).await.status, StatusCode::UNAUTHORIZED);
    let (_, step) = password_step(&app, &owner.email, PASSWORD, &owner.secret_key).await.unwrap();
    assert!(step.get("mfa_reset").is_none());
    let r = app.call("POST", "/auth/mfa/reset/request", None, Some(json!({"mfa_token": step["mfa_token"]}))).await;
    assert_eq!(r.body["status"], "email_sent", "{}", r.body);
    // Asking again straight away does not send a second email.
    let again = app.call("POST", "/auth/mfa/reset/request", None, Some(json!({"mfa_token": step["mfa_token"]}))).await;
    assert_eq!(again.body["status"], "email_sent");
    let mail = app.state.take_mail();
    assert_eq!(mail.iter().filter(|m| m.subject.contains("Confirm the reset")).count(), 1);
    let confirm = mailed_token(&mail, "mfa-reset-confirm");

    // Nothing can be set up before the link is opened.
    assert_eq!(app.call("POST", "/auth/mfa/reset/start", None, Some(json!({"mfa_token": step["mfa_token"]}))).await.status, StatusCode::FORBIDDEN);
    assert!(security(&app, &owner.token).await["mfa_reset"].is_null());

    let c = app.call("POST", "/auth/mfa/reset/confirm", None, Some(json!({"token": confirm}))).await;
    assert_eq!(c.status, StatusCode::OK, "{}", c.body);
    let effective = c.body["effective_at"].as_i64().unwrap();
    assert!((effective - (app.state.now() + MFA_RESET_WAIT)).abs() <= 5, "{effective}");
    assert!(app.state.take_mail().iter().any(|m| m.subject.contains("will be reset in 7 days") && m.body.contains("#mfa-reset-cancel=")));

    // Signed-in devices and the next password step both see it waiting; it is still not usable.
    assert_eq!(security(&app, &owner.token).await["mfa_reset"]["status"], "pending");
    let (_, step) = password_step(&app, &owner.email, PASSWORD, &owner.secret_key).await.unwrap();
    assert_eq!(step["mfa_reset"]["status"], "pending");
    assert_eq!(step["mfa_reset"]["effective_at"], effective);
    assert_eq!(app.call("POST", "/auth/mfa/reset/start", None, Some(json!({"mfa_token": step["mfa_token"]}))).await.status, StatusCode::FORBIDDEN);

    // One day before: the hourly maintenance run sends one reminder with a cancel link.
    app.state.advance_clock(MFA_RESET_WAIT - 3600);
    arevei_server::tasks::run_once(&app.state).await.unwrap();
    arevei_server::tasks::run_once(&app.state).await.unwrap();
    let mail = app.state.take_mail();
    assert_eq!(mail.iter().filter(|m| m.subject.contains("will be reset tomorrow")).count(), 1, "{mail:?}");

    // After the wait: password step → new authenticator → signed in, with new backup codes.
    app.state.advance_clock(3601);
    let (_, step) = password_step(&app, &owner.email, PASSWORD, &owner.secret_key).await.unwrap();
    assert_eq!(step["mfa_reset"]["status"], "ready");
    let s = app.call("POST", "/auth/mfa/reset/start", None, Some(json!({"mfa_token": step["mfa_token"]}))).await;
    assert_eq!(s.status, StatusCode::OK, "{}", s.body);
    let new_secret = s.body["totp_secret"].as_str().unwrap().to_string();
    let wrong = app.call("POST", "/auth/mfa/reset/finish", None, Some(json!({"enroll_token": s.body["enroll_token"], "code": "000000", "device_name": "new phone"}))).await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST, "{}", wrong.body);
    let f = app
        .call("POST", "/auth/mfa/reset/finish", None, Some(json!({"enroll_token": s.body["enroll_token"], "code": next_totp(&app, &new_secret), "device_name": "new phone"})))
        .await;
    assert_eq!(f.status, StatusCode::OK, "{}", f.body);
    assert_eq!(strings(&f.body["backup_codes"]).len(), 10);
    let token = f.body["session_token"].as_str().unwrap().to_string();
    assert!(security(&app, &token).await["mfa_reset"].is_null());
    // The enrolment cannot be replayed, and the reset is spent.
    let replay = app.call("POST", "/auth/mfa/reset/finish", None, Some(json!({"enroll_token": s.body["enroll_token"], "code": next_totp(&app, &new_secret), "device_name": "x"}))).await;
    assert_eq!(replay.status, StatusCode::BAD_REQUEST);
    let (_, step) = password_step(&app, &owner.email, PASSWORD, &owner.secret_key).await.unwrap();
    assert!(step.get("mfa_reset").is_none());
    assert_eq!(app.call("POST", "/auth/mfa/reset/start", None, Some(json!({"mfa_token": step["mfa_token"]}))).await.status, StatusCode::FORBIDDEN);

    // The old authenticator and the old backup codes no longer open the account.
    assert_eq!(sign_in(&app, &owner, &next_totp(&app, &owner.totp_secret)).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(sign_in(&app, &owner, &owner.backup_codes[0]).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(sign_in(&app, &owner, &next_totp(&app, &new_secret)).await.status, StatusCode::OK);
    assert!(app.state.take_mail().iter().any(|m| m.subject.contains("Two-step verification was reset")));
}

#[tokio::test]
async fn a_waiting_reset_can_be_cancelled() {
    let app = spawn().await;
    app.state.capture_mail();
    let owner = signup(&app, "owner@arevei.com", None, true).await;

    // 1. The cancel link from the email. A tampered link is refused.
    let cancel = schedule_reset(&app, &owner).await;
    let mut tampered = cancel.clone();
    tampered.pop();
    tampered.push(if cancel.ends_with('A') { 'B' } else { 'A' });
    assert_eq!(app.call("POST", "/auth/mfa/reset/cancel", None, Some(json!({"token": tampered}))).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(app.call("POST", "/auth/mfa/reset/cancel", None, Some(json!({"token": "junk"}))).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(security(&app, &owner.token).await["mfa_reset"]["status"], "pending");
    assert_eq!(app.call("POST", "/auth/mfa/reset/cancel", None, Some(json!({"token": cancel}))).await.status, StatusCode::NO_CONTENT);
    assert!(security(&app, &owner.token).await["mfa_reset"].is_null());
    assert!(app.state.take_mail().iter().any(|m| m.subject.contains("was cancelled")));
    // The old link cannot cancel a later reset: it is bound to the one it was issued for.
    app.state.advance_clock(1);
    let second = schedule_reset(&app, &owner).await;
    assert_ne!(second, cancel);
    assert_eq!(app.call("POST", "/auth/mfa/reset/cancel", None, Some(json!({"token": cancel}))).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(security(&app, &owner.token).await["mfa_reset"]["status"], "pending");

    // 2. A signed-in device.
    assert_eq!(app.call("DELETE", "/account/mfa/reset", Some(&owner.token), None).await.status, StatusCode::NO_CONTENT);
    assert!(security(&app, &owner.token).await["mfa_reset"].is_null());

    // 3. Signing in with the authenticator: it is not lost after all. A backup code does not cancel.
    schedule_reset(&app, &owner).await;
    assert_eq!(sign_in(&app, &owner, &owner.backup_codes[0]).await.status, StatusCode::OK);
    assert_eq!(security(&app, &owner.token).await["mfa_reset"]["status"], "pending");
    assert_eq!(sign_in(&app, &owner, &next_totp(&app, &owner.totp_secret)).await.status, StatusCode::OK);
    assert!(security(&app, &owner.token).await["mfa_reset"].is_null());

    // 4. Never finished: a ready reset lapses, and an unconfirmed request expires.
    schedule_reset(&app, &owner).await;
    app.state.advance_clock(2 * MFA_RESET_WAIT + 1);
    let (_, step) = password_step(&app, &owner.email, PASSWORD, &owner.secret_key).await.unwrap();
    assert!(step.get("mfa_reset").is_none());
    assert_eq!(app.call("POST", "/auth/mfa/reset/start", None, Some(json!({"mfa_token": step["mfa_token"]}))).await.status, StatusCode::FORBIDDEN);
    arevei_server::tasks::run_once(&app.state).await.unwrap();
    let r = app.call("POST", "/auth/mfa/reset/request", None, Some(json!({"mfa_token": step["mfa_token"]}))).await;
    assert_eq!(r.body["status"], "email_sent", "{}", r.body);
    let late = mailed_token(&app.state.take_mail(), "mfa-reset-confirm");
    app.state.advance_clock(24 * 3600 + 1);
    assert_eq!(app.call("POST", "/auth/mfa/reset/confirm", None, Some(json!({"token": late}))).await.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn recovery_code_replaces_a_forgotten_master_password() {
    const NEW_PASSWORD: &str = "A-Brand-New-Passphrase-77";
    let app = spawn().await;
    app.state.capture_mail();
    let mut owner = signup(&app, "owner@arevei.com", None, true).await;
    sync(&app, &mut owner).await;
    let uid = owner.user_id.clone();
    let item = put_item(&app, &mut owner, &uid, login_item("My bank", "https://bank.com", "me", "personal-pw", ""), None).await;
    assert_eq!(item.status, StatusCode::OK);
    let item_id = item.body["id"].as_str().unwrap().to_string();

    app.state.take_mail(); // the welcome email

    // Without a recovery code the request is accepted and nothing is sent.
    assert!(security(&app, &owner.token).await["recovery_code"].is_null());
    assert_eq!(app.call("POST", "/auth/recovery/request", None, Some(json!({"email": owner.email}))).await.status, StatusCode::NO_CONTENT);
    assert_eq!(app.call("POST", "/auth/recovery/request", None, Some(json!({"email": "nobody@example.com"}))).await.status, StatusCode::NO_CONTENT);
    assert!(app.state.take_mail().is_empty());

    // Create the code: needs the master password again; the server gets only auth + ciphertext.
    let rc = e(&mut owner.engine, "create_recovery_code", json!({}));
    let body = |p: &str| json!({"proof": p, "auth": rc["auth"], "wrapped_ask": rc["wrapped_ask"]});
    assert_eq!(app.call("PUT", "/account/recovery-code", Some(&owner.token), Some(body("nope"))).await.status, StatusCode::FORBIDDEN);
    let p = proof(&app, &owner).await;
    assert_eq!(app.call("PUT", "/account/recovery-code", Some(&owner.token), Some(body(&p))).await.status, StatusCode::NO_CONTENT);
    assert!(security(&app, &owner.token).await["recovery_code"]["created_at"].is_i64());
    let code = rc["recovery_code"].as_str().unwrap().to_string();
    app.state.take_mail();

    // The user forgets the password and loses the Secret Key. A new browser asks for the link.
    // (One email per account per five-minute window: move to the start of the next window.)
    app.state.advance_clock(300 - app.state.now() % 300 + 1);
    assert_eq!(app.call("POST", "/auth/recovery/request", None, Some(json!({"email": "Owner@Arevei.com "}))).await.status, StatusCode::NO_CONTENT);
    let mail = app.state.take_mail();
    assert_eq!(mail.len(), 1, "{mail:?}");
    let link = mailed_token(&mail, "recover");
    // A second request inside five minutes sends nothing.
    assert_eq!(app.call("POST", "/auth/recovery/request", None, Some(json!({"email": owner.email}))).await.status, StatusCode::NO_CONTENT);
    assert!(app.state.take_mail().is_empty());

    let mut eng = Engine::new();
    let sk2 = e(&mut eng, "generate_secret_key", json!({}))["secret_key"].as_str().unwrap().to_string();
    let params = e(&mut eng, "new_account_params", json!({}));
    e(&mut eng, "derive", json!({"password": NEW_PASSWORD, "secret_key": sk2, "salt": params["salt"], "kdf": params["kdf"]}));
    let reg = e(&mut eng, "opaque_register_start", json!({}));
    let auth = e(&mut eng, "recovery_auth", json!({"recovery_code": code}))["auth"].clone();
    let start = |auth: Value, code: String| json!({"token": link, "auth": auth, "code": code, "registration_request": reg["message"]});

    // Wrong recovery code, then right code with a wrong second factor: both refused, nothing released.
    let other_auth = arevei_core::encoding::b64(&*arevei_core::recovery::RecoveryKey::generate().auth());
    let r = app.call("POST", "/auth/recovery/start", None, Some(start(json!(other_auth), next_totp(&app, &owner.totp_secret)))).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.body);
    let r = app.call("POST", "/auth/recovery/start", None, Some(start(auth.clone(), "000000".into()))).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.body);
    assert!(r.body.get("keyset").is_none());

    let s = app.call("POST", "/auth/recovery/start", None, Some(start(auth.clone(), next_totp(&app, &owner.totp_secret)))).await;
    assert_eq!(s.status, StatusCode::OK, "{}", s.body);
    assert_eq!(s.body["email"], owner.email);
    // The emailed link is spent.
    let again = app.call("POST", "/auth/recovery/start", None, Some(start(auth.clone(), next_totp(&app, &owner.totp_secret)))).await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST);

    let out = e(&mut eng, "recover", json!({"recovery_code": code, "keyset": s.body["keyset"], "wrapped_ask": s.body["wrapped_ask"], "salt": params["salt"], "kdf": params["kdf"]}));
    let fin = e(&mut eng, "opaque_register_finish", json!({"response": s.body["registration_response"]}));

    // Nothing has changed yet: the old password still signs in.
    assert!(login(&app, &owner).await.is_ok());

    // A keyset for other identity keys is refused, and the recovery can still be finished.
    let mut forged = out["keyset"].clone();
    let mut stranger = Engine::new();
    let sp = e(&mut stranger, "new_account_params", json!({}));
    e(&mut stranger, "derive", json!({"password": NEW_PASSWORD, "secret_key": sk2, "salt": sp["salt"], "kdf": sp["kdf"]}));
    let other_ks = e(&mut stranger, "create_account", json!({"user_id": uid, "email": owner.email, "salt": sp["salt"], "kdf": sp["kdf"], "create_org_id": null, "now": 0}));
    forged["public_keys"] = other_ks["keyset"]["public_keys"].clone();
    let finish = |ks: &Value| json!({"recovery_token": s.body["recovery_token"], "registration_upload": fin["upload"], "keyset": ks, "device_name": "new laptop"});
    let r = app.call("POST", "/auth/recovery/finish", None, Some(finish(&forged))).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);

    let f = app.call("POST", "/auth/recovery/finish", None, Some(finish(&out["keyset"]))).await;
    assert_eq!(f.status, StatusCode::OK, "{}", f.body);
    let token = f.body["session_token"].as_str().unwrap().to_string();
    assert_eq!(f.body["user_id"], uid);
    // Finished once.
    assert_eq!(app.call("POST", "/auth/recovery/finish", None, Some(finish(&out["keyset"]))).await.status, StatusCode::BAD_REQUEST);

    // Every earlier session is gone, the recovery code is spent, the account holder is told.
    assert_eq!(app.call("GET", "/auth/session", Some(&owner.token), None).await.status, StatusCode::UNAUTHORIZED);
    assert!(security(&app, &token).await["recovery_code"].is_null());
    assert!(app.state.take_mail().iter().any(|m| m.subject.contains("master password was replaced")));

    // The old secrets no longer sign in; the new ones do, and the vault still decrypts.
    assert!(password_step(&app, &owner.email, PASSWORD, &owner.secret_key).await.is_err());
    let (mut fresh, step) = password_step(&app, &owner.email, NEW_PASSWORD, &sk2).await.expect("new password signs in");
    let v = verify(&app, &step["mfa_token"], &next_totp(&app, &owner.totp_secret)).await;
    assert_eq!(v.status, StatusCode::OK, "{}", v.body);
    let ks = app.call("GET", "/keyset", v.body["session_token"].as_str(), None).await;
    e(&mut fresh, "unlock", json!({"keyset": ks.body}));
    let mut recovered = User {
        engine: fresh,
        token: v.body["session_token"].as_str().unwrap().to_string(),
        email: owner.email.clone(),
        secret_key: sk2,
        user_id: uid,
        totp_secret: owner.totp_secret.clone(),
        backup_codes: Vec::new(),
        pinned: owner.pinned.clone(),
        session: v.body.clone(),
    };
    let sy = sync(&app, &mut recovered).await;
    assert!(sy["_warnings"].as_array().unwrap().is_empty(), "{}", sy["_warnings"]);
    let got = e(&mut recovered.engine, "get_item", json!({"id": item_id}));
    assert_eq!(got["item"]["data"]["password"], "personal-pw");
    // Still the owner of the same organization.
    assert_eq!(recovered.session["role"], "owner");
}

#[tokio::test]
async fn recovery_code_can_be_removed_and_recovery_is_refused_without_email() {
    let app = spawn().await;
    let mut owner = signup(&app, "owner@arevei.com", None, true).await;
    // No SMTP and no capture: the status says so, and a reset by email is refused up front.
    assert_eq!(security(&app, &owner.token).await["email_enabled"], false);
    let (_, step) = password_step(&app, &owner.email, PASSWORD, &owner.secret_key).await.unwrap();
    let r = app.call("POST", "/auth/mfa/reset/request", None, Some(json!({"mfa_token": step["mfa_token"]}))).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);

    app.state.capture_mail();
    assert_eq!(security(&app, &owner.token).await["email_enabled"], true);
    let rc = e(&mut owner.engine, "create_recovery_code", json!({}));
    let p = proof(&app, &owner).await;
    let put = app.call("PUT", "/account/recovery-code", Some(&owner.token), Some(json!({"proof": p, "auth": rc["auth"], "wrapped_ask": rc["wrapped_ask"]}))).await;
    assert_eq!(put.status, StatusCode::NO_CONTENT, "{}", put.body);
    // Malformed input is refused before the proof is spent.
    let p = proof(&app, &owner).await;
    let bad = app.call("PUT", "/account/recovery-code", Some(&owner.token), Some(json!({"proof": p, "auth": "AAAA", "wrapped_ask": rc["wrapped_ask"]}))).await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);

    assert_eq!(app.call("DELETE", "/account/recovery-code", Some(&owner.token), None).await.status, StatusCode::NO_CONTENT);
    assert!(security(&app, &owner.token).await["recovery_code"].is_null());
    app.state.take_mail();
    assert_eq!(app.call("POST", "/auth/recovery/request", None, Some(json!({"email": owner.email}))).await.status, StatusCode::NO_CONTENT);
    assert!(app.state.take_mail().is_empty());
}

#[tokio::test]
async fn signup_sends_a_welcome_email_and_tells_staff() {
    let app = spawn_with(|c| {
        c.signup_notify_to = vec!["vinay@arevei.com".into()];
        c.signup_notify_cc = vec!["varun@arevei.com".into(), "rishabh@arevei.com".into()];
    })
    .await;
    app.state.capture_mail();
    let owner = signup(&app, "owner@example.com", None, true).await;
    let mail = app.state.take_mail();
    assert_eq!(mail.len(), 2, "{mail:?}");
    let welcome = mail.iter().find(|m| m.to == owner.email).expect("welcome email");
    assert_eq!(welcome.subject, "Welcome to Arevei Vault");
    assert!(welcome.cc.is_empty());
    assert!(welcome.body.contains("https://vault.test/signin"));
    let staff = mail.iter().find(|m| m.to == "vinay@arevei.com").expect("staff email");
    assert_eq!(staff.cc, ["varun@arevei.com", "rishabh@arevei.com"]);
    assert!(staff.subject.contains("owner@example.com"));
    // Nothing secret goes to staff.
    assert!(!staff.body.contains(&owner.secret_key) && !staff.body.contains(&owner.totp_secret));
}
