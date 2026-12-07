//! Sharing single items by email across organizations, joining a team with an account that
//! already exists, and moving an older account off its Secret Key.
//! Needs Postgres + Redis like `api.rs`.

mod common;

use arevei_core::engine::Engine;
use arevei_core::opaque::opaque_ke::{RegistrationRequest, RegistrationUpload, ServerRegistration};
use arevei_core::opaque::Suite;
use axum::http::StatusCode;
use common::*;
use serde_json::{json, Value};

fn titles(engine: &mut Engine, args: Value) -> Vec<String> {
    e(engine, "list_items", args).as_array().unwrap().iter().map(|i| i["title"].as_str().unwrap().to_string()).collect()
}

/// What the web app does after every sync: hand the share key to recipients who can take it.
async fn complete_pending(app: &TestApp, u: &mut User) -> usize {
    let pending = e(&mut u.engine, "pending_item_shares", json!({})).as_array().unwrap().clone();
    for p in &pending {
        let grant = e(&mut u.engine, "grant_item_share", json!({"item_id": p["item_id"], "user_id": p["user_id"], "public_keys": p["public_keys"]}));
        let path = format!("/items/{}/shares/{}", p["item_id"].as_str().unwrap(), p["share_id"].as_str().unwrap());
        let r = app.call("PUT", &path, Some(&u.token), Some(json!({"grant": grant}))).await;
        assert_eq!(r.status, StatusCode::OK, "grant: {}", r.body);
    }
    pending.len()
}

/// Gives the item a share key (first share) and creates the share.
async fn share(app: &TestApp, u: &mut User, item_id: &str, email: &str, role: &str) -> Resp {
    let prep = e(&mut u.engine, "share_item_prepare", json!({"item_id": item_id}));
    if !prep["item"].is_null() {
        let r = app.call("PUT", &format!("/items/{item_id}"), Some(&u.token), Some(prep["item"].clone())).await;
        assert_eq!(r.status, StatusCode::OK, "prepare: {}", r.body);
        e(&mut u.engine, "sync_apply", json!({"items": [r.body]}));
    }
    app.call("POST", &format!("/items/{item_id}/shares"), Some(&u.token), Some(json!({"email": email, "role": role}))).await
}

#[tokio::test]
async fn share_an_item_with_another_account() {
    let app = spawn_with(|c| c.allow_signup = true).await;
    app.state.capture_mail();
    let mut alice = signup(&app, "alice@a.com", None, true).await;
    let mut bob = signup(&app, "bob@b.com", None, true).await;
    let mut carol = signup(&app, "carol@c.com", None, true).await;
    assert_ne!(alice.session["org_id"], bob.session["org_id"]);
    app.state.take_mail();
    let alice_vault = alice.user_id.clone();
    let r = put_item(&app, &mut alice, &alice_vault, login_item("Netflix", "https://netflix.com", "family", "pw-one", ""), None).await;
    let item = r.body["id"].as_str().unwrap().to_string();
    put_item(&app, &mut alice, &alice_vault, login_item("Bank", "https://bank.com", "alice", "private", ""), None).await;

    // Sharing needs the share key first; nobody but the owner can do either.
    let r = app.call("POST", &format!("/items/{item}/shares"), Some(&alice.token), Some(json!({"email": "bob@b.com", "role": "viewer"}))).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);
    let r = app.call("POST", &format!("/items/{item}/shares"), Some(&bob.token), Some(json!({"email": "carol@c.com", "role": "viewer"}))).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(share(&app, &mut alice, &item, "alice@a.com", "viewer").await.status, StatusCode::BAD_REQUEST);
    assert_eq!(share(&app, &mut alice, &item, "bob@b.com", "owner").await.status, StatusCode::BAD_REQUEST);

    // Bob has an account: the share is his at once, and the email only tells him about it.
    let r = share(&app, &mut alice, &item, "Bob@B.com ", "viewer").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let share_id = r.body["id"].as_str().unwrap().to_string();
    assert_eq!(r.body["recipient_id"], json!(bob.user_id));
    assert_eq!(r.body["shared_by"], "alice@a.com");
    let mail = app.state.take_mail();
    assert_eq!(mail.len(), 1, "{mail:?}");
    assert_eq!(mail[0].to, "bob@b.com");
    assert!(mail[0].subject.contains("alice@a.com"));
    assert!(!mail[0].body.contains("#share="), "{}", mail[0].body);
    // Until Alice's client has sealed the key to him, Bob is sent nothing.
    assert!(sync(&app, &mut bob).await["shared_items"].as_array().unwrap().is_empty());

    // Alice's client hands over the key on its next sync; then Bob has the item, and only it.
    let sy = sync(&app, &mut alice).await;
    assert_eq!(sy["item_shares"][0]["recipient_id"], json!(bob.user_id));
    assert_eq!(complete_pending(&app, &mut alice).await, 1);
    sync(&app, &mut alice).await;
    assert_eq!(complete_pending(&app, &mut alice).await, 0);
    assert_eq!(titles(&mut alice.engine, json!({"shared": "out"})), vec!["Netflix"]);
    let sy = sync(&app, &mut bob).await;
    assert!(sy["_warnings"].as_array().unwrap().is_empty(), "{}", sy["_warnings"]);
    assert_eq!(sy["shared_items"].as_array().unwrap().len(), 1);
    assert!(sy["items"].as_array().unwrap().is_empty());
    assert_eq!(titles(&mut bob.engine, json!({"shared": "in"})), vec!["Netflix"]);
    let got = e(&mut bob.engine, "get_item", json!({"id": item}));
    assert_eq!(got["item"]["data"]["password"], "pw-one");
    assert_eq!(got["shared_in"]["shared_by"], "alice@a.com");
    assert_eq!(got["role"], "read_only");
    assert!(sync(&app, &mut carol).await["shared_items"].as_array().unwrap().is_empty());

    // A viewer cannot write, share on, or reach the item through the owner's routes.
    let forged = json!({"version": 3, "expected_version": 2, "wrapped_key": "AAAA", "payload": "AAAA"});
    assert_eq!(app.call("PUT", &format!("/shared/items/{item}"), Some(&bob.token), Some(forged.clone())).await.status, StatusCode::FORBIDDEN);
    assert_eq!(app.call("PUT", &format!("/shared/items/{item}"), Some(&carol.token), Some(forged)).await.status, StatusCode::NOT_FOUND);
    assert_eq!(app.call("DELETE", &format!("/items/{item}"), Some(&bob.token), None).await.status, StatusCode::NOT_FOUND);
    assert_eq!(app.call("DELETE", &format!("/items/{item}/shares/{share_id}"), Some(&bob.token), None).await.status, StatusCode::NOT_FOUND);
    assert_eq!(app.call("PUT", &format!("/items/{item}/shares/{share_id}"), Some(&bob.token), Some(json!({"role": "editor"}))).await.status, StatusCode::NOT_FOUND);

    // Editor: Bob writes a new version; Alice reads it and sees who changed it.
    let r = app.call("PUT", &format!("/items/{item}/shares/{share_id}"), Some(&alice.token), Some(json!({"role": "editor"}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    sync(&app, &mut bob).await;
    let req = e(&mut bob.engine, "encrypt_item", json!({"vault_id": alice_vault, "item_id": item, "item": login_item("Netflix", "https://netflix.com", "family", "pw-two", ""), "now": app.state.now()}));
    assert_eq!(req["share_id"], json!(share_id));
    // Through the vault route it is refused: Bob has no access to Alice's vault.
    assert_eq!(app.call("PUT", &format!("/items/{item}"), Some(&bob.token), Some(req.clone())).await.status, StatusCode::NOT_FOUND);
    let r = app.call("PUT", &format!("/shared/items/{item}"), Some(&bob.token), Some(req.clone())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["updated_by"], json!(bob.user_id));
    // The same write again is a conflict that carries the current row.
    let r = app.call("PUT", &format!("/shared/items/{item}"), Some(&bob.token), Some(req)).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert!(r.body["current"].is_object());
    sync(&app, &mut alice).await;
    assert_eq!(e(&mut alice.engine, "get_item", json!({"id": item}))["item"]["data"]["password"], "pw-two");
    // Alice edits; the share key stays, Bob follows.
    let r = put_item(&app, &mut alice, &alice_vault, login_item("Netflix", "https://netflix.com", "family", "pw-three", ""), Some(&item)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["share_key_version"], 1);
    sync(&app, &mut bob).await;
    assert_eq!(e(&mut bob.engine, "get_item", json!({"id": item}))["item"]["data"]["password"], "pw-three");
    // A client that does not know the item is shared cannot quietly drop its share key.
    let mut stale = e(&mut alice.engine, "encrypt_item", json!({"vault_id": alice_vault, "item_id": item, "item": login_item("Netflix", "https://netflix.com", "family", "x", ""), "now": app.state.now()}));
    stale["share_key"] = Value::Null;
    stale["share_key_version"] = json!(0);
    assert_eq!(app.call("PUT", &format!("/items/{item}"), Some(&alice.token), Some(stale)).await.status, StatusCode::CONFLICT);

    // The next item goes to him the same way.
    let r = put_item(&app, &mut alice, &alice_vault, login_item("Wi-Fi", "https://router.local", "admin", "wifi-pw", ""), None).await;
    let wifi = r.body["id"].as_str().unwrap().to_string();
    app.state.take_mail();
    let r = share(&app, &mut alice, &wifi, "bob@b.com", "viewer").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["recipient_id"], json!(bob.user_id));
    assert!(r.body["public_keys"]["x25519"].is_string());
    let mail = app.state.take_mail();
    assert_eq!(mail.len(), 1);
    assert!(!mail[0].body.contains("#share="), "{}", mail[0].body);
    sync(&app, &mut alice).await;
    assert_eq!(complete_pending(&app, &mut alice).await, 1);
    sync(&app, &mut bob).await;
    assert_eq!(titles(&mut bob.engine, json!({"shared": "in"})).len(), 2);

    // Someone without an account is told by email; the share is theirs once they sign up.
    let r = share(&app, &mut alice, &wifi, "dave@d.com", "viewer").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body["recipient_id"].is_null(), "{}", r.body);
    assert_eq!(app.state.take_mail().len(), 1);
    let mut dave = signup(&app, "dave@d.com", None, true).await;
    sync(&app, &mut alice).await;
    assert_eq!(complete_pending(&app, &mut alice).await, 1);
    sync(&app, &mut dave).await;
    assert_eq!(titles(&mut dave.engine, json!({})), vec!["Wi-Fi"]);

    // Access taken away: gone from Bob's list at once, and the share key is replaced.
    app.state.take_mail();
    assert_eq!(app.call("DELETE", &format!("/items/{item}/shares/{share_id}"), Some(&alice.token), None).await.status, StatusCode::NO_CONTENT);
    assert_eq!(app.state.take_mail().len(), 1);
    sync(&app, &mut alice).await;
    let rot = e(&mut alice.engine, "rotate_item_share", json!({"item_id": item, "recipients": []}));
    let r = app.call("PUT", &format!("/items/{item}"), Some(&alice.token), Some(rot)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["share_key_version"], 2);
    sync(&app, &mut bob).await;
    assert_eq!(titles(&mut bob.engine, json!({"shared": "in"})), vec!["Wi-Fi"]);
    assert_eq!(app.call("PUT", &format!("/shared/items/{item}"), Some(&bob.token), Some(json!({"version": 9, "expected_version": 8, "wrapped_key": "A", "payload": "A"}))).await.status, StatusCode::NOT_FOUND);

    // Replacing the key of an item that is still shared: whoever stays gets the new one in the same request.
    let sy = sync(&app, &mut alice).await;
    let staying: Vec<Value> = sy["item_shares"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["item_id"] == json!(wifi) && s["recipient_id"] == json!(bob.user_id))
        .map(|s| json!({"share_id": s["id"], "user_id": s["recipient_id"], "public_keys": s["public_keys"]}))
        .collect();
    assert_eq!(staying.len(), 1);
    let rot = e(&mut alice.engine, "rotate_item_share", json!({"item_id": wifi, "recipients": staying}));
    let r = app.call("PUT", &format!("/items/{wifi}"), Some(&alice.token), Some(rot)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    sync(&app, &mut bob).await;
    assert_eq!(titles(&mut bob.engine, json!({"shared": "in"})), vec!["Wi-Fi"]);
    // Dave was not handed the new key: nothing until Alice's client completes his share again.
    sync(&app, &mut dave).await;
    assert!(titles(&mut dave.engine, json!({})).is_empty());
    sync(&app, &mut alice).await;
    assert_eq!(complete_pending(&app, &mut alice).await, 1);
    sync(&app, &mut dave).await;
    assert_eq!(titles(&mut dave.engine, json!({})), vec!["Wi-Fi"]);

    // A recipient can drop an item from their own list; trashing it hides it from everyone.
    let wifi_share = sync(&app, &mut bob).await["shared_items"][0]["share_id"].as_str().unwrap().to_string();
    assert_eq!(app.call("DELETE", &format!("/shared/{wifi_share}"), Some(&dave.token), None).await.status, StatusCode::NOT_FOUND);
    assert_eq!(app.call("DELETE", &format!("/shared/{wifi_share}"), Some(&bob.token), None).await.status, StatusCode::NO_CONTENT);
    sync(&app, &mut bob).await;
    assert!(titles(&mut bob.engine, json!({})).is_empty());
    assert_eq!(app.call("DELETE", &format!("/items/{wifi}"), Some(&alice.token), None).await.status, StatusCode::NO_CONTENT);
    sync(&app, &mut dave).await;
    assert!(titles(&mut dave.engine, json!({})).is_empty());

    // The audit log of Alice's organization has the sharing history.
    let log = app.call("GET", "/audit?limit=100", Some(&alice.token), None).await;
    let events: Vec<&str> = log.body.as_array().unwrap().iter().filter_map(|ev| ev["event_type"].as_str()).collect();
    for expected in ["item_share", "item_unshare", "item_share_role", "item_share_leave"] {
        assert!(events.contains(&expected), "{expected} missing from {events:?}");
    }
}

/// Without open sign-up, an item can only be shared with someone who has an account.
#[tokio::test]
async fn sharing_respects_closed_signup() {
    let app = spawn().await;
    let mut owner = signup(&app, "owner@arevei.com", None, true).await;
    let vault = owner.user_id.clone();
    let r = put_item(&app, &mut owner, &vault, login_item("X", "https://x.com", "u", "p", ""), None).await;
    let item = r.body["id"].as_str().unwrap().to_string();
    let r = share(&app, &mut owner, &item, "nobody@example.com", "viewer").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
}

#[tokio::test]
async fn existing_account_joins_a_team_by_invitation() {
    let app = spawn_with(|c| c.allow_signup = true).await;
    app.state.capture_mail();
    let mut owner = signup(&app, "owner@arevei.com", None, true).await;
    let mut bob = signup(&app, "bob@gmail.com", None, true).await;
    let team = signup(&app, "lead@other.com", None, true).await;
    let bob_vault = bob.user_id.clone();
    let r = put_item(&app, &mut bob, &bob_vault, login_item("Bob's bank", "https://bank.com", "bob", "bob-pw", ""), None).await;
    assert_eq!(r.status, StatusCode::OK);
    let old_org = bob.session["org_id"].clone();
    app.state.take_mail();

    // Inviting an address that already has an account works now, and says so.
    let inv = app.call("POST", "/org/invites", Some(&owner.token), Some(json!({"email": "bob@gmail.com", "role": "member"}))).await;
    assert_eq!(inv.status, StatusCode::OK, "{}", inv.body);
    assert_eq!(inv.body["has_account"], true);
    let token = inv.body["invite_token"].as_str().unwrap().to_string();
    let mail = app.state.take_mail();
    assert!(mail.iter().any(|m| m.to == "bob@gmail.com" && m.body.contains("/signup?invite=")), "{mail:?}");
    // Someone already in the organization is not invited again.
    assert_eq!(app.call("POST", "/org/invites", Some(&owner.token), Some(json!({"email": "owner@arevei.com", "role": "member"}))).await.status, StatusCode::CONFLICT);

    // Only the invited account can accept.
    let r = app.call("POST", "/org/invites/accept", Some(&team.token), Some(json!({"invite_token": token}))).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = app.call("POST", "/org/invites/accept", Some(&bob.token), Some(json!({"invite_token": token}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["status"], "pending_approval");
    assert_eq!(app.call("POST", "/org/invites/accept", Some(&bob.token), Some(json!({"invite_token": token}))).await.status, StatusCode::FORBIDDEN);

    // Same session, new organization; the personal item came along and still opens.
    let s = app.call("GET", "/auth/session", Some(&bob.token), None).await;
    assert_eq!(s.body["org_id"], owner.session["org_id"]);
    assert_ne!(s.body["org_id"], old_org);
    assert_eq!(s.body["status"], "pending_approval");
    bob.pinned = None;
    let sy = sync(&app, &mut bob).await;
    assert_eq!(sy["items"].as_array().unwrap().len(), 1);
    assert_eq!(titles(&mut bob.engine, json!({})), vec!["Bob's bank"]);
    // The owner sees a member waiting, and nothing of Bob's vault.
    let sy = sync(&app, &mut owner).await;
    let row = sy["members"].as_array().unwrap().iter().find(|m| m["email"] == "bob@gmail.com").expect("bob listed").clone();
    assert_eq!(row["status"], "pending_approval");
    assert!(sy["items"].as_array().unwrap().is_empty());

    // Approval, then a project shared the usual way.
    let approval = e(&mut owner.engine, "approve_member", json!({"user_id": bob.user_id, "email": bob.email, "public_keys": row["public_keys"], "now": app.state.now()}));
    let r = app.call("POST", &format!("/org/members/{}/approve", bob.user_id), Some(&owner.token), Some(json!({"cert": approval["cert"], "grants": approval["grants"]}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let vault = e(&mut owner.engine, "create_vault", json!({"name": "Website"}));
    assert_eq!(app.call("POST", "/vaults", Some(&owner.token), Some(vault.clone())).await.status, StatusCode::OK);
    sync(&app, &mut owner).await;
    let vid = vault["id"].as_str().unwrap().to_string();
    put_item(&app, &mut owner, &vid, login_item("WP admin", "https://acme.com", "admin", "wp-pw", ""), None).await;
    let grant = e(&mut owner.engine, "grant_vault", json!({"vault_id": vid, "user_id": bob.user_id}));
    let r = app.call("PUT", &format!("/vaults/{vid}/members/{}", bob.user_id), Some(&owner.token), Some(json!({"role": "member", "copy_only": false, "grant": grant}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let sy = sync(&app, &mut bob).await;
    assert!(sy["_warnings"].as_array().unwrap().is_empty(), "{}", sy["_warnings"]);
    let mut all = titles(&mut bob.engine, json!({}));
    all.sort();
    assert_eq!(all, vec!["Bob's bank", "WP admin"]);
    // Bob can still sign in from a new browser and write to his own vault.
    let mut bob2 = login(&app, &bob).await.expect("login after joining");
    sync(&app, &mut bob2).await;
    let r = put_item(&app, &mut bob2, &bob_vault, login_item("New", "https://new.com", "b", "p", ""), None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);

    // An account with projects of its own brings them along.
    let mut lead = team;
    sync(&app, &mut lead).await;
    let project = e(&mut lead.engine, "create_vault", json!({"name": "Their project"}));
    assert_eq!(app.call("POST", "/vaults", Some(&lead.token), Some(project.clone())).await.status, StatusCode::OK);
    sync(&app, &mut lead).await;
    let pid = project["id"].as_str().unwrap().to_string();
    assert_eq!(put_item(&app, &mut lead, &pid, login_item("Lead's server", "https://srv.example", "root", "srv-pw", ""), None).await.status, StatusCode::OK);
    let inv = app.call("POST", "/org/invites", Some(&owner.token), Some(json!({"email": "lead@other.com", "role": "member"}))).await;
    let r = app.call("POST", "/org/invites/accept", Some(&lead.token), Some(json!({"invite_token": inv.body["invite_token"]}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(app.call("GET", "/auth/session", Some(&lead.token), None).await.body["org_id"], owner.session["org_id"]);
    // Projects show once the new team's administrator has approved the account.
    let sy = sync(&app, &mut owner).await;
    let row = sy["members"].as_array().unwrap().iter().find(|m| m["email"] == "lead@other.com").expect("lead listed").clone();
    let approval = e(&mut owner.engine, "approve_member", json!({"user_id": lead.user_id, "email": lead.email, "public_keys": row["public_keys"], "now": app.state.now()}));
    let r = app.call("POST", &format!("/org/members/{}/approve", lead.user_id), Some(&owner.token), Some(json!({"cert": approval["cert"], "grants": approval["grants"]}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    lead.pinned = None;
    sync(&app, &mut lead).await;
    assert_eq!(titles(&mut lead.engine, json!({})), vec!["Lead's server"]);

    // An account whose own team has other members stays where it is.
    let solo = signup(&app, "solo@else.com", None, true).await;
    let inv = app.call("POST", "/org/invites", Some(&solo.token), Some(json!({"email": "owner@arevei.com", "role": "member"}))).await;
    assert_eq!(inv.status, StatusCode::OK, "{}", inv.body);
    let r = app.call("POST", "/org/invites/accept", Some(&owner.token), Some(json!({"invite_token": inv.body["invite_token"]}))).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);
    assert_eq!(app.call("GET", "/auth/session", Some(&owner.token), None).await.body["role"], "owner");
}

/// A whole project shared by email: every item in it, and the ones added later.
#[tokio::test]
async fn share_a_whole_project() {
    let app = spawn_with(|c| c.allow_signup = true).await;
    app.state.capture_mail();
    let mut alice = signup(&app, "alice@a.com", None, true).await;
    let mut bob = signup(&app, "bob@b.com", None, true).await;
    let vault = e(&mut alice.engine, "create_vault", json!({"name": "Support"}));
    assert_eq!(app.call("POST", "/vaults", Some(&alice.token), Some(vault.clone())).await.status, StatusCode::OK);
    sync(&app, &mut alice).await;
    let vid = vault["id"].as_str().unwrap().to_string();
    put_item(&app, &mut alice, &vid, login_item("Zoho", "https://zoho.com", "a", "p1", ""), None).await;
    put_item(&app, &mut alice, &vid, login_item("Mail", "https://mail.com", "a", "p2", ""), None).await;
    app.state.take_mail();

    // What the web app does after a sync: give shared items a share key, then hand it over.
    async fn deliver(app: &TestApp, u: &mut User) {
        let sy = sync(app, u).await;
        let mut ids: Vec<String> = sy["item_shares"].as_array().unwrap().iter().map(|s| s["item_id"].as_str().unwrap().to_string()).collect();
        ids.sort();
        ids.dedup();
        for id in ids {
            let prep = e(&mut u.engine, "share_item_prepare", json!({"item_id": id}));
            if !prep["item"].is_null() {
                let r = app.call("PUT", &format!("/items/{id}"), Some(&u.token), Some(prep["item"].clone())).await;
                assert_eq!(r.status, StatusCode::OK, "prepare: {}", r.body);
            }
        }
        sync(app, u).await;
        complete_pending(app, u).await;
    }

    assert_eq!(app.call("POST", &format!("/vaults/{vid}/shares"), Some(&bob.token), Some(json!({"email": "x@y.com", "role": "viewer"}))).await.status, StatusCode::NOT_FOUND);
    let r = app.call("POST", &format!("/vaults/{vid}/shares"), Some(&alice.token), Some(json!({"email": "bob@b.com", "role": "viewer"}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["has_account"], true);
    let share_id = r.body["id"].as_str().unwrap().to_string();
    let mail = app.state.take_mail();
    assert_eq!(mail.len(), 1, "one email for the project, not one per item: {mail:?}");
    deliver(&app, &mut alice).await;
    let sy = sync(&app, &mut alice).await;
    assert_eq!(sy["vault_shares"].as_array().unwrap().len(), 1);
    sync(&app, &mut bob).await;
    let mut got = titles(&mut bob.engine, json!({"shared": "in"}));
    got.sort();
    assert_eq!(got, vec!["Mail", "Zoho"]);

    // An item added later is shared too.
    put_item(&app, &mut alice, &vid, login_item("Server", "https://srv.com", "a", "p3", ""), None).await;
    deliver(&app, &mut alice).await;
    sync(&app, &mut bob).await;
    assert_eq!(titles(&mut bob.engine, json!({"shared": "in"})).len(), 3);

    // Taking the project away takes all of it away.
    assert_eq!(app.call("DELETE", &format!("/vaults/{vid}/shares/{share_id}"), Some(&alice.token), None).await.status, StatusCode::NO_CONTENT);
    sync(&app, &mut bob).await;
    assert!(titles(&mut bob.engine, json!({"shared": "in"})).is_empty());
    assert!(sync(&app, &mut alice).await["vault_shares"].as_array().unwrap().is_empty());
}

/// An account created while a Secret Key was still part of signing in: it opens the old way
/// once, is re-wrapped under the master password alone, and then never needs the key again.
#[tokio::test]
async fn secret_key_account_moves_to_password_only() {
    let app = spawn().await;
    app.state.capture_mail();
    let owner = signup(&app, "owner@arevei.com", None, true).await;
    let vault = owner.user_id.clone();
    let mut owner = owner;
    put_item(&app, &mut owner, &vault, login_item("GitHub", "https://github.com", "me", "gh-pw", ""), None).await;

    // Put the account into the old shape: keys from password + Secret Key, version 1.
    let secret_key = arevei_core::secret_key::SecretKey::generate().format();
    let params = e(&mut owner.engine, "new_account_params", json!({}));
    e(&mut owner.engine, "derive", json!({"password": PASSWORD, "secret_key": secret_key, "salt": params["salt"], "kdf": params["kdf"]}));
    let old_keyset = e(&mut owner.engine, "rekey", json!({"salt": params["salt"], "kdf": params["kdf"]}))["keyset"].clone();
    assert_eq!(old_keyset["version"], 1);
    let reg = e(&mut owner.engine, "opaque_register_start", json!({}));
    let req = RegistrationRequest::<Suite>::deserialize(&arevei_core::encoding::unb64(reg["message"].as_str().unwrap()).unwrap()).unwrap();
    let resp = ServerRegistration::<Suite>::start(&app.state.opaque, req, owner.email.as_bytes()).unwrap();
    let fin = e(&mut owner.engine, "opaque_register_finish", json!({"response": arevei_core::encoding::b64(&resp.message.serialize())}));
    let upload = RegistrationUpload::<Suite>::deserialize(&arevei_core::encoding::unb64(fin["upload"].as_str().unwrap()).unwrap()).unwrap();
    let record = ServerRegistration::<Suite>::finish(upload).serialize().to_vec();
    let uid = uuid::Uuid::parse_str(&owner.user_id).unwrap();
    sqlx::query("UPDATE keysets SET keyset = $2 WHERE user_id = $1").bind(uid).bind(&old_keyset).execute(&app.state.db).await.unwrap();
    sqlx::query("UPDATE opaque_records SET record = $2 WHERE user_id = $1").bind(uid).bind(&record).execute(&app.state.db).await.unwrap();
    app.state.take_mail();

    // The server says which kind of account this is; the password alone no longer signs in.
    let pre = app.call("POST", "/auth/prelogin", None, Some(json!({"email": owner.email}))).await;
    assert_eq!(pre.body["version"], 1);
    assert_eq!(app.call("POST", "/auth/prelogin", None, Some(json!({"email": "nobody@x.com"}))).await.body["version"], 2);
    assert!(password_step(&app, &owner.email, PASSWORD).await.is_err());

    // Sign in the old way (what the web app does with the remembered or typed Secret Key).
    let email = owner.email.clone();
    let legacy_step = || {
        let mut engine = Engine::new();
        e(&mut engine, "derive", json!({"password": PASSWORD, "secret_key": secret_key, "salt": pre.body["salt"], "kdf": pre.body["kdf"]}));
        let start = e(&mut engine, "opaque_login_start", json!({}));
        (engine, start)
    };
    let (mut engine, start) = legacy_step();
    let s = app.call("POST", "/auth/login/start", None, Some(json!({"email": email, "credential_request": start["message"]}))).await;
    let fin = e(&mut engine, "opaque_login_finish", json!({"response": s.body["credential_response"]}));
    let f = app.call("POST", "/auth/login/finish", None, Some(json!({"login_token": s.body["login_token"], "credential_finalization": fin["finalization"]}))).await;
    assert_eq!(f.status, StatusCode::OK, "{}", f.body);
    let m = app
        .call("POST", "/auth/mfa/verify", None, Some(json!({"mfa_token": f.body["mfa_token"], "code": next_totp(&app, &owner.totp_secret), "device_name": "old device"})))
        .await;
    assert_eq!(m.status, StatusCode::OK, "{}", m.body);
    let token = m.body["session_token"].as_str().unwrap().to_string();
    let ks = app.call("GET", "/keyset", Some(&token), None).await;
    e(&mut engine, "unlock", json!({"keyset": ks.body}));

    // The upgrade: a fresh proof with the old secrets, then new keys from the password alone.
    let (mut prover, start) = legacy_step();
    let s = app.call("POST", "/auth/login/start", None, Some(json!({"email": email, "credential_request": start["message"]}))).await;
    let fin = e(&mut prover, "opaque_login_finish", json!({"response": s.body["credential_response"]}));
    let proof = app.call("POST", "/auth/login/finish", None, Some(json!({"login_token": s.body["login_token"], "credential_finalization": fin["finalization"]}))).await;
    let proof = proof.body["mfa_token"].as_str().unwrap().to_string();

    let p = e(&mut engine, "new_account_params", json!({}));
    e(&mut engine, "derive", json!({"password": PASSWORD, "salt": p["salt"], "kdf": p["kdf"]}));
    let reg = e(&mut engine, "opaque_register_start", json!({}));
    // No proof, no change.
    let r = app.call("POST", "/account/rekey/start", Some(&token), Some(json!({"proof": "nope", "registration_request": reg["message"]}))).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = app.call("POST", "/account/rekey/start", Some(&token), Some(json!({"proof": proof, "registration_request": reg["message"]}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let fin = e(&mut engine, "opaque_register_finish", json!({"response": r.body["registration_response"]}));
    let new_keyset = e(&mut engine, "rekey", json!({"salt": p["salt"], "kdf": p["kdf"]}))["keyset"].clone();
    assert_eq!(new_keyset["version"], 2);
    // A keyset that keeps the Secret Key scheme, or belongs to other keys, is refused.
    let body = |keyset: &Value| json!({"rekey_token": r.body["rekey_token"], "registration_upload": fin["upload"], "keyset": keyset});
    let mut wrong = new_keyset.clone();
    wrong["public_keys"]["x25519"] = json!(arevei_core::encoding::b64(&[9u8; 32]));
    let other = app.call("POST", "/account/rekey/finish", Some(&token), Some(body(&wrong))).await;
    assert_eq!(other.status, StatusCode::BAD_REQUEST, "{}", other.body);
    // (The token is single use, so the refused attempt means starting over.)
    let (mut prover, start) = legacy_step();
    let s = app.call("POST", "/auth/login/start", None, Some(json!({"email": email, "credential_request": start["message"]}))).await;
    let pf = e(&mut prover, "opaque_login_finish", json!({"response": s.body["credential_response"]}));
    let proof = app.call("POST", "/auth/login/finish", None, Some(json!({"login_token": s.body["login_token"], "credential_finalization": pf["finalization"]}))).await;
    let reg = e(&mut engine, "opaque_register_start", json!({}));
    let r = app
        .call("POST", "/account/rekey/start", Some(&token), Some(json!({"proof": proof.body["mfa_token"], "registration_request": reg["message"]})))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let fin = e(&mut engine, "opaque_register_finish", json!({"response": r.body["registration_response"]}));
    let body = json!({"rekey_token": r.body["rekey_token"], "registration_upload": fin["upload"], "keyset": new_keyset});
    let done = app.call("POST", "/account/rekey/finish", Some(&token), Some(body)).await;
    assert_eq!(done.status, StatusCode::NO_CONTENT, "{}", done.body);
    let mail = app.state.take_mail();
    assert!(mail.iter().any(|m| m.subject.contains("no longer needs a Secret Key")), "{mail:?}");

    // From now on: email, master password, two-step code. The session that did it is still valid.
    assert_eq!(app.call("POST", "/auth/prelogin", None, Some(json!({"email": owner.email}))).await.body["version"], 2);
    assert_eq!(app.call("GET", "/auth/session", Some(&token), None).await.status, StatusCode::OK);
    let mut again = login(&app, &owner).await.expect("password-only sign-in");
    sync(&app, &mut again).await;
    assert_eq!(titles(&mut again.engine, json!({})), vec!["GitHub"]);
    // The recovery code path and the old secrets: the Secret Key opens nothing any more.
    let pre = app.call("POST", "/auth/prelogin", None, Some(json!({"email": owner.email}))).await;
    let mut old = Engine::new();
    e(&mut old, "derive", json!({"password": PASSWORD, "secret_key": secret_key, "salt": pre.body["salt"], "kdf": pre.body["kdf"]}));
    let start = e(&mut old, "opaque_login_start", json!({}));
    let s = app.call("POST", "/auth/login/start", None, Some(json!({"email": owner.email, "credential_request": start["message"]}))).await;
    assert!(old.call("opaque_login_finish", json!({"response": s.body["credential_response"]})).is_err());
}
