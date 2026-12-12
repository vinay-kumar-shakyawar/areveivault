//! The landing page's "Talk to Arevei about self-hosting" form.
//!
//! The landing page ships no JavaScript, so this is a plain HTML form post: urlencoded in,
//! `303` to a static page out. It is mounted outside the CSRF layer (a form can't send
//! `X-Arevei-Request`, and under `Referrer-Policy: no-referrer` browsers send `Origin: null`).
//! That is safe here: the endpoint is public, reads no cookie or session, and only appends a row.
//! Abuse is bounded by the per-IP rate limit, the field limits and the honeypot.
//!
//! Each stored request is also emailed to `CONTACT_NOTIFY_TO` / `CONTACT_NOTIFY_CC` when SMTP
//! is configured. The email is sent in the background: the row is the record, so a mail
//! failure is logged and never fails the visitor's submission.

use axum::extract::rejection::FormRejection;
use axum::extract::State;
use axum::response::Redirect;
use axum::Form;
use serde::Deserialize;
use uuid::Uuid;

use super::normalize_email;
use crate::auth::ReqMeta;
use crate::error::{ApiResult, AppError};
use crate::mail;
use crate::ratelimit;
use crate::state::AppState;

pub const FORM_LIMIT: usize = 16 * 1024;

const TEAM_SIZES: [&str; 5] = ["", "1", "2-10", "11-50", "51+"];
const HOSTING: [&str; 4] = ["", "arevei", "own", "unsure"];

#[derive(Deserialize)]
pub struct SelfHostReq {
    #[serde(default)]
    name: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    company: String,
    #[serde(default)]
    team_size: String,
    #[serde(default)]
    hosting: String,
    #[serde(default)]
    message: String,
    /// Honeypot: hidden from people, so only bots fill it.
    #[serde(default)]
    website: String,
}

pub async fn self_host(
    State(st): State<AppState>,
    meta: ReqMeta,
    form: Result<Form<SelfHostReq>, FormRejection>,
) -> Redirect {
    let ok = match form {
        Ok(Form(r)) => store(&st, &meta, r).await.is_ok(),
        Err(_) => false,
    };
    let page = if ok { "thanks.html" } else { "request-failed.html" };
    Redirect::to(&format!("{}/{page}", st.cfg.landing_url))
}

async fn store(st: &AppState, meta: &ReqMeta, r: SelfHostReq) -> ApiResult<()> {
    ratelimit::ip(st, meta, "contact").await?;
    if !r.website.trim().is_empty() {
        return Ok(()); // a bot: show it the thank-you page, store nothing
    }
    let name = text(&r.name, 120)?;
    if name.is_empty() {
        return Err(AppError::bad_request("name is required"));
    }
    let email = normalize_email(&r.email)?;
    let company = text(&r.company, 160)?;
    let message = text(&r.message, 4000)?;
    let team_size = choice(&r.team_size, &TEAM_SIZES)?;
    let hosting = choice(&r.hosting, &HOSTING)?;
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO selfhost_requests (id, name, email, company, team_size, hosting, message, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(id)
    .bind(&name)
    .bind(&email)
    .bind(&company)
    .bind(team_size)
    .bind(hosting)
    .bind(&message)
    .bind(st.now())
    .execute(&st.db)
    .await?;
    tracing::info!(target: "contact", %id, "self-host request received (see table selfhost_requests)");
    notify_staff(st, id, Details { name, email, company, team_size, hosting, message });
    Ok(())
}

struct Details<'a> {
    name: String,
    email: String,
    company: String,
    team_size: &'a str,
    hosting: &'a str,
    message: String,
}

fn notify_staff(st: &AppState, id: Uuid, d: Details<'_>) {
    let or_dash = |s: &str| if s.is_empty() { "-".to_string() } else { s.to_string() };
    let runs_on = match d.hosting {
        "own" => "On their own infrastructure",
        "arevei" => "On a server Arevei manages",
        "unsure" => "Not sure yet",
        _ => "-",
    };
    let one_line = mail::one_line;
    let subject = match d.company.as_str() {
        "" => format!("Self-hosting request from {}", one_line(&d.name)),
        c => format!("Self-hosting request from {} ({})", one_line(&d.name), one_line(c)),
    };
    let msg = mail::Msg::new(subject, "New self-hosting request")
        .p("A new self-hosting request came in from the Arevei Vault website.")
        .facts([
            ("Name", d.name.clone()),
            ("Email", d.email.clone()),
            ("Company", or_dash(&d.company)),
            ("Team size", or_dash(d.team_size)),
            ("Runs on", runs_on.to_string()),
        ])
        .note(d.name.clone(), or_dash(&d.message))
        .small(format!("Reply to this email to answer {} directly. Request ID: {id}", d.name));
    tracing::info!(target: "contact", %id, "self-host request: emailing staff");
    mail::send_to_staff(st, &st.cfg.contact_notify_to, &st.cfg.contact_notify_cc, Some(&d.email), msg);
}

// ------------------------------------------------------------------ support requests

/// What a locked-out (or otherwise stuck) person can ask the support team about.
const TOPICS: [(&str, &str); 7] = [
    ("forgot-password", "Forgot my master password"),
    ("lost-2fa", "Lost my authenticator app or backup codes"),
    ("locked-out", "Account locked or sign-in keeps failing"),
    ("extension", "Problem with the browser extension"),
    ("delete-account", "Delete my account"),
    ("billing", "Plans and billing"),
    ("other", "Something else"),
];

#[derive(Deserialize)]
pub struct SupportReq {
    #[serde(default)]
    name: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    phone: String,
    #[serde(default)]
    topic: String,
    #[serde(default)]
    message: String,
    /// Honeypot: hidden from people, so only bots fill it.
    #[serde(default)]
    website: String,
}

/// The public "Get help" form (landing/support.html): a plain HTML post like the self-hosting
/// form above. Staff get the request with Reply-To set to the person; when the address belongs
/// to an account, its holder also gets an acknowledgement (only then, so the form can't be used
/// to send mail to arbitrary addresses).
pub async fn support(State(st): State<AppState>, meta: ReqMeta, form: Result<Form<SupportReq>, FormRejection>) -> Redirect {
    let ok = match form {
        Ok(Form(r)) => store_support(&st, &meta, r).await.is_ok(),
        Err(_) => false,
    };
    let page = if ok { "support-thanks.html" } else { "request-failed.html" };
    Redirect::to(&format!("{}/{page}", st.cfg.landing_url))
}

async fn store_support(st: &AppState, meta: &ReqMeta, r: SupportReq) -> ApiResult<()> {
    ratelimit::ip(st, meta, "contact").await?;
    if !r.website.trim().is_empty() {
        return Ok(());
    }
    let name = text(&r.name, 120)?;
    let email = normalize_email(&r.email)?;
    let phone = super::auth::normalize_phone(&r.phone)?.unwrap_or_default();
    let message = text(&r.message, 4000)?;
    let (topic, topic_label) = TOPICS.iter().find(|(k, _)| *k == r.topic.trim()).copied().ok_or_else(|| AppError::bad_request("invalid choice"))?;
    if name.is_empty() || message.is_empty() {
        return Err(AppError::bad_request("name and message are required"));
    }
    let account: Option<(Option<String>, i64)> =
        sqlx::query_as("SELECT phone, created_at FROM users WHERE email = $1 AND deleted_at IS NULL").bind(&email).fetch_optional(&st.db).await?;
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO support_requests (id, email, name, phone, topic, message, has_account, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(id)
    .bind(&email)
    .bind(&name)
    .bind(&phone)
    .bind(topic)
    .bind(&message)
    .bind(account.is_some())
    .bind(st.now())
    .execute(&st.db)
    .await?;
    tracing::info!(target: "contact", %id, topic, "support request received (see table support_requests)");

    let or_dash = |s: &str| if s.is_empty() { "-".to_string() } else { s.to_string() };
    let phone_check = match &account {
        None => "No account uses this email address".to_string(),
        Some((Some(p), _)) if *p == phone => format!("{p} (matches the account)"),
        Some((Some(p), _)) => format!("On the account: {p}. Given here: {}", or_dash(&phone)),
        Some((None, _)) => format!("None on the account. Given here: {}", or_dash(&phone)),
    };
    let msg = mail::Msg::new(format!("Support request: {topic_label} ({})", mail::one_line(&email)), "New support request")
        .p("Someone asked for help from the Arevei Vault support page.")
        .facts([
            ("Topic", topic_label.to_string()),
            ("Name", name.clone()),
            ("Email", email.clone()),
            ("Account", if account.is_some() { "Yes".to_string() } else { "No".to_string() }),
            ("Phone", phone_check),
        ])
        .note(name.clone(), message)
        .p("Before changing anything on an account, confirm the person's identity: call the phone number on the account, and if needed ask for a government ID on a video call. Never ask for the master password, and remember that nobody, including us, can recover a vault without the account's recovery code.")
        .small(format!("Reply to this email to answer {name} directly. Request ID: {id}"));
    mail::send_to_staff(st, &st.cfg.contact_notify_to, &st.cfg.contact_notify_cc, Some(&email), msg);

    if account.is_some() {
        let origin = &st.cfg.public_origin;
        let mut ack = mail::Msg::new("We received your request for help", "We're on it")
            .preheader("Our team will reply to this email address.")
            .p(format!("Thanks, {name}. Our team received your request and will reply to this email address, usually within one working day."))
            .facts([("Topic", topic_label), ("Reference", &id.to_string()[..8])]);
        ack = match topic {
            "forgot-password" => ack
                .p("If you created a recovery code, you can replace your master password yourself right now:")
                .button("Recover with my recovery code", format!("{origin}/signin#forgot")),
            "lost-2fa" => ack
                .p("You can sign in with one of the backup codes from your Emergency Kit instead of the 6-digit code. Without them, start a reset of two-step verification from the sign-in page after entering your master password.")
                .button("Go to sign-in", format!("{origin}/signin")),
            _ => ack,
        };
        ack = ack
            .p("To confirm it's really you, we may call the phone number on your account or ask you to show a government ID on a short video call. We will never ask for your master password or your recovery code.")
            .alert("Someone else used your email address on our support page. Your account has not changed; you can ignore this email.");
        mail::send_to_user(st, &email, ack);
    }
    Ok(())
}

fn text(s: &str, max_chars: usize) -> ApiResult<String> {
    let s = s.trim();
    if s.chars().count() > max_chars || s.contains('\0') {
        return Err(AppError::bad_request("field too long"));
    }
    Ok(s.to_string())
}

fn choice<'a>(s: &'a str, allowed: &[&str]) -> ApiResult<&'a str> {
    let s = s.trim();
    if allowed.contains(&s) {
        Ok(s)
    } else {
        Err(AppError::bad_request("invalid choice"))
    }
}
