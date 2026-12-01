//! Outgoing email over SMTP. Optional: without `SMTP_HOST` nothing is sent.
//! Used for staff notifications and for account recovery links and security notices.
//! Never for anything that carries vault data.

use std::time::Duration;

use anyhow::Context;
use lettre::message::header::ContentType;
use lettre::message::Mailbox;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{Address, AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

use crate::config::Smtp;
use crate::state::AppState;

pub struct Email<'a> {
    pub to: &'a [String],
    pub cc: &'a [String],
    /// Skipped when it isn't a valid address.
    pub reply_to: Option<&'a str>,
    pub subject: &'a str,
    pub body: String,
}

pub async fn send(smtp: &Smtp, email: Email<'_>) -> anyhow::Result<()> {
    let from_name = (!smtp.from_name.is_empty()).then(|| smtp.from_name.clone());
    let from = smtp.from.parse::<Address>().context("SMTP_FROM is not an email address")?;
    let mut msg = Message::builder()
        .from(Mailbox::new(from_name, from))
        .subject(email.subject)
        .header(ContentType::TEXT_PLAIN);
    for a in email.to {
        msg = msg.to(Mailbox::new(None, a.parse::<Address>().with_context(|| format!("recipient {a}"))?));
    }
    for a in email.cc {
        msg = msg.cc(Mailbox::new(None, a.parse::<Address>().with_context(|| format!("cc recipient {a}"))?));
    }
    if let Some(Ok(a)) = email.reply_to.map(|a| a.parse::<Address>()) {
        msg = msg.reply_to(Mailbox::new(None, a));
    }
    let msg = msg.body(email.body)?;

    // 465 (and Resend's alternative 2465) is TLS from the first byte; every other port upgrades
    // with STARTTLS. Never plaintext.
    let builder = if matches!(smtp.port, 465 | 2465) {
        AsyncSmtpTransport::<Tokio1Executor>::relay(&smtp.host)?
    } else {
        AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&smtp.host)?
    };
    let mut builder = builder.port(smtp.port).timeout(Some(Duration::from_secs(15)));
    if !smtp.user.is_empty() {
        builder = builder.credentials(Credentials::new(smtp.user.clone(), smtp.pass.clone()));
    }
    let transport: AsyncSmtpTransport<Tokio1Executor> = builder.build();
    transport.send(msg).await?;
    Ok(())
}

/// An outgoing email as kept by the test hook (`AppState::capture_mail`).
#[derive(Debug, Clone)]
pub struct SentMail {
    /// The recipient; several are joined with ", ".
    pub to: String,
    pub cc: Vec<String>,
    pub subject: String,
    pub body: String,
}

/// Email one account holder in the background. A delivery failure is logged and never fails
/// the request that caused it. The body may hold a single-use link, so it is never logged.
pub fn send_to_user(st: &AppState, to: &str, subject: &str, lines: &[&str]) {
    send_in_background(st, &[to.to_string()], &[], subject, lines);
}

/// Email staff in the background (e.g. about a new account). Nothing is sent without recipients.
pub fn send_to_staff(st: &AppState, to: &[String], cc: &[String], subject: &str, lines: &[&str]) {
    if !to.is_empty() {
        send_in_background(st, to, cc, subject, lines);
    }
}

fn send_in_background(st: &AppState, to: &[String], cc: &[String], subject: &str, lines: &[&str]) {
    let mut body = lines.join("\r\n");
    body.push_str("\r\n\r\nArevei Vault\r\n");
    body.push_str(&st.cfg.public_origin);
    body.push_str("\r\n");
    let mail = SentMail { to: to.join(", "), cc: cc.to_vec(), subject: subject.to_string(), body };
    if st.captured(mail.clone()) {
        return;
    }
    if st.cfg.smtp.is_none() {
        tracing::warn!(target: "mail", subject, "SMTP is not configured: email not sent");
        return;
    }
    let to = to.to_vec();
    let st = st.clone();
    tokio::spawn(async move {
        let Some(smtp) = &st.cfg.smtp else { return };
        let email = Email { to: &to, cc: &mail.cc, reply_to: None, subject: &mail.subject, body: mail.body };
        if let Err(e) = send(smtp, email).await {
            tracing::error!(target: "mail", subject = %mail.subject, error = %format!("{e:#}"), "could not send email");
        }
    });
}
