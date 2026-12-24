//! Outgoing email over SMTP. Optional: without `SMTP_HOST` nothing is sent.
//! Used for staff notifications, account recovery links, sharing notices and security notices.
//! Never for anything that carries vault data.
//!
//! Every message is built from [`Msg`] and goes out as `multipart/alternative`: a branded HTML
//! part (one layout for every email, see [`render_html`]) and a plain-text part made from the
//! same blocks. Links are always written out in full in the text part, so a client that shows
//! only text (or blocks the HTML) still gets a working message.

use std::time::Duration;

use anyhow::Context;
use lettre::message::{header::ContentType, Mailbox, MultiPart, SinglePart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{Address, AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

use crate::config::Smtp;
use crate::state::AppState;

// ------------------------------------------------------------------ brand

/// Brand colors, from packages/ui/src/tokens.css (light theme: email clients default to light).
const INK: &str = "#0a0a0a";
const TEXT: &str = "#1f1f1f";
const MUTED: &str = "#6b6b6b";
const PAGE: &str = "#f2f2f3";
const CARD: &str = "#ffffff";
const LINE: &str = "#e4e4e7";
const PANEL: &str = "#f7f7f8";
const SILVER: &str = "#a8a9ad";
const WARN_BG: &str = "#fff8eb";
const WARN_LINE: &str = "#f5c36b";
const FONT: &str = "Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif";

// ------------------------------------------------------------------ message model

/// One part of an email body. The same blocks render to HTML and to plain text.
#[derive(Debug, Clone)]
pub enum Block {
    /// A paragraph.
    P(String),
    /// The main action, as a button (and the bare link in the text part).
    Button { label: String, url: String },
    /// A quoted message from a person (e.g. the note a sharer wrote), set apart in a panel.
    Note { from: String, text: String },
    /// Short label/value pairs (e.g. "Access: View and edit").
    Facts(Vec<(String, String)>),
    /// A bulleted list.
    List(Vec<String>),
    /// A security warning ("If this was not you ..."), set apart in an amber panel.
    Alert(String),
    /// Small print under the rest.
    Small(String),
}

/// A complete email. `preheader` is the one-line preview inbox lists show next to the subject.
#[derive(Debug, Clone)]
pub struct Msg {
    pub subject: String,
    pub preheader: String,
    pub heading: String,
    pub blocks: Vec<Block>,
}

impl Msg {
    pub fn new(subject: impl Into<String>, heading: impl Into<String>) -> Self {
        let subject = subject.into();
        Msg { preheader: String::new(), heading: heading.into(), subject, blocks: Vec::new() }
    }
    pub fn preheader(mut self, s: impl Into<String>) -> Self {
        self.preheader = s.into();
        self
    }
    pub fn p(mut self, s: impl Into<String>) -> Self {
        self.blocks.push(Block::P(s.into()));
        self
    }
    pub fn button(mut self, label: impl Into<String>, url: impl Into<String>) -> Self {
        self.blocks.push(Block::Button { label: label.into(), url: url.into() });
        self
    }
    pub fn note(mut self, from: impl Into<String>, text: impl Into<String>) -> Self {
        self.blocks.push(Block::Note { from: from.into(), text: text.into() });
        self
    }
    pub fn facts<K: Into<String>, V: Into<String>>(mut self, facts: impl IntoIterator<Item = (K, V)>) -> Self {
        self.blocks.push(Block::Facts(facts.into_iter().map(|(k, v)| (k.into(), v.into())).collect()));
        self
    }
    pub fn list<S: Into<String>>(mut self, items: impl IntoIterator<Item = S>) -> Self {
        self.blocks.push(Block::List(items.into_iter().map(Into::into).collect()));
        self
    }
    pub fn alert(mut self, s: impl Into<String>) -> Self {
        self.blocks.push(Block::Alert(s.into()));
        self
    }
    pub fn small(mut self, s: impl Into<String>) -> Self {
        self.blocks.push(Block::Small(s.into()));
        self
    }
}

/// What the footer says about why the email was sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Audience {
    /// The holder of an Arevei Vault account (or the address something was shared with).
    User,
    /// Arevei staff.
    Staff,
}

// ------------------------------------------------------------------ rendering

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(c),
        }
    }
    o
}

/// Escaped text with line breaks kept.
fn esc_lines(s: &str) -> String {
    esc(s).replace("\r\n", "\n").replace('\n', "<br>")
}

/// Only http(s) links become buttons; anything else would be a broken or unsafe href.
fn safe_url(u: &str) -> Option<&str> {
    (u.starts_with("https://") || u.starts_with("http://")).then_some(u)
}

pub fn render_text(msg: &Msg, origin: &str, audience: Audience) -> String {
    let mut out: Vec<String> = vec![msg.heading.clone(), String::new()];
    for b in &msg.blocks {
        match b {
            Block::P(s) => out.push(s.clone()),
            Block::Button { label, url } => out.push(format!("{label}:\r\n{url}")),
            Block::Note { from, text } => {
                out.push(format!("Note from {from}:"));
                for l in text.lines() {
                    out.push(format!("> {l}"));
                }
            }
            Block::Facts(f) => {
                let w = f.iter().map(|(k, _)| k.chars().count()).max().unwrap_or(0) + 1;
                for (k, v) in f {
                    out.push(format!("{:<w$} {v}", format!("{k}:")));
                }
            }
            Block::List(items) => {
                for i in items {
                    out.push(format!("- {i}"));
                }
            }
            Block::Alert(s) => out.push(format!("Important: {s}")),
            Block::Small(s) => out.push(s.clone()),
        }
        out.push(String::new());
    }
    out.push("--".into());
    out.push("Arevei Vault".into());
    out.push(origin.to_string());
    if audience == Audience::User {
        out.push("Arevei Vault will never ask for your master password, by email or any other way.".into());
        out.push(format!("Need help? {origin}/support"));
    }
    let mut s = out.join("\r\n");
    s.push_str("\r\n");
    s
}

pub fn render_html(msg: &Msg, origin: &str, audience: Audience) -> String {
    let logo = format!("{origin}/welcome/email/logo-mark.png");
    let mut body = String::new();
    for b in &msg.blocks {
        match b {
            Block::P(s) => body.push_str(&format!(
                r#"<p style="margin:0 0 16px;font-size:15px;line-height:24px;color:{TEXT};">{}</p>"#,
                esc_lines(s)
            )),
            Block::Button { label, url } => match safe_url(url) {
                Some(u) => body.push_str(&format!(
                    r#"<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:8px 0 12px;"><tr><td bgcolor="{INK}" style="border-radius:10px;background:{INK};">
<a href="{u}" target="_blank" style="display:inline-block;padding:13px 24px;font-family:{FONT};font-size:15px;font-weight:600;line-height:20px;color:#ffffff;text-decoration:none;border-radius:10px;">{label}</a>
</td></tr></table>
<p style="margin:0 0 20px;font-size:12px;line-height:18px;color:{MUTED};word-break:break-all;">Or paste this link into your browser:<br><a href="{u}" style="color:{MUTED};text-decoration:underline;">{u_text}</a></p>"#,
                    u = esc(u),
                    u_text = esc(u),
                    label = esc(label)
                )),
                None => body.push_str(&format!(r#"<p style="margin:0 0 16px;font-size:15px;color:{TEXT};">{}</p>"#, esc(label))),
            },
            Block::Note { from, text } => body.push_str(&format!(
                r#"<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:4px 0 20px;"><tr>
<td style="background:{PANEL};border:1px solid {LINE};border-left:3px solid {INK};border-radius:10px;padding:14px 16px;">
<p style="margin:0 0 6px;font-size:11px;font-weight:600;letter-spacing:.06em;text-transform:uppercase;color:{MUTED};">Note from {from}</p>
<p style="margin:0;font-size:15px;line-height:23px;color:{INK};">{text}</p>
</td></tr></table>"#,
                from = esc(from),
                text = esc_lines(text)
            )),
            Block::Facts(f) => {
                body.push_str(&format!(
                    r#"<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:0 0 20px;border:1px solid {LINE};border-radius:10px;">"#
                ));
                for (i, (k, v)) in f.iter().enumerate() {
                    let top = if i == 0 { String::new() } else { format!("border-top:1px solid {LINE};") };
                    body.push_str(&format!(
                        r#"<tr><td style="{top}padding:10px 14px;font-size:13px;color:{MUTED};width:38%;vertical-align:top;">{}</td><td style="{top}padding:10px 14px;font-size:14px;color:{INK};font-weight:500;word-break:break-word;">{}</td></tr>"#,
                        esc(k),
                        esc_lines(v)
                    ));
                }
                body.push_str("</table>");
            }
            Block::List(items) => {
                body.push_str(r#"<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:0 0 18px;">"#);
                for i in items {
                    body.push_str(&format!(
                        r#"<tr><td style="vertical-align:top;padding:0 10px 8px 2px;font-size:15px;line-height:23px;color:{SILVER};">&#9679;</td><td style="padding:0 0 8px;font-size:15px;line-height:23px;color:{TEXT};">{}</td></tr>"#,
                        esc_lines(i)
                    ));
                }
                body.push_str("</table>");
            }
            Block::Alert(s) => body.push_str(&format!(
                r#"<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:4px 0 20px;"><tr>
<td style="background:{WARN_BG};border:1px solid {WARN_LINE};border-radius:10px;padding:12px 16px;font-size:14px;line-height:21px;color:#5c3b00;"><strong>Not you?</strong> {}</td></tr></table>"#,
                esc_lines(s)
            )),
            Block::Small(s) => body.push_str(&format!(
                r#"<p style="margin:0 0 12px;font-size:13px;line-height:20px;color:{MUTED};">{}</p>"#,
                esc_lines(s)
            )),
        }
    }
    let footer_extra = match audience {
        Audience::User => format!(
            r#"Arevei Vault will never ask for your master password, by email or any other way.<br>
<a href="{o}/support" style="color:{MUTED};text-decoration:underline;">Get help</a> &nbsp;·&nbsp; <a href="{o}/help" style="color:{MUTED};text-decoration:underline;">Help Center</a> &nbsp;·&nbsp; <a href="{o}/privacy" style="color:{MUTED};text-decoration:underline;">Privacy</a>"#,
            o = esc(origin)
        ),
        Audience::Staff => "Internal notification from Arevei Vault.".to_string(),
    };
    format!(
        r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light only"><meta name="supported-color-schemes" content="light">
<title>{subject}</title></head>
<body style="margin:0;padding:0;background:{PAGE};font-family:{FONT};-webkit-font-smoothing:antialiased;">
<div style="display:none;max-height:0;overflow:hidden;opacity:0;color:transparent;">{preheader}&#8199;&#847;&#8199;&#847;&#8199;&#847;&#8199;&#847;&#8199;&#847;&#8199;&#847;</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:{PAGE};"><tr><td align="center" style="padding:32px 12px;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:560px;">
<tr><td bgcolor="{INK}" style="background:{INK};border-radius:16px 16px 0 0;padding:20px 28px;">
<table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr>
<td style="vertical-align:middle;padding-right:12px;"><img src="{logo}" width="36" height="36" alt="" style="display:block;border:0;border-radius:8px;"></td>
<td style="vertical-align:middle;font-family:{FONT};font-size:17px;font-weight:600;letter-spacing:.01em;color:#f5f5f5;">Arevei Vault</td>
</tr></table></td></tr>
<tr><td style="height:3px;line-height:3px;font-size:0;background:linear-gradient(90deg,#3a3a3a,#c0c0c0,#6b6b6b);background-color:{SILVER};">&nbsp;</td></tr>
<tr><td bgcolor="{CARD}" style="background:{CARD};border:1px solid {LINE};border-top:0;border-radius:0 0 16px 16px;padding:32px 28px 20px;font-family:{FONT};">
<h1 style="margin:0 0 18px;font-size:22px;line-height:30px;font-weight:600;color:{INK};letter-spacing:-.01em;">{heading}</h1>
{body}
</td></tr>
<tr><td style="padding:20px 28px 0;font-family:{FONT};font-size:12px;line-height:19px;color:{MUTED};text-align:center;">
{footer_extra}<br><br>
<span style="color:{SILVER};">Arevei Vault · The password manager for a company of one</span>
</td></tr>
</table></td></tr></table>
</body></html>"#,
        subject = esc(&msg.subject),
        preheader = esc(&msg.preheader),
        heading = esc(&msg.heading),
        logo = esc(&logo),
    )
}

// ------------------------------------------------------------------ transport

pub struct Email<'a> {
    pub to: &'a [String],
    pub cc: &'a [String],
    /// Skipped when it isn't a valid address.
    pub reply_to: Option<&'a str>,
    pub subject: &'a str,
    /// The plain-text part.
    pub body: String,
    /// The HTML part; without it the email is plain text only.
    pub html: Option<String>,
}

/// Header values must be one line.
pub fn one_line(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
}

pub async fn send(smtp: &Smtp, email: Email<'_>) -> anyhow::Result<()> {
    let from_name = (!smtp.from_name.is_empty()).then(|| smtp.from_name.clone());
    let from = smtp.from.parse::<Address>().context("SMTP_FROM is not an email address")?;
    let mut msg = Message::builder().from(Mailbox::new(from_name, from)).subject(one_line(email.subject));
    for a in email.to {
        msg = msg.to(Mailbox::new(None, a.parse::<Address>().with_context(|| format!("recipient {a}"))?));
    }
    for a in email.cc {
        msg = msg.cc(Mailbox::new(None, a.parse::<Address>().with_context(|| format!("cc recipient {a}"))?));
    }
    if let Some(Ok(a)) = email.reply_to.map(|a| a.parse::<Address>()) {
        msg = msg.reply_to(Mailbox::new(None, a));
    }
    let msg = match email.html {
        Some(html) => msg.multipart(
            MultiPart::alternative()
                .singlepart(SinglePart::builder().header(ContentType::TEXT_PLAIN).body(email.body))
                .singlepart(SinglePart::builder().header(ContentType::TEXT_HTML).body(html)),
        )?,
        None => msg.header(ContentType::TEXT_PLAIN).body(email.body)?,
    };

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
    /// The plain-text part.
    pub body: String,
    pub html: String,
    pub reply_to: Option<String>,
}

/// Email one account holder in the background. A delivery failure is logged and never fails
/// the request that caused it. The body may hold a single-use link, so it is never logged.
pub fn send_to_user(st: &AppState, to: &str, msg: Msg) {
    send_in_background(st, &[to.to_string()], &[], None, msg, Audience::User);
}

/// Email staff in the background (e.g. about a new account). Nothing is sent without recipients.
pub fn send_to_staff(st: &AppState, to: &[String], cc: &[String], reply_to: Option<&str>, msg: Msg) {
    if !to.is_empty() {
        send_in_background(st, to, cc, reply_to, msg, Audience::Staff);
    }
}

fn send_in_background(st: &AppState, to: &[String], cc: &[String], reply_to: Option<&str>, msg: Msg, audience: Audience) {
    let origin = &st.cfg.public_origin;
    let mail = SentMail {
        to: to.join(", "),
        cc: cc.to_vec(),
        subject: one_line(&msg.subject),
        body: render_text(&msg, origin, audience),
        html: render_html(&msg, origin, audience),
        reply_to: reply_to.map(str::to_string),
    };
    if st.captured(mail.clone()) {
        return;
    }
    if st.cfg.smtp.is_none() {
        tracing::warn!(target: "mail", subject = %mail.subject, "SMTP is not configured: email not sent");
        return;
    }
    let to = to.to_vec();
    let st = st.clone();
    tokio::spawn(async move {
        let Some(smtp) = &st.cfg.smtp else { return };
        let email = Email {
            to: &to,
            cc: &mail.cc,
            reply_to: mail.reply_to.as_deref(),
            subject: &mail.subject,
            body: mail.body,
            html: Some(mail.html),
        };
        if let Err(e) = send(smtp, email).await {
            tracing::error!(target: "mail", subject = %mail.subject, error = %format!("{e:#}"), "could not send email");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Msg {
        Msg::new("Ana shared an item", "Ana shared an item with you")
            .preheader("Open it under Shared with me")
            .p("Line <one>\nline two")
            .note("ana@x.com", "WordPress admin for <Acme>")
            .facts([("Access", "View only")])
            .list(["a", "b & c"])
            .button("Open Arevei Vault", "https://vault.test/signin#share=abc")
            .alert("Write to us.")
            .small("Small print")
    }

    #[test]
    fn html_escapes_and_keeps_links() {
        let h = render_html(&sample(), "https://vault.test", Audience::User);
        assert!(h.contains("Line &lt;one&gt;<br>line two"));
        assert!(h.contains("WordPress admin for &lt;Acme&gt;"));
        assert!(h.contains("b &amp; c"));
        assert!(h.contains(r#"href="https://vault.test/signin#share=abc""#));
        assert!(h.contains("https://vault.test/welcome/email/logo-mark.png"));
        assert!(!h.contains("<Acme>"));
    }

    #[test]
    fn text_has_bare_links_followed_by_whitespace() {
        let t = render_text(&sample(), "https://vault.test", Audience::User);
        assert!(t.contains("https://vault.test/signin#share=abc\r\n"));
        assert!(t.contains("> WordPress admin for <Acme>"));
        assert!(t.contains("Access: View only"));
        assert!(t.contains("https://vault.test/support"));
    }

    /// Writes sample emails as HTML files for a visual check in a browser:
    /// MAIL_PREVIEW_DIR=/tmp/mail cargo test -p arevei-server mail::tests::preview -- --ignored
    #[test]
    #[ignore]
    fn preview() {
        let dir = std::env::var("MAIL_PREVIEW_DIR").expect("set MAIL_PREVIEW_DIR");
        std::fs::create_dir_all(&dir).unwrap();
        let o = "https://vault.arevei.com";
        let samples = [
            ("share", sample(), Audience::User),
            (
                "welcome",
                Msg::new("Welcome to Arevei Vault", "Your vault is ready")
                    .preheader("Three things keep your vault safe, and only you have them.")
                    .p("Welcome to Arevei Vault. Your account is set up and your vault is encrypted on your device before anything reaches our servers.")
                    .list(["Your master password. We never see it and cannot reset it.", "Your Emergency Kit with the backup codes."])
                    .button("Open your vault", format!("{o}/signin")),
                Audience::User,
            ),
            ("staff", Msg::new("New sign-up", "New account created").p("A new account was created.").facts([("Email", "a@b.co")]), Audience::Staff),
        ];
        for (name, m, a) in samples {
            std::fs::write(format!("{dir}/{name}.html"), render_html(&m, o, a)).unwrap();
            std::fs::write(format!("{dir}/{name}.txt"), render_text(&m, o, a)).unwrap();
        }
    }

    #[test]
    fn non_http_button_is_not_a_link() {
        let m = Msg::new("s", "h").button("Click", "javascript:alert(1)");
        assert!(!render_html(&m, "https://vault.test", Audience::User).contains("javascript:"));
    }
}
