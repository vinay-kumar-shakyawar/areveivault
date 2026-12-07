//! Item model and per-item encryption (architecture §4.3, §7).
//!
//! Every write uses a fresh random item key, wrapped by the vault key. Both the
//! wrapped key and the payload are bound to (vault, item, version) via AAD.
//!
//! An item shared with people outside its vault has one more link in the chain: a *share
//! key*, stable across versions. The vault key wraps the share key and the share key wraps
//! each version's item key, so someone holding only the share key (through a `KeyGrant`
//! for `share_keyring(item)`) can read the item, and write a new version of it, without
//! ever holding the vault key. Taking someone's access away replaces the share key.

use serde::{Deserialize, Serialize};

use crate::encoding::{b64, unb64, Aad};
use crate::keys::SymKey;
use crate::{envelope, padding, Result};

pub const PASSWORD_HISTORY_LIMIT: usize = 10;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum MatchMode {
    /// Registrable domain (eTLD+1) — the default.
    #[default]
    Domain,
    /// Exact host (e.g. `admin.example.com` only).
    Host,
    /// URL must start with the saved URL (scheme + host + path prefix).
    Exact,
    /// Never offer for autofill.
    Never,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct UrlEntry {
    pub url: String,
    #[serde(default)]
    pub match_mode: MatchMode,
    /// Cross-origin iframe origins explicitly allowed to receive this credential.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_frames: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum FieldKind {
    #[default]
    Text,
    Hidden,
    Url,
    Date,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct CustomField {
    pub name: String,
    pub value: String,
    #[serde(default)]
    pub kind: FieldKind,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HistoryEntry {
    pub value: String,
    /// Unix seconds when this value was replaced.
    pub replaced_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RecoveryCode {
    pub code: String,
    #[serde(default)]
    pub used: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AttachmentRef {
    pub id: String,
    pub name: String,
    pub mime: String,
    pub size: u64,
    /// File key, base64 — protected because the whole item payload is encrypted.
    pub file_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ItemData {
    Login {
        #[serde(default)]
        username: String,
        #[serde(default)]
        password: String,
        #[serde(default)]
        urls: Vec<UrlEntry>,
        /// otpauth:// URI or bare base32 secret.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        totp: Option<String>,
    },
    Authenticator {
        #[serde(default)]
        issuer: String,
        #[serde(default)]
        account: String,
        secret: String,
        #[serde(default = "default_algorithm")]
        algorithm: String,
        #[serde(default = "default_digits")]
        digits: u32,
        #[serde(default = "default_period")]
        period: u64,
    },
    RecoveryCodes {
        #[serde(default)]
        service: String,
        codes: Vec<RecoveryCode>,
    },
    ApiKey {
        #[serde(default)]
        service: String,
        #[serde(default)]
        key: String,
        #[serde(default)]
        secret: String,
        #[serde(default)]
        environment: String,
    },
    SshKey {
        #[serde(default)]
        public_key: String,
        #[serde(default)]
        private_key: String,
        #[serde(default)]
        passphrase: String,
        #[serde(default)]
        fingerprint: String,
    },
    Server {
        #[serde(default)]
        host: String,
        #[serde(default)]
        port: Option<u16>,
        #[serde(default)]
        username: String,
        #[serde(default)]
        password: String,
        #[serde(default)]
        database: String,
        #[serde(default)]
        connection_string: String,
    },
    SecureNote {},
    Document {},
}

fn default_algorithm() -> String {
    "SHA1".into()
}
fn default_digits() -> u32 {
    6
}
fn default_period() -> u64 {
    30
}

impl ItemData {
    pub fn type_name(&self) -> &'static str {
        match self {
            ItemData::Login { .. } => "login",
            ItemData::Authenticator { .. } => "authenticator",
            ItemData::RecoveryCodes { .. } => "recovery_codes",
            ItemData::ApiKey { .. } => "api_key",
            ItemData::SshKey { .. } => "ssh_key",
            ItemData::Server { .. } => "server",
            ItemData::SecureNote { .. } => "secure_note",
            ItemData::Document { .. } => "document",
        }
    }

    /// The primary secret that password history and the security report track.
    pub fn primary_password(&self) -> Option<&str> {
        match self {
            ItemData::Login { password, .. } | ItemData::Server { password, .. } => Some(password),
            _ => None,
        }
    }

    pub fn username(&self) -> Option<&str> {
        match self {
            ItemData::Login { username, .. } | ItemData::Server { username, .. } => Some(username),
            ItemData::Authenticator { account, .. } => Some(account),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Item {
    pub title: String,
    pub data: ItemData,
    /// Rich text as a structured document (JSON), or plain text. Never HTML.
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub custom_fields: Vec<CustomField>,
    #[serde(default)]
    pub password_history: Vec<HistoryEntry>,
    #[serde(default)]
    pub attachments: Vec<AttachmentRef>,
    /// ISO date (YYYY-MM-DD) for expiry reminders (API keys, certificates).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

impl Item {
    /// Apply an edit, pushing a changed primary password into history (max 10).
    pub fn apply_update(old: &Item, mut new: Item, now: i64) -> Item {
        new.password_history = old.password_history.clone();
        if let (Some(o), Some(n)) = (old.data.primary_password(), new.data.primary_password()) {
            if o != n && !o.is_empty() {
                new.password_history.insert(0, HistoryEntry { value: o.to_string(), replaced_at: now });
            }
        }
        new.password_history.truncate(PASSWORD_HISTORY_LIMIT);
        new
    }
}

/// Server-facing representation. Everything except routing ids/versions is ciphertext.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EncryptedItem {
    pub id: String,
    pub vault_id: String,
    pub version: u64,
    pub key_version: u32,
    pub wrapped_key: String,
    pub payload: String,
    /// The share key wrapped by the vault key. `None` on an item that was never shared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share_key: Option<String>,
    /// 0: the vault key wraps the item key directly. Otherwise the share key does.
    #[serde(default)]
    pub share_key_version: u32,
}

/// Keyring id of the `KeyGrant` that hands an item's share key to one recipient.
pub fn share_keyring(item_id: &str) -> String {
    format!("item:{item_id}")
}

fn share_key_aad(vault_id: &str, item_id: &str, key_version: u32, share_key_version: u32) -> Vec<u8> {
    Aad::new("item-share-key")
        .str(vault_id)
        .str(item_id)
        .u64(key_version as u64)
        .u64(share_key_version as u64)
        .bytes()
        .to_vec()
}

fn shared_item_key_aad(item_id: &str, version: u64, share_key_version: u32) -> Vec<u8> {
    Aad::new("item-key-shared").str(item_id).u64(version).u64(share_key_version as u64).bytes().to_vec()
}

fn item_key_aad(vault_id: &str, item_id: &str, version: u64, key_version: u32) -> Vec<u8> {
    Aad::new("item-key")
        .str(vault_id)
        .str(item_id)
        .u64(version)
        .u64(key_version as u64)
        .bytes()
        .to_vec()
}

fn item_payload_aad(vault_id: &str, item_id: &str, version: u64) -> Vec<u8> {
    Aad::new("item-payload").str(vault_id).str(item_id).u64(version).bytes().to_vec()
}

pub fn encrypt_item(
    item: &Item,
    vault_key: &SymKey,
    vault_id: &str,
    item_id: &str,
    version: u64,
    key_version: u32,
) -> Result<EncryptedItem> {
    let item_key = SymKey::generate();
    let json = zeroize::Zeroizing::new(serde_json::to_vec(item)?);
    let padded = zeroize::Zeroizing::new(padding::pad(&json));
    Ok(EncryptedItem {
        id: item_id.into(),
        vault_id: vault_id.into(),
        version,
        key_version,
        wrapped_key: b64(&envelope::seal(
            vault_key,
            item_key.as_bytes(),
            &item_key_aad(vault_id, item_id, version, key_version),
        )),
        payload: b64(&envelope::seal(&item_key, &padded, &item_payload_aad(vault_id, item_id, version))),
        share_key: None,
        share_key_version: 0,
    })
}

/// The share key of a shared item, wrapped by the vault key for the item's row.
pub fn wrap_share_key(share_key: &SymKey, vault_key: &SymKey, vault_id: &str, item_id: &str, key_version: u32, share_key_version: u32) -> String {
    b64(&envelope::seal(vault_key, share_key.as_bytes(), &share_key_aad(vault_id, item_id, key_version, share_key_version)))
}

/// Opens the share key of a shared item with the vault key.
pub fn open_share_key(enc: &EncryptedItem, vault_key: &SymKey) -> Result<SymKey> {
    let wrapped = enc.share_key.as_ref().ok_or(crate::Error::Format)?;
    let k = envelope::open(
        vault_key,
        &unb64(wrapped)?,
        &share_key_aad(&enc.vault_id, &enc.id, enc.key_version, enc.share_key_version),
    )?;
    SymKey::from_slice(&k)
}

/// The share key a new version of a shared item is written under.
pub struct ShareKey<'a> {
    pub key: &'a SymKey,
    pub version: u32,
    /// The row's `share_key`: made with [`wrap_share_key`] by someone who holds the vault
    /// key, carried over unchanged by a recipient who does not.
    pub wrapped: Option<String>,
}

/// A new version of a shared item.
pub fn encrypt_shared_item(
    item: &Item,
    share: ShareKey<'_>,
    vault_id: &str,
    item_id: &str,
    version: u64,
    key_version: u32,
) -> Result<EncryptedItem> {
    let item_key = SymKey::generate();
    let json = zeroize::Zeroizing::new(serde_json::to_vec(item)?);
    let padded = zeroize::Zeroizing::new(padding::pad(&json));
    Ok(EncryptedItem {
        id: item_id.into(),
        vault_id: vault_id.into(),
        version,
        key_version,
        wrapped_key: b64(&envelope::seal(
            share.key,
            item_key.as_bytes(),
            &shared_item_key_aad(item_id, version, share.version),
        )),
        payload: b64(&envelope::seal(&item_key, &padded, &item_payload_aad(vault_id, item_id, version))),
        share_key: share.wrapped,
        share_key_version: share.version,
    })
}

/// Opens a shared item with its share key (a recipient's path; the owner goes through
/// [`decrypt_item`]).
pub fn decrypt_shared_item(enc: &EncryptedItem, share_key: &SymKey) -> Result<Item> {
    let ik = envelope::open(
        share_key,
        &unb64(&enc.wrapped_key)?,
        &shared_item_key_aad(&enc.id, enc.version, enc.share_key_version),
    )?;
    let item_key = SymKey::from_slice(&ik)?;
    let padded = envelope::open(&item_key, &unb64(&enc.payload)?, &item_payload_aad(&enc.vault_id, &enc.id, enc.version))?;
    Ok(serde_json::from_slice(padding::unpad(&padded)?)?)
}

pub fn decrypt_item(enc: &EncryptedItem, vault_key: &SymKey) -> Result<Item> {
    if enc.share_key_version > 0 {
        return decrypt_shared_item(enc, &open_share_key(enc, vault_key)?);
    }
    let ik = envelope::open(
        vault_key,
        &unb64(&enc.wrapped_key)?,
        &item_key_aad(&enc.vault_id, &enc.id, enc.version, enc.key_version),
    )?;
    let item_key = SymKey::from_slice(&ik)?;
    let padded = envelope::open(&item_key, &unb64(&enc.payload)?, &item_payload_aad(&enc.vault_id, &enc.id, enc.version))?;
    Ok(serde_json::from_slice(padding::unpad(&padded)?)?)
}

/// Re-wrap only the item key under a rotated vault key (payload untouched).
pub fn rewrap_item_key(enc: &EncryptedItem, old_key: &SymKey, new_key: &SymKey, new_key_version: u32) -> Result<EncryptedItem> {
    if enc.share_key_version > 0 {
        // The vault key wraps the share key, not the item key: only that link changes.
        let share_key = open_share_key(enc, old_key)?;
        let mut out = enc.clone();
        out.key_version = new_key_version;
        out.share_key = Some(wrap_share_key(&share_key, new_key, &enc.vault_id, &enc.id, new_key_version, enc.share_key_version));
        return Ok(out);
    }
    let ik = envelope::open(
        old_key,
        &unb64(&enc.wrapped_key)?,
        &item_key_aad(&enc.vault_id, &enc.id, enc.version, enc.key_version),
    )?;
    let mut out = enc.clone();
    out.key_version = new_key_version;
    out.wrapped_key = b64(&envelope::seal(
        new_key,
        &ik,
        &item_key_aad(&enc.vault_id, &enc.id, enc.version, new_key_version),
    ));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn sample_login(pw: &str) -> Item {
        Item {
            title: "Acme hosting".into(),
            data: ItemData::Login {
                username: "ops@acme.com".into(),
                password: pw.into(),
                urls: vec![UrlEntry { url: "https://panel.acme.com/login".into(), ..Default::default() }],
                totp: None,
            },
            notes: String::new(),
            tags: vec!["hosting".into()],
            custom_fields: vec![],
            password_history: vec![],
            attachments: vec![],
            expires_at: None,
        }
    }

    #[test]
    fn roundtrip() {
        let vk = SymKey::generate();
        let item = sample_login("hunter2");
        let enc = encrypt_item(&item, &vk, "v1", "i1", 1, 1).unwrap();
        assert!(!enc.payload.contains("Acme"));
        assert_eq!(decrypt_item(&enc, &vk).unwrap(), item);
    }

    #[test]
    fn swap_and_rollback_attacks_fail() {
        let vk = SymKey::generate();
        let enc = encrypt_item(&sample_login("a"), &vk, "v1", "i1", 3, 1).unwrap();

        let mut moved = enc.clone();
        moved.vault_id = "v2".into();
        assert!(decrypt_item(&moved, &vk).is_err());

        let mut renamed = enc.clone();
        renamed.id = "i2".into();
        assert!(decrypt_item(&renamed, &vk).is_err());

        let mut reversioned = enc.clone();
        reversioned.version = 2;
        assert!(decrypt_item(&reversioned, &vk).is_err());

        // Payload of item A spliced with the key of item B.
        let other = encrypt_item(&sample_login("b"), &vk, "v1", "i1", 3, 1).unwrap();
        let mut spliced = enc.clone();
        spliced.payload = other.payload;
        assert!(decrypt_item(&spliced, &vk).is_err());
    }

    #[test]
    fn rotation_rewrap() {
        let old = SymKey::generate();
        let new = SymKey::generate();
        let enc = encrypt_item(&sample_login("x"), &old, "v", "i", 1, 1).unwrap();
        let rotated = rewrap_item_key(&enc, &old, &new, 2).unwrap();
        assert_eq!(rotated.payload, enc.payload);
        assert!(decrypt_item(&rotated, &old).is_err());
        assert_eq!(decrypt_item(&rotated, &new).unwrap().title, "Acme hosting");
    }

    /// Owner shares an item, a recipient reads and edits it, the vault key rotates, access is revoked.
    #[test]
    fn shared_item_chain() {
        let vk = SymKey::generate();
        let sk = SymKey::generate();
        let wrapped = wrap_share_key(&sk, &vk, "v", "i", 1, 1);
        let share = |wrapped: Option<String>| ShareKey { key: &sk, version: 1, wrapped };
        let enc = encrypt_shared_item(&sample_login("x"), share(Some(wrapped.clone())), "v", "i", 2, 1).unwrap();
        // The owner reads through the vault key, the recipient through the share key alone.
        assert_eq!(decrypt_item(&enc, &vk).unwrap().title, "Acme hosting");
        assert_eq!(decrypt_shared_item(&enc, &sk).unwrap().title, "Acme hosting");
        assert!(decrypt_shared_item(&enc, &SymKey::generate()).is_err());
        assert!(decrypt_item(&enc, &SymKey::generate()).is_err());
        assert_eq!(open_share_key(&enc, &vk).unwrap(), sk);

        // The recipient writes version 3 without the vault key; the owner still reads it.
        let edited = encrypt_shared_item(&sample_login("y"), share(enc.share_key.clone()), "v", "i", 3, 1).unwrap();
        assert_eq!(edited.share_key, Some(wrapped));
        assert_eq!(decrypt_item(&edited, &vk).unwrap().data.primary_password(), Some("y"));

        // Version and item id are bound into the wrapped item key.
        let mut reversioned = edited.clone();
        reversioned.version = 2;
        assert!(decrypt_shared_item(&reversioned, &sk).is_err());
        let mut renamed = edited.clone();
        renamed.id = "other".into();
        assert!(decrypt_item(&renamed, &vk).is_err());
        // Relabelling a shared item as unshared (or the reverse) does not open it.
        let mut unshared = edited.clone();
        unshared.share_key_version = 0;
        assert!(decrypt_item(&unshared, &vk).is_err());

        // Vault key rotation re-wraps the share key only.
        let vk2 = SymKey::generate();
        let rotated = rewrap_item_key(&edited, &vk, &vk2, 2).unwrap();
        assert_eq!(rotated.wrapped_key, edited.wrapped_key);
        assert!(decrypt_item(&rotated, &vk).is_err());
        assert_eq!(decrypt_item(&rotated, &vk2).unwrap().data.primary_password(), Some("y"));
        assert_eq!(decrypt_shared_item(&rotated, &sk).unwrap().data.primary_password(), Some("y"));

        // Revocation: a new share key. The old one opens nothing written after it.
        let sk2 = SymKey::generate();
        let next = encrypt_shared_item(
            &sample_login("z"),
            ShareKey { key: &sk2, version: 2, wrapped: Some(wrap_share_key(&sk2, &vk2, "v", "i", 2, 2)) },
            "v",
            "i",
            4,
            2,
        )
        .unwrap();
        assert!(decrypt_shared_item(&next, &sk).is_err());
        assert_eq!(decrypt_item(&next, &vk2).unwrap().data.primary_password(), Some("z"));
        assert_eq!(share_keyring("i"), "item:i");
    }

    #[test]
    fn history_is_capped() {
        let mut item = sample_login("p0");
        for i in 1..=15 {
            item = Item::apply_update(&item, sample_login(&format!("p{i}")), i);
        }
        assert_eq!(item.password_history.len(), PASSWORD_HISTORY_LIMIT);
        assert_eq!(item.password_history[0].value, "p14");
    }

    #[test]
    fn json_shape_is_stable() {
        let j = serde_json::to_value(sample_login("x")).unwrap();
        assert_eq!(j["data"]["type"], "login");
        assert_eq!(j["data"]["urls"][0]["match_mode"], "domain");
    }
}
