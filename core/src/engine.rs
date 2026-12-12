//! Stateful vault engine. The web app's crypto Worker and the extension's service
//! worker each host exactly one `Engine` and talk to it with `call(method, json)`.
//!
//! Keys never cross this boundary. JS receives only what it must render, or the
//! ciphertext it must send to the server. Wire formats are in `docs/api.md`.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::encoding::{b64, unb64, unb64_array, Aad};
use crate::export::ExportEntry;
use crate::generator::{PassphraseOptions, PasswordOptions};
use crate::item::{self, EncryptedItem, Item, ItemData, ShareKey};
use crate::kdf::{self, Derived, KdfParams};
use crate::keys::{random_bytes, SymKey};
use crate::keyset::{EncryptedKeyset, PublicKeys, UnlockedKeyset};
use crate::recovery::{self, RecoveryKey};
use crate::secret_key::SecretKey;
use crate::share::KeyGrant;
use crate::sign::MembershipCert;
use crate::totp::TotpConfig;
use crate::{envelope, export, generator, import, matching, opaque, qr, security, sign, strength, stream, Error, Result};

fn org_admin_keyring(org_id: &str) -> String {
    format!("org-admin:{org_id}")
}
fn org_dir_keyring(org_id: &str) -> String {
    format!("org-dir:{org_id}")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultRow {
    pub id: String,
    pub kind: String,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub name_enc: Option<String>,
    pub key_version: u32,
    #[serde(default)]
    pub admin_wrapped_key: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub copy_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientRow {
    pub id: String,
    pub name_enc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemRow {
    pub id: String,
    pub vault_id: String,
    pub version: u64,
    pub key_version: u32,
    pub wrapped_key: String,
    pub payload: String,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub updated_at: i64,
    #[serde(default)]
    pub created_by: Option<String>,
    #[serde(default)]
    pub updated_by: Option<String>,
    #[serde(default)]
    pub deleted_at: Option<i64>,
    /// Shared items only: the share key wrapped by the vault key (see `item.rs`).
    #[serde(default)]
    pub share_key: Option<String>,
    #[serde(default)]
    pub share_key_version: u32,
}

impl ItemRow {
    fn encrypted(&self) -> EncryptedItem {
        EncryptedItem {
            id: self.id.clone(),
            vault_id: self.vault_id.clone(),
            version: self.version,
            key_version: self.key_version,
            wrapped_key: self.wrapped_key.clone(),
            payload: self.payload.clone(),
            share_key: self.share_key.clone(),
            share_key_version: self.share_key_version,
        }
    }
}

/// One person an item is shared with, as the server lists it to those who can see the item.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareRow {
    pub id: String,
    pub item_id: String,
    pub recipient_email: String,
    /// `None` until someone creates an account with that email address.
    #[serde(default)]
    pub recipient_id: Option<String>,
    /// `viewer` or `editor`.
    pub role: String,
    /// Email of whoever shared it.
    #[serde(default)]
    pub shared_by: Option<String>,
    #[serde(default)]
    pub created_at: i64,
    /// Version of the share key this person has been handed. 0: none yet.
    #[serde(default)]
    pub key_version: u32,
    /// The recipient's public keys, once they have an account.
    #[serde(default)]
    pub public_keys: Option<PublicKeys>,
    /// The note sent with the share, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// An item someone shared with me: its row, plus the grant that hands me its share key.
#[derive(Debug, Clone, Deserialize)]
pub struct SharedItemRow {
    pub share_id: String,
    pub role: String,
    /// Email of whoever shared it.
    #[serde(default)]
    pub shared_by: String,
    #[serde(default)]
    pub shared_at: i64,
    /// The note the sharer wrote for me, if any (plain text from the server).
    #[serde(default)]
    pub note: Option<String>,
    pub grant: KeyGrant,
    /// The grantor's public keys as the server reports them (see `sync_apply`).
    pub grantor_public_keys: PublicKeys,
    pub item: ItemRow,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemberRow {
    pub user_id: String,
    pub email: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub status: String,
    pub public_keys: PublicKeys,
    #[serde(default)]
    pub cert: Option<MembershipCert>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgRow {
    pub id: String,
    pub org_sign_pk: String,
    #[serde(default)]
    pub org_secrets: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SyncPayload {
    pub org: Option<OrgRow>,
    #[serde(default)]
    pub members: Vec<MemberRow>,
    #[serde(default)]
    pub vaults: Vec<VaultRow>,
    #[serde(default)]
    pub clients: Vec<ClientRow>,
    #[serde(default)]
    pub grants: Vec<KeyGrant>,
    #[serde(default)]
    pub items: Vec<ItemRow>,
    #[serde(default)]
    pub purged_item_ids: Vec<String>,
    /// Every item shared with me. `None` in a partial payload: the list is then left alone.
    #[serde(default)]
    pub shared_items: Option<Vec<SharedItemRow>>,
    /// Who the items I can see are shared with. `None` in a partial payload.
    #[serde(default)]
    pub item_shares: Option<Vec<ShareRow>>,
    /// Org signing key pinned on this device at first sight (TOFU). Must match.
    #[serde(default)]
    pub pinned_org_pk: Option<String>,
}

struct VaultState {
    row: VaultRow,
    name: String,
    keys: BTreeMap<u32, SymKey>,
}

/// How an item that is not in one of my vaults reached me.
#[derive(Clone)]
struct Incoming {
    share_id: String,
    role: String,
    shared_by: String,
    shared_at: i64,
    note: Option<String>,
}

struct CachedItem {
    row: ItemRow,
    item: Item,
    /// The opened share key of a shared item.
    share_key: Option<SymKey>,
    /// Set when the item was shared with me, not reached through a vault.
    incoming: Option<Incoming>,
}

struct OrgState {
    id: String,
    sign_pk: [u8; 32],
    sign_sk: Option<Zeroizing<[u8; 32]>>,
    admin_key: Option<SymKey>,
    dir_key: Option<SymKey>,
}

#[derive(Default)]
pub struct Engine {
    derived: Option<Derived>,
    reg_state: Option<opaque_ke::ClientRegistration<opaque::Suite>>,
    login_state: Option<opaque_ke::ClientLogin<opaque::Suite>>,
    keyset: Option<UnlockedKeyset>,
    org: Option<OrgState>,
    vaults: HashMap<String, VaultState>,
    clients: HashMap<String, String>,
    items: HashMap<String, CachedItem>,
    /// Highest item version ever seen this session (rollback detection).
    high_water: HashMap<String, u64>,
    /// Verified member identities: user_id -> (ed25519, x25519).
    verified_members: HashMap<String, ([u8; 32], [u8; 32])>,
    members: Vec<MemberRow>,
    /// Who each item is shared with: item id -> shares.
    shares: HashMap<String, Vec<ShareRow>>,
}

use crate::opaque::opaque_ke;

fn arg<T: for<'de> Deserialize<'de>>(args: &Value, key: &str) -> Result<T> {
    serde_json::from_value(args.get(key).cloned().unwrap_or(Value::Null))
        .map_err(|e| Error::Invalid(format!("{key}: {e}")))
}

fn opt_arg<T: for<'de> Deserialize<'de>>(args: &Value, key: &str) -> Result<Option<T>> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => serde_json::from_value(v.clone()).map(Some).map_err(|e| Error::Invalid(format!("{key}: {e}"))),
    }
}

fn vault_meta_aad(vault_id: &str, key_version: u32) -> Vec<u8> {
    Aad::new("vault-meta").str(vault_id).u64(key_version as u64).bytes().to_vec()
}
fn vault_admin_aad(vault_id: &str, key_version: u32) -> Vec<u8> {
    Aad::new("vault-admin-key").str(vault_id).u64(key_version as u64).bytes().to_vec()
}
fn client_name_aad(client_id: &str) -> Vec<u8> {
    Aad::new("client-name").str(client_id).bytes().to_vec()
}
fn org_secrets_aad(org_id: &str) -> Vec<u8> {
    Aad::new("org-secrets").str(org_id).bytes().to_vec()
}
fn prefs_aad(user_id: &str) -> Vec<u8> {
    Aad::new("prefs").str(user_id).bytes().to_vec()
}

impl Engine {
    pub fn new() -> Self {
        Self::default()
    }

    /// JSON dispatcher used by the WASM binding (and by tests).
    pub fn call(&mut self, method: &str, args: Value) -> Result<Value> {
        let a = &args;
        match method {
            // ---- account / auth ----
            "new_account_params" => Ok(json!({ "salt": b64(&random_bytes::<16>()), "kdf": KdfParams::DEFAULT })),
            "validate_secret_key" => Ok(json!({ "valid": SecretKey::parse(&arg::<String>(a, "secret_key")?).is_ok() })),
            "derive" => self.derive(a),
            "opaque_register_start" => self.opaque_register_start(),
            "opaque_register_finish" => self.opaque_register_finish(a),
            "opaque_login_start" => self.opaque_login_start(),
            "opaque_login_finish" => self.opaque_login_finish(a),
            "create_account" => self.create_account(a),
            "unlock" => self.unlock(a),
            "rekey" => self.rekey(a),
            "create_recovery_code" => self.create_recovery_code(),
            "recovery_auth" => Ok(json!({ "auth": b64(&*RecoveryKey::parse(&arg::<String>(a, "recovery_code")?)?.auth()) })),
            "recover" => self.recover(a),
            "lock" => {
                *self = Engine::default();
                Ok(json!({}))
            }
            "status" => Ok(json!({
                "unlocked": self.keyset.is_some(),
                "user_id": self.keyset.as_ref().map(|k| k.user_id.clone()),
            })),
            "export_session" => {
                let ks = self.ks()?;
                Ok(json!({ "session": b64(&ks.to_session_bytes()) }))
            }
            "import_session" => {
                let bytes = Zeroizing::new(unb64(&arg::<String>(a, "session")?)?);
                *self = Engine::default();
                self.keyset = Some(UnlockedKeyset::from_session_bytes(&bytes)?);
                self.install_personal_vault();
                Ok(json!({}))
            }
            "my_fingerprint" => {
                let ks = self.ks()?;
                let pk = ks.public_keys();
                Ok(json!({ "fingerprint": sign::fingerprint(&unb64(&pk.ed25519)?), "public_keys": pk }))
            }
            "fingerprint" => Ok(json!({ "fingerprint": sign::fingerprint(&unb64(&arg::<String>(a, "public_key")?)?) })),
            "encrypt_prefs" => {
                let ks = self.ks()?;
                let data = serde_json::to_vec(&arg::<Value>(a, "prefs")?)?;
                Ok(json!({ "blob": b64(&envelope::seal(&ks.ask, &data, &prefs_aad(&ks.user_id))) }))
            }
            "decrypt_prefs" => {
                let ks = self.ks()?;
                let pt = envelope::open(&ks.ask, &unb64(&arg::<String>(a, "blob")?)?, &prefs_aad(&ks.user_id))?;
                Ok(json!({ "prefs": serde_json::from_slice::<Value>(&pt)? }))
            }

            // ---- sync / browse ----
            "sync_apply" => self.sync_apply(serde_json::from_value(args)?),
            "list_vaults" => self.list_vaults(),
            "list_items" => self.list_items(a),
            "get_item" => self.get_item(a),
            "list_tags" => {
                let mut tags: Vec<String> = self.items.values().flat_map(|c| c.item.tags.clone()).collect();
                tags.sort();
                tags.dedup();
                Ok(json!(tags))
            }

            // ---- item writes ----
            "encrypt_item" => self.encrypt_item_req(a),
            "move_item" => self.move_item(a),

            // ---- sharing single items by email ----
            "share_item_prepare" => self.share_item_prepare(a),
            "grant_item_share" => self.grant_item_share(a),
            "rotate_item_share" => self.rotate_item_share(a),
            "pending_item_shares" => self.pending_item_shares(),

            // ---- vault / org administration ----
            "create_vault" => self.create_vault(a),
            "encrypt_vault_name" => self.encrypt_vault_name(a),
            "create_client" => self.encrypt_client_name(a),
            "grant_vault" => self.grant_vault(a),
            "rotate_vault" => self.rotate_vault(a),
            "approve_member" => self.approve_member(a),
            "verify_member" => self.verify_member(a),

            // ---- tools ----
            "totp" => self.totp(a),
            "parse_otpauth" => Ok(serde_json::to_value(TotpConfig::parse(&arg::<String>(a, "uri")?)?)?),
            "decode_qr" => Ok(json!({ "contents": qr::decode(&unb64(&arg::<String>(a, "image")?)?)? })),
            "generate_password" => Ok(serde_json::to_value(generator::generate_password(
                &opt_arg::<PasswordOptions>(a, "options")?.unwrap_or_default(),
            )?)?),
            "generate_passphrase" => Ok(serde_json::to_value(generator::generate_passphrase(
                &opt_arg::<PassphraseOptions>(a, "options")?.unwrap_or_default(),
            )?)?),
            "strength" => {
                let inputs: Vec<String> = opt_arg(a, "inputs")?.unwrap_or_default();
                let refs: Vec<&str> = inputs.iter().map(String::as_str).collect();
                Ok(serde_json::to_value(strength::estimate(&arg::<String>(a, "password")?, &refs))?)
            }
            "tokenize" => Ok(serde_json::to_value(generator::tokenize(&arg::<String>(a, "password")?))?),
            "security_report" => self.security_report(a),
            "parse_url" => Ok(serde_json::to_value(matching::parse(&arg::<String>(a, "url")?))?),

            // ---- autofill (extension) ----
            "match_url" => self.match_url(a),
            "fill_data" => self.fill_data(a),
            "known_domains" => Ok(json!(self.known_domains())),

            // ---- import / export ----
            "import_parse" => Ok(serde_json::to_value(import::import(
                arg(a, "format")?,
                &arg::<String>(a, "text")?,
            )?)?),
            "import_encrypted" => Ok(serde_json::to_value(export::import_encrypted(
                &arg::<String>(a, "file")?,
                &arg::<String>(a, "password")?,
            )?)?),
            "export_encrypted" => {
                let entries = self.export_entries(a)?;
                Ok(json!({ "file": export::export_encrypted(&entries, &arg::<String>(a, "password")?)? }))
            }
            "export_csv" => {
                let entries = self.export_entries(a)?;
                Ok(json!({ "csv": export::export_csv(&entries)? }))
            }

            // ---- attachments ----
            "encrypt_attachment" => {
                let key = SymKey::generate();
                let id: String = arg(a, "attachment_id")?;
                let data = Zeroizing::new(unb64(&arg::<String>(a, "data")?)?);
                Ok(json!({ "file_key": b64(key.as_bytes()), "ciphertext": b64(&stream::encrypt(&key, &id, &data)?) }))
            }
            "decrypt_attachment" => {
                self.ks()?;
                let key = SymKey::from_slice(&unb64(&arg::<String>(a, "file_key")?)?)?;
                let id: String = arg(a, "attachment_id")?;
                Ok(json!({ "data": b64(&stream::decrypt(&key, &id, &unb64(&arg::<String>(a, "ciphertext")?)?)?) }))
            }

            _ => Err(Error::Invalid(format!("unknown method {method}"))),
        }
    }

    fn ks(&self) -> Result<&UnlockedKeyset> {
        self.keyset.as_ref().ok_or(Error::Locked)
    }

    // ------------------------------------------------------------------ auth

    fn derive(&mut self, a: &Value) -> Result<Value> {
        let password: Zeroizing<String> = Zeroizing::new(arg(a, "password")?);
        // Only an account that still has a version 1 keyset passes its Secret Key.
        let sk = match opt_arg::<String>(a, "secret_key")?.filter(|s| !s.trim().is_empty()) {
            Some(s) => Some(SecretKey::parse(&s)?),
            None => None,
        };
        let salt: [u8; 16] = unb64_array(&arg::<String>(a, "salt")?)?;
        let params: KdfParams = arg(a, "kdf")?;
        self.derived = Some(kdf::derive(&password, sk.as_ref(), &salt, params)?);
        Ok(json!({}))
    }

    fn derived(&self) -> Result<&Derived> {
        self.derived.as_ref().ok_or(Error::Invalid("call derive first".into()))
    }

    fn k_auth(&self) -> Result<Zeroizing<[u8; 32]>> {
        Ok(self.derived()?.k_auth.clone())
    }

    fn opaque_register_start(&mut self) -> Result<Value> {
        let r = opaque::registration_start(&*self.k_auth()?)?;
        self.reg_state = Some(r.state);
        Ok(json!({ "message": b64(&r.message) }))
    }

    fn opaque_register_finish(&mut self, a: &Value) -> Result<Value> {
        let state = self.reg_state.take().ok_or(Error::Opaque)?;
        let upload = opaque::registration_finish(state, &*self.k_auth()?, &unb64(&arg::<String>(a, "response")?)?)?;
        Ok(json!({ "upload": b64(&upload) }))
    }

    fn opaque_login_start(&mut self) -> Result<Value> {
        let r = opaque::login_start(&*self.k_auth()?)?;
        self.login_state = Some(r.state);
        Ok(json!({ "message": b64(&r.message) }))
    }

    fn opaque_login_finish(&mut self, a: &Value) -> Result<Value> {
        let state = self.login_state.take().ok_or(Error::Opaque)?;
        let fin = opaque::login_finish(state, &*self.k_auth()?, &unb64(&arg::<String>(a, "response")?)?)?;
        Ok(json!({ "finalization": b64(&fin) }))
    }

    /// Generates the keyset (and, for the founding user, the organization keys).
    /// Leaves the engine unlocked.
    fn create_account(&mut self, a: &Value) -> Result<Value> {
        let user_id: String = arg(a, "user_id")?;
        let email: String = arg(a, "email")?;
        let salt: [u8; 16] = unb64_array(&arg::<String>(a, "salt")?)?;
        let params: KdfParams = arg(a, "kdf")?;
        let d = self.derived()?;
        let ks = UnlockedKeyset::generate(&user_id);
        let enc = ks.encrypt(&d.auk, d.keyset_version, params, &salt);
        let public = ks.public_keys();

        let mut bootstrap = Value::Null;
        if let Some(org_id) = opt_arg::<String>(a, "create_org_id")? {
            let (org_sk, org_pk) = sign::generate_signing_key();
            let admin_key = SymKey::generate();
            let dir_key = SymKey::generate();
            let my_x: [u8; 32] = unb64_array(&public.x25519)?;
            let grants = vec![
                KeyGrant::create(&admin_key, &org_admin_keyring(&org_id), 1, &user_id, &my_x, &user_id, &ks.sign_sk)?,
                KeyGrant::create(&dir_key, &org_dir_keyring(&org_id), 1, &user_id, &my_x, &user_id, &ks.sign_sk)?,
            ];
            let cert = MembershipCert::issue(
                &org_id,
                &user_id,
                &email,
                &public.x25519,
                &public.ed25519,
                arg::<i64>(a, "now")?,
                &user_id,
                &org_sk,
            );
            let secrets = envelope::seal(&admin_key, &*org_sk, &org_secrets_aad(&org_id));
            bootstrap = json!({
                "org_id": org_id,
                "org_sign_pk": b64(&org_pk),
                "org_secrets": b64(&secrets),
                "grants": grants,
                "cert": cert,
            });
            self.org = Some(OrgState {
                id: org_id,
                sign_pk: org_pk,
                sign_sk: Some(org_sk),
                admin_key: Some(admin_key),
                dir_key: Some(dir_key),
            });
        }
        self.keyset = Some(ks);
        self.install_personal_vault();
        Ok(json!({ "keyset": enc, "org_bootstrap": bootstrap }))
    }

    fn unlock(&mut self, a: &Value) -> Result<Value> {
        let enc: EncryptedKeyset = arg(a, "keyset")?;
        let d = self.derived()?;
        if d.keyset_version != enc.version {
            return Err(Error::Invalid("the keys were derived for a different keyset version".into()));
        }
        let ks = enc.decrypt(&d.auk)?;
        self.derived = None;
        let user_id = ks.user_id.clone();
        self.keyset = Some(ks);
        self.install_personal_vault();
        Ok(json!({ "user_id": user_id }))
    }

    /// New unlock secrets for the unlocked account (a master password change, or moving an
    /// account off its Secret Key): after `derive` with the new secrets and a fresh salt,
    /// re-wrap the ASK only. Then re-register OPAQUE with the new K_auth.
    fn rekey(&mut self, a: &Value) -> Result<Value> {
        let salt: [u8; 16] = unb64_array(&arg::<String>(a, "salt")?)?;
        let params: KdfParams = arg(a, "kdf")?;
        params.validate()?;
        let d = self.derived()?;
        Ok(json!({ "keyset": self.ks()?.encrypt(&d.auk, d.keyset_version, params, &salt) }))
    }

    /// A new recovery code for the unlocked account. The server gets `auth` (it keeps a hash)
    /// and `wrapped_ask`; the code itself is shown to the user once and stored nowhere.
    fn create_recovery_code(&self) -> Result<Value> {
        let ks = self.ks()?;
        let key = RecoveryKey::generate();
        Ok(json!({
            "recovery_code": key.format(),
            "auth": b64(&*key.auth()),
            "wrapped_ask": ks.wrap_ask(&key.wrap_key(), recovery::WRAP_CONTEXT),
        }))
    }

    /// Account recovery: after `derive` with the new master password and a fresh salt, open the keyset with the recovery code's copy of the ASK and wrap it again
    /// under the new secrets. Leaves the engine unlocked; OPAQUE is then registered again with
    /// the new K_auth. A wrong code fails here, before the server replaces anything.
    fn recover(&mut self, a: &Value) -> Result<Value> {
        let key = RecoveryKey::parse(&arg::<String>(a, "recovery_code")?)?;
        let enc: EncryptedKeyset = arg(a, "keyset")?;
        let salt: [u8; 16] = unb64_array(&arg::<String>(a, "salt")?)?;
        let params: KdfParams = arg(a, "kdf")?;
        params.validate()?;
        let d = self.derived()?;
        let ks = enc.decrypt_with_wrapped_ask(&key.wrap_key(), &arg::<String>(a, "wrapped_ask")?, recovery::WRAP_CONTEXT)?;
        let new = ks.encrypt(&d.auk, d.keyset_version, params, &salt);
        let user_id = ks.user_id.clone();
        self.keyset = Some(ks);
        self.install_personal_vault();
        Ok(json!({ "keyset": new, "user_id": user_id }))
    }

    fn install_personal_vault(&mut self) {
        if let Some(ks) = &self.keyset {
            let mut keys = BTreeMap::new();
            keys.insert(1, ks.personal_vault_key.clone());
            self.vaults.insert(
                ks.user_id.clone(),
                VaultState {
                    row: VaultRow {
                        id: ks.user_id.clone(),
                        kind: "personal".into(),
                        client_id: None,
                        name_enc: None,
                        key_version: 1,
                        admin_wrapped_key: None,
                        role: Some("owner".into()),
                        copy_only: false,
                    },
                    name: "Personal".into(),
                    keys,
                },
            );
        }
    }

    // ------------------------------------------------------------------ sync

    fn sync_apply(&mut self, p: SyncPayload) -> Result<Value> {
        let my_id = self.ks()?.user_id.clone();
        let mut warnings: Vec<String> = Vec::new();

        // 1. Organization: pin check, admin/dir keys from grants, org secrets.
        if let Some(org) = &p.org {
            if let Some(pinned) = &p.pinned_org_pk {
                if pinned != &org.org_sign_pk {
                    return Err(Error::Invalid(
                        "organization signing key changed since this device first saw it — possible server compromise".into(),
                    ));
                }
            }
            let sign_pk: [u8; 32] = unb64_array(&org.org_sign_pk)?;
            let prev = self.org.take();
            let mut st = OrgState { id: org.id.clone(), sign_pk, sign_sk: None, admin_key: None, dir_key: None };
            if let Some(prev) = prev.filter(|p| p.id == org.id && p.sign_pk == sign_pk) {
                st.admin_key = prev.admin_key;
                st.dir_key = prev.dir_key;
                st.sign_sk = prev.sign_sk;
            }
            self.org = Some(st);

            // Verify member certificates against the org key.
            self.verified_members.clear();
            for m in &p.members {
                if let Some(cert) = &m.cert {
                    let ok = cert.verify(&sign_pk).is_ok()
                        && cert.user_id == m.user_id
                        && cert.org_id == org.id
                        && cert.x25519 == m.public_keys.x25519
                        && cert.ed25519 == m.public_keys.ed25519;
                    if ok {
                        self.verified_members.insert(m.user_id.clone(), (cert.ed25519_bytes()?, cert.x25519_bytes()?));
                    } else {
                        warnings.push(format!("member {} has an invalid certificate", m.email));
                    }
                }
            }
            self.members = p.members.clone();
        }

        // 2. Grants addressed to me.
        let mut granted: HashMap<(String, u32), SymKey> = HashMap::new();
        for g in &p.grants {
            if g.recipient_id != my_id {
                continue;
            }
            let ks = self.ks()?;
            let grantor_pk = if g.grantor_id == my_id {
                Some(unb64_array::<32>(&ks.public_keys().ed25519)?)
            } else {
                self.verified_members.get(&g.grantor_id).map(|(ed, _)| *ed)
            };
            let Some(grantor_pk) = grantor_pk else {
                warnings.push(format!("ignored key grant for {} from an unverified member", g.keyring_id));
                continue;
            };
            match g.open(&my_id, &ks.enc_sk, Some(&grantor_pk)) {
                Ok(k) => {
                    granted.insert((g.keyring_id.clone(), g.key_version), k);
                }
                Err(_) => warnings.push(format!("could not open key grant for {}", g.keyring_id)),
            }
        }
        if let Some(org) = self.org.as_mut() {
            if let Some(k) = granted.iter().filter(|((r, _), _)| *r == org_admin_keyring(&org.id)).max_by_key(|((_, v), _)| *v).map(|(_, k)| k.clone()) {
                org.admin_key = Some(k);
            }
            if let Some(k) = granted.iter().filter(|((r, _), _)| *r == org_dir_keyring(&org.id)).max_by_key(|((_, v), _)| *v).map(|(_, k)| k.clone()) {
                org.dir_key = Some(k);
            }
            if let (Some(admin_key), Some(secrets)) = (&org.admin_key, p.org.as_ref().and_then(|o| o.org_secrets.as_ref())) {
                if let Ok(sk) = envelope::open(admin_key, &unb64(secrets)?, &org_secrets_aad(&org.id)) {
                    let sk: [u8; 32] = sk.as_slice().try_into().map_err(|_| Error::Format)?;
                    if sign::verifying_key(&sk) == org.sign_pk {
                        org.sign_sk = Some(Zeroizing::new(sk));
                    } else {
                        warnings.push("organization secrets do not match the organization key".into());
                    }
                }
            }
        }

        // Vault/client lists are authoritative only in a full sync (one that carries `org`).
        // Partial payloads (e.g. `{items}` echoed back after a PUT) must not drop them.
        if p.org.is_some() {
            // 3. Clients (names under the directory key).
            self.clients.clear();
            let dir_key = self.org.as_ref().and_then(|o| o.dir_key.clone());
            for c in &p.clients {
                let name = dir_key
                    .as_ref()
                    .and_then(|k| envelope::open(k, &unb64(&c.name_enc).ok()?, &client_name_aad(&c.id)).ok())
                    .and_then(|pt| String::from_utf8(pt.to_vec()).ok())
                    .unwrap_or_else(|| "(encrypted client)".into());
                self.clients.insert(c.id.clone(), name);
            }

            // 4. Vaults: full list. Drop vaults no longer listed (access revoked).
            let personal = self.vaults.remove(&my_id);
            let mut old = std::mem::take(&mut self.vaults);
            if let Some(pv) = personal {
                self.vaults.insert(my_id.clone(), pv);
            }
            let admin_key = self.org.as_ref().and_then(|o| o.admin_key.clone());
            for v in p.vaults.iter().filter(|v| v.kind != "personal") {
                let mut keys = old.remove(&v.id).map(|s| s.keys).unwrap_or_default();
                for ((rid, ver), k) in &granted {
                    if rid == &v.id {
                        keys.insert(*ver, k.clone());
                    }
                }
                if let (Some(ak), Some(w)) = (&admin_key, &v.admin_wrapped_key) {
                    if let Ok(k) = envelope::open(ak, &unb64(w)?, &vault_admin_aad(&v.id, v.key_version)) {
                        keys.insert(v.key_version, SymKey::from_slice(&k)?);
                    }
                }
                let name = keys
                    .get(&v.key_version)
                    .zip(v.name_enc.as_ref())
                    .and_then(|(k, n)| envelope::open(k, &unb64(n).ok()?, &vault_meta_aad(&v.id, v.key_version)).ok())
                    .and_then(|pt| String::from_utf8(pt.to_vec()).ok())
                    .unwrap_or_else(|| "(locked project)".into());
                if !keys.contains_key(&v.key_version) {
                    warnings.push(format!("no key for project {} (version {})", v.id, v.key_version));
                }
                self.vaults.insert(v.id.clone(), VaultState { row: v.clone(), name, keys });
            }
            if let Some(pv) = p.vaults.iter().find(|v| v.kind == "personal" && v.id == my_id) {
                if let Some(s) = self.vaults.get_mut(&my_id) {
                    s.row.key_version = pv.key_version.max(1);
                }
            }
            // Forget items of vaults we no longer have.
            let vault_ids: Vec<String> = self.vaults.keys().cloned().collect();
            self.items.retain(|_, c| c.incoming.is_some() || vault_ids.contains(&c.row.vault_id));
        }

        // 5. Items.
        for id in &p.purged_item_ids {
            self.items.remove(id);
        }
        let mut failed = 0usize;
        for row in p.items {
            if let Some(&hw) = self.high_water.get(&row.id) {
                if row.version < hw {
                    warnings.push(format!("server returned an older version of item {} (possible rollback)", row.id));
                    continue;
                }
            }
            let enc = row.encrypted();
            let opened = match self.vaults.get(&row.vault_id) {
                Some(v) => match v.keys.get(&row.key_version) {
                    Some(key) if enc.share_key_version > 0 => item::open_share_key(&enc, key)
                        .and_then(|sk| item::decrypt_shared_item(&enc, &sk).map(|it| (it, Some(sk), None))),
                    Some(key) => item::decrypt_item(&enc, key).map(|it| (it, None, None)),
                    None => Err(Error::Locked),
                },
                // Not in one of my vaults: a new version of an item that was shared with me
                // (the row a write through the share returns). Its share key is cached.
                None => match self.items.get(&row.id).and_then(|c| c.incoming.clone().zip(c.share_key.clone())) {
                    Some((incoming, sk)) => item::decrypt_shared_item(&enc, &sk).map(|it| (it, Some(sk), Some(incoming))),
                    None => continue,
                },
            };
            match opened {
                Ok((it, share_key, incoming)) => {
                    self.high_water.insert(row.id.clone(), row.version);
                    self.items.insert(row.id.clone(), CachedItem { row, item: it, share_key, incoming });
                }
                Err(_) => failed += 1,
            }
        }

        // 6. Items other people shared with me: the full list, so one that is no longer in
        //    it (access removed) goes away.
        if let Some(shared) = p.shared_items {
            let mut keep: HashSet<String> = HashSet::new();
            for s in shared {
                let row = s.item;
                // I already reach this item through its vault; that access wins.
                if self.vaults.contains_key(&row.vault_id) {
                    continue;
                }
                keep.insert(row.id.clone());
                if self.high_water.get(&row.id).is_some_and(|&hw| row.version < hw) {
                    warnings.push(format!("server returned an older version of shared item {} (possible rollback)", row.id));
                    continue;
                }
                // A colleague's signing key comes from their certificate. Someone outside my
                // organization has no certificate I can check: their key is the one the server
                // reports (trust on first use), and the signature is checked against that.
                let grantor_pk = match self.verified_members.get(&s.grant.grantor_id) {
                    Some((ed, _)) => Ok(*ed),
                    None => unb64_array::<32>(&s.grantor_public_keys.ed25519),
                };
                let enc = row.encrypted();
                let opened = grantor_pk.and_then(|pk| {
                    if s.grant.keyring_id != item::share_keyring(&row.id) || s.grant.key_version != row.share_key_version || row.share_key_version == 0 {
                        return Err(Error::Invalid("grant does not match the shared item".into()));
                    }
                    let ks = self.ks()?;
                    let sk = s.grant.open(&my_id, &ks.enc_sk, Some(&pk))?;
                    item::decrypt_shared_item(&enc, &sk).map(|it| (it, sk))
                });
                match opened {
                    Ok((it, sk)) => {
                        self.high_water.insert(row.id.clone(), row.version);
                        let incoming = Incoming { share_id: s.share_id, role: s.role, shared_by: s.shared_by, shared_at: s.shared_at, note: s.note };
                        self.items.insert(row.id.clone(), CachedItem { row, item: it, share_key: Some(sk), incoming: Some(incoming) });
                    }
                    Err(_) => {
                        // Keep nothing I cannot open (e.g. the key was replaced and not handed on yet).
                        keep.remove(&row.id);
                        failed += 1;
                    }
                }
            }
            self.items.retain(|id, c| c.incoming.is_none() || keep.contains(id));
        }

        // 7. Who my items are shared with.
        if let Some(shares) = p.item_shares {
            self.shares.clear();
            for s in shares {
                self.shares.entry(s.item_id.clone()).or_default().push(s);
            }
        }
        if failed > 0 {
            warnings.push(format!("{failed} item(s) could not be decrypted and were ignored"));
        }
        Ok(json!({ "warnings": warnings, "item_count": self.items.len() }))
    }

    fn vault_summary(&self, v: &VaultState) -> Value {
        json!({
            "id": v.row.id,
            "kind": v.row.kind,
            "name": v.name,
            "client_id": v.row.client_id,
            "client_name": v.row.client_id.as_ref().and_then(|c| self.clients.get(c)),
            "role": v.row.role,
            "copy_only": v.row.copy_only,
            "key_version": v.row.key_version,
            "unlocked": v.keys.contains_key(&v.row.key_version),
            "item_count": self.items.values().filter(|c| c.row.vault_id == v.row.id && c.row.deleted_at.is_none()).count(),
        })
    }

    fn list_vaults(&self) -> Result<Value> {
        self.ks()?;
        let mut vaults: Vec<&VaultState> = self.vaults.values().collect();
        vaults.sort_by(|a, b| (a.row.kind != "personal", &a.name).cmp(&(b.row.kind != "personal", &b.name)));
        let clients: Vec<Value> = {
            let mut c: Vec<(&String, &String)> = self.clients.iter().collect();
            c.sort_by(|a, b| a.1.to_lowercase().cmp(&b.1.to_lowercase()));
            c.into_iter().map(|(id, name)| json!({ "id": id, "name": name })).collect()
        };
        Ok(json!({
            "vaults": vaults.iter().map(|v| self.vault_summary(v)).collect::<Vec<_>>(),
            "clients": clients,
            "org_admin": self.org.as_ref().map(|o| o.admin_key.is_some()).unwrap_or(false),
        }))
    }

    fn summary(&self, c: &CachedItem) -> Value {
        let it = &c.item;
        let (subtitle, url, has_totp) = match &it.data {
            ItemData::Login { username, urls, totp, .. } => (
                username.clone(),
                urls.first().map(|u| u.url.clone()),
                totp.as_deref().is_some_and(|t| !t.is_empty()),
            ),
            ItemData::Authenticator { issuer, account, .. } => (format!("{issuer} {account}").trim().to_string(), None, true),
            ItemData::Server { host, username, .. } => (format!("{username}@{host}"), None, false),
            ItemData::ApiKey { service, environment, .. } => (format!("{service} {environment}").trim().to_string(), None, false),
            ItemData::RecoveryCodes { service, codes } => {
                (format!("{service} · {} of {} unused", codes.iter().filter(|c| !c.used).count(), codes.len()), None, false)
            }
            ItemData::SshKey { fingerprint, .. } => (fingerprint.clone(), None, false),
            _ => (String::new(), None, false),
        };
        json!({
            "id": c.row.id,
            "vault_id": c.row.vault_id,
            "type": it.data.type_name(),
            "title": it.title,
            "subtitle": subtitle,
            "url": url,
            "host": url.as_deref().and_then(matching::parse).map(|p| p.host),
            "tags": it.tags,
            "has_totp": has_totp,
            "updated_at": c.row.updated_at,
            "deleted_at": c.row.deleted_at,
            "expires_at": it.expires_at,
            "shared_in": c.incoming.is_some(),
            "shared_by": c.incoming.as_ref().map(|i| i.shared_by.clone()),
            "share_count": if c.incoming.is_some() { 0 } else { self.shares.get(&c.row.id).map_or(0, Vec::len) },
        })
    }

    /// Whether I may share this item, change who it is shared with, or take access away:
    /// my own personal items, and project items I manage.
    fn can_share(&self, c: &CachedItem) -> bool {
        c.incoming.is_none()
            && self.vaults.get(&c.row.vault_id).is_some_and(|v| {
                v.keys.contains_key(&v.row.key_version) && matches!(v.row.role.as_deref(), Some("owner" | "manager"))
            })
    }

    fn list_items(&self, a: &Value) -> Result<Value> {
        self.ks()?;
        let vault_id: Option<String> = opt_arg(a, "vault_id")?;
        let client_id: Option<String> = opt_arg(a, "client_id")?;
        let query: String = opt_arg::<String>(a, "query")?.unwrap_or_default().to_lowercase();
        let kind: Option<String> = opt_arg(a, "type")?;
        let tag: Option<String> = opt_arg(a, "tag")?;
        let ids: Option<Vec<String>> = opt_arg(a, "ids")?;
        // "in": shared with me. "out": mine, shared with someone.
        let shared: Option<String> = opt_arg(a, "shared")?;
        let trash = opt_arg::<bool>(a, "trash")?.unwrap_or(false);
        let terms: Vec<&str> = query.split_whitespace().collect();

        let mut scored: Vec<(i32, &CachedItem)> = self
            .items
            .values()
            .filter(|c| c.row.deleted_at.is_some() == trash)
            .filter(|c| vault_id.as_ref().is_none_or(|v| &c.row.vault_id == v))
            .filter(|c| {
                client_id.as_ref().is_none_or(|cid| {
                    self.vaults.get(&c.row.vault_id).and_then(|v| v.row.client_id.as_ref()) == Some(cid)
                })
            })
            .filter(|c| kind.as_ref().is_none_or(|k| c.item.data.type_name() == k))
            .filter(|c| tag.as_ref().is_none_or(|t| c.item.tags.contains(t)))
            .filter(|c| ids.as_ref().is_none_or(|ids| ids.contains(&c.row.id)))
            .filter(|c| match shared.as_deref() {
                Some("in") => c.incoming.is_some(),
                Some("out") => c.incoming.is_none() && self.shares.get(&c.row.id).is_some_and(|s| !s.is_empty()),
                _ => true,
            })
            .filter_map(|c| {
                if terms.is_empty() {
                    return Some((0, c));
                }
                let title = c.item.title.to_lowercase();
                let vault = self.vaults.get(&c.row.vault_id);
                let haystack = format!(
                    "{} {} {} {} {} {}",
                    title,
                    c.item.data.username().unwrap_or("").to_lowercase(),
                    match &c.item.data {
                        ItemData::Login { urls, .. } => urls.iter().map(|u| u.url.to_lowercase()).collect::<Vec<_>>().join(" "),
                        ItemData::Server { host, .. } => host.to_lowercase(),
                        ItemData::ApiKey { service, .. } | ItemData::RecoveryCodes { service, .. } => service.to_lowercase(),
                        ItemData::Authenticator { issuer, .. } => issuer.to_lowercase(),
                        _ => String::new(),
                    },
                    c.item.tags.join(" ").to_lowercase(),
                    vault.map(|v| v.name.to_lowercase()).unwrap_or_default(),
                    vault
                        .and_then(|v| v.row.client_id.as_ref())
                        .and_then(|cid| self.clients.get(cid))
                        .map(|n| n.to_lowercase())
                        .unwrap_or_default(),
                );
                if !terms.iter().all(|t| haystack.contains(t)) {
                    return None;
                }
                let mut score = 1;
                if title.starts_with(terms[0]) {
                    score += 10;
                } else if title.contains(terms[0]) {
                    score += 5;
                }
                Some((score, c))
            })
            .collect();
        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.item.title.to_lowercase().cmp(&b.1.item.title.to_lowercase())));
        Ok(json!(scored.into_iter().map(|(_, c)| self.summary(c)).collect::<Vec<_>>()))
    }

    fn cached(&self, id: &str) -> Result<&CachedItem> {
        self.ks()?;
        self.items.get(id).ok_or_else(|| Error::NotFound(format!("item {id}")))
    }

    fn get_item(&self, a: &Value) -> Result<Value> {
        let c = self.cached(&arg::<String>(a, "id")?)?;
        let vault = self.vaults.get(&c.row.vault_id);
        let creator = |id: &Option<String>| {
            id.as_ref().and_then(|u| self.members.iter().find(|m| &m.user_id == u)).map(|m| m.email.clone())
        };
        Ok(json!({
            "id": c.row.id,
            "vault_id": c.row.vault_id,
            "version": c.row.version,
            "item": c.item,
            "copy_only": vault.map(|v| v.row.copy_only).unwrap_or(false),
            // An item shared with me has no vault on my side: its share decides what I may do.
            "role": match &c.incoming {
                Some(i) => Some(if i.role == "editor" { "member".to_string() } else { "read_only".to_string() }),
                None => vault.and_then(|v| v.row.role.clone()),
            },
            "shared_in": c.incoming.as_ref().map(|i| json!({
                "share_id": i.share_id, "role": i.role, "shared_by": i.shared_by, "shared_at": i.shared_at, "note": i.note,
            })),
            "shares": if c.incoming.is_some() { json!([]) } else { json!(self.shares.get(&c.row.id).cloned().unwrap_or_default()) },
            "can_share": self.can_share(c),
            "created_at": c.row.created_at,
            "updated_at": c.row.updated_at,
            "created_by": creator(&c.row.created_by),
            "updated_by": creator(&c.row.updated_by),
            "deleted_at": c.row.deleted_at,
        }))
    }

    // ------------------------------------------------------------------ writes

    fn vault_current_key(&self, vault_id: &str) -> Result<(SymKey, u32)> {
        let v = self.vaults.get(vault_id).ok_or_else(|| Error::NotFound(format!("vault {vault_id}")))?;
        let k = v.keys.get(&v.row.key_version).ok_or(Error::Locked)?;
        Ok((k.clone(), v.row.key_version))
    }

    /// Returns the PUT /items body. The cache updates only once the server confirms
    /// (the client feeds the returned row back through `sync_apply`).
    fn encrypt_item_req(&self, a: &Value) -> Result<Value> {
        self.ks()?;
        let vault_id: String = arg(a, "vault_id")?;
        let new_item: Item = arg(a, "item")?;
        let now: i64 = arg(a, "now")?;
        validate_item(&new_item)?;
        let existing_id: Option<String> = opt_arg(a, "item_id")?;
        let existing = existing_id.and_then(|id| self.items.get(&id).map(|c| (id, c)));
        let (item_id, version, expected, item) = match &existing {
            Some((id, c)) => (id.clone(), c.row.version + 1, Some(c.row.version), Item::apply_update(&c.item, new_item, now)),
            None => (opt_arg::<String>(a, "new_id")?.unwrap_or_else(|| uuid::Uuid::new_v4().to_string()), 1, None, new_item),
        };
        let prev = existing.map(|(_, c)| c);
        if let Some((c, incoming)) = prev.and_then(|c| c.incoming.as_ref().map(|i| (c, i))) {
            // Shared with me: written under the share key, into the vault it lives in.
            if incoming.role != "editor" {
                return Err(Error::Invalid("this item was shared with you to view, not to edit".into()));
            }
            let key = c.share_key.as_ref().ok_or(Error::Locked)?;
            let share = ShareKey { key, version: c.row.share_key_version, wrapped: c.row.share_key.clone() };
            let enc = item::encrypt_shared_item(&item, share, &c.row.vault_id, &item_id, version, c.row.key_version)?;
            let mut req = write_req(&enc, expected);
            req["share_id"] = json!(incoming.share_id);
            return Ok(req);
        }
        let enc = self.encrypt_in_vault(&item, prev, &vault_id, &item_id, version)?;
        Ok(write_req(&enc, expected))
    }

    /// Encrypts a version of an item I reach through its vault. A shared item keeps its
    /// share key, wrapped again by the (current) key of the vault it is written to.
    fn encrypt_in_vault(&self, item: &Item, prev: Option<&CachedItem>, vault_id: &str, item_id: &str, version: u64) -> Result<EncryptedItem> {
        let (key, kv) = self.vault_current_key(vault_id)?;
        match prev.and_then(|c| c.share_key.as_ref().map(|sk| (sk, c.row.share_key_version))) {
            Some((sk, skv)) => {
                let wrapped = item::wrap_share_key(sk, &key, vault_id, item_id, kv, skv);
                item::encrypt_shared_item(item, ShareKey { key: sk, version: skv, wrapped: Some(wrapped) }, vault_id, item_id, version, kv)
            }
            None => item::encrypt_item(item, &key, vault_id, item_id, version, kv),
        }
    }

    fn move_item(&self, a: &Value) -> Result<Value> {
        let c = self.cached(&arg::<String>(a, "id")?)?;
        if c.incoming.is_some() {
            return Err(Error::Invalid("an item that was shared with you cannot be moved".into()));
        }
        let to: String = arg(a, "to_vault_id")?;
        let enc = self.encrypt_in_vault(&c.item, Some(c), &to, &c.row.id, c.row.version + 1)?;
        Ok(write_req(&enc, Some(c.row.version)))
    }

    // ------------------------------------------------------------------ sharing single items

    /// An item of mine that I may share (see `can_share`).
    fn shareable(&self, id: &str) -> Result<&CachedItem> {
        let c = self.cached(id)?;
        if !self.can_share(c) {
            return Err(Error::Invalid("only the owner of an item, or a manager of its project, can share it".into()));
        }
        Ok(c)
    }

    /// A new version of the item under a new share key. The content does not change.
    fn rekey_shared(&self, c: &CachedItem, share_key: &SymKey, share_key_version: u32) -> Result<EncryptedItem> {
        let (vault_key, kv) = self.vault_current_key(&c.row.vault_id)?;
        let wrapped = item::wrap_share_key(share_key, &vault_key, &c.row.vault_id, &c.row.id, kv, share_key_version);
        let share = ShareKey { key: share_key, version: share_key_version, wrapped: Some(wrapped) };
        item::encrypt_shared_item(&c.item, share, &c.row.vault_id, &c.row.id, c.row.version + 1, kv)
    }

    /// Before the first share: gives the item a share key. Returns the PUT /items body, or
    /// `item: null` when it already has one. The key is usable once the server's row comes
    /// back through `sync_apply`.
    fn share_item_prepare(&self, a: &Value) -> Result<Value> {
        let c = self.shareable(&arg::<String>(a, "item_id")?)?;
        if c.share_key.is_some() {
            return Ok(json!({ "item": null }));
        }
        let enc = self.rekey_shared(c, &SymKey::generate(), 1)?;
        Ok(json!({ "item": write_req(&enc, Some(c.row.version)) }))
    }

    /// The recipient's encryption key. A colleague's comes from their certificate; anyone
    /// else's is the one the server reports for their account.
    fn share_recipient_key(&self, user_id: &str, public_keys: &PublicKeys) -> Result<[u8; 32]> {
        match self.verified_members.get(user_id) {
            Some((_, x)) => Ok(*x),
            None => unb64_array(&public_keys.x25519),
        }
    }

    /// Hands the item's share key to one recipient.
    fn grant_item_share(&self, a: &Value) -> Result<Value> {
        let ks = self.ks()?;
        let c = self.shareable(&arg::<String>(a, "item_id")?)?;
        let user_id: String = arg(a, "user_id")?;
        let share_key = c.share_key.as_ref().ok_or(Error::Invalid("prepare the item for sharing first".into()))?;
        let x = self.share_recipient_key(&user_id, &arg::<PublicKeys>(a, "public_keys")?)?;
        let grant = KeyGrant::create(share_key, &item::share_keyring(&c.row.id), c.row.share_key_version, &user_id, &x, &ks.user_id, &ks.sign_sk)?;
        Ok(serde_json::to_value(grant)?)
    }

    /// After someone's access is taken away: a new share key, handed to those who remain.
    /// Returns the PUT /items body, with `share_grants` for the remaining recipients.
    fn rotate_item_share(&self, a: &Value) -> Result<Value> {
        #[derive(Deserialize)]
        struct Recipient {
            share_id: String,
            user_id: String,
            public_keys: PublicKeys,
        }
        let ks = self.ks()?;
        let c = self.shareable(&arg::<String>(a, "item_id")?)?;
        if c.share_key.is_none() {
            return Err(Error::Invalid("item is not shared".into()));
        }
        let recipients: Vec<Recipient> = arg(a, "recipients")?;
        let new_version = c.row.share_key_version + 1;
        let new_key = SymKey::generate();
        let enc = self.rekey_shared(c, &new_key, new_version)?;
        let mut grants = Vec::new();
        for r in &recipients {
            let x = self.share_recipient_key(&r.user_id, &r.public_keys)?;
            let grant = KeyGrant::create(&new_key, &item::share_keyring(&c.row.id), new_version, &r.user_id, &x, &ks.user_id, &ks.sign_sk)?;
            grants.push(json!({ "share_id": r.share_id, "grant": grant }));
        }
        let mut req = write_req(&enc, Some(c.row.version));
        req["share_grants"] = json!(grants);
        Ok(req)
    }

    /// Shares still waiting for their key that I can complete now: the recipient has an
    /// account (so a public key) and I hold the item's share key.
    fn pending_item_shares(&self) -> Result<Value> {
        self.ks()?;
        let mut out = Vec::new();
        for (item_id, shares) in &self.shares {
            let Some(c) = self.items.get(item_id).filter(|c| c.share_key.is_some() && self.can_share(c)) else { continue };
            for s in shares {
                if let (Some(user_id), Some(pk)) = (&s.recipient_id, &s.public_keys) {
                    if s.key_version != c.row.share_key_version {
                        out.push(json!({ "item_id": item_id, "share_id": s.id, "user_id": user_id, "public_keys": pk }));
                    }
                }
            }
        }
        Ok(json!(out))
    }

    // ------------------------------------------------------------------ vaults & org

    fn org(&self) -> Result<&OrgState> {
        self.org.as_ref().ok_or(Error::Invalid("organization not loaded".into()))
    }

    fn create_vault(&mut self, a: &Value) -> Result<Value> {
        let ks = self.ks()?;
        let vault_id: String = opt_arg(a, "vault_id")?.unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        let name: String = arg(a, "name")?;
        let client_id: Option<String> = opt_arg(a, "client_id")?;
        let org = self.org()?;
        let admin_key = org.admin_key.as_ref().ok_or(Error::Invalid("only administrators can create projects".into()))?;
        let key = SymKey::generate();
        let my_x: [u8; 32] = unb64_array(&ks.public_keys().x25519)?;
        let grant = KeyGrant::create(&key, &vault_id, 1, &ks.user_id, &my_x, &ks.user_id, &ks.sign_sk)?;
        let req = json!({
            "id": vault_id,
            "client_id": client_id,
            "name_enc": b64(&envelope::seal(&key, name.as_bytes(), &vault_meta_aad(&vault_id, 1))),
            "key_version": 1,
            "admin_wrapped_key": b64(&envelope::seal(admin_key, key.as_bytes(), &vault_admin_aad(&vault_id, 1))),
            "grants": [grant],
        });
        let mut keys = BTreeMap::new();
        keys.insert(1, key);
        self.vaults.insert(
            vault_id.clone(),
            VaultState {
                row: VaultRow {
                    id: vault_id,
                    kind: "project".into(),
                    client_id,
                    name_enc: None,
                    key_version: 1,
                    admin_wrapped_key: None,
                    role: Some("manager".into()),
                    copy_only: false,
                },
                name,
                keys,
            },
        );
        Ok(req)
    }

    fn encrypt_vault_name(&self, a: &Value) -> Result<Value> {
        let vault_id: String = arg(a, "vault_id")?;
        let (key, kv) = self.vault_current_key(&vault_id)?;
        let name: String = arg(a, "name")?;
        Ok(json!({ "name_enc": b64(&envelope::seal(&key, name.as_bytes(), &vault_meta_aad(&vault_id, kv))) }))
    }

    fn encrypt_client_name(&self, a: &Value) -> Result<Value> {
        self.ks()?;
        let client_id: String = opt_arg(a, "client_id")?.unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        let name: String = arg(a, "name")?;
        let dir = self.org()?.dir_key.as_ref().ok_or(Error::Locked)?;
        Ok(json!({ "id": client_id, "name_enc": b64(&envelope::seal(dir, name.as_bytes(), &client_name_aad(&client_id))) }))
    }

    /// Recipient public key comes only from a certificate verified against the org key.
    fn verified_x25519(&self, user_id: &str) -> Result<[u8; 32]> {
        self.verified_members
            .get(user_id)
            .map(|(_, x)| *x)
            .ok_or_else(|| Error::Invalid(format!("member {user_id} has no verified certificate; approve them first")))
    }

    fn grant_vault(&self, a: &Value) -> Result<Value> {
        let ks = self.ks()?;
        let vault_id: String = arg(a, "vault_id")?;
        let user_id: String = arg(a, "user_id")?;
        let (key, kv) = self.vault_current_key(&vault_id)?;
        let x = self.verified_x25519(&user_id)?;
        Ok(serde_json::to_value(KeyGrant::create(&key, &vault_id, kv, &user_id, &x, &ks.user_id, &ks.sign_sk)?)?)
    }

    /// Key rotation after revocation: new vault key, re-wrap every item key, re-grant.
    fn rotate_vault(&mut self, a: &Value) -> Result<Value> {
        let ks = self.ks()?;
        let vault_id: String = arg(a, "vault_id")?;
        let member_ids: Vec<String> = arg(a, "member_ids")?;
        let v = self.vaults.get(&vault_id).ok_or_else(|| Error::NotFound(format!("vault {vault_id}")))?;
        let new_version = v.row.key_version + 1;
        let new_key = SymKey::generate();
        let admin_key = self.org()?.admin_key.clone().ok_or(Error::Invalid("administrator key required".into()))?;

        let mut grants = Vec::new();
        for uid in &member_ids {
            let x = if uid == &ks.user_id { unb64_array(&ks.public_keys().x25519)? } else { self.verified_x25519(uid)? };
            grants.push(KeyGrant::create(&new_key, &vault_id, new_version, uid, &x, &ks.user_id, &ks.sign_sk)?);
        }
        let mut items = Vec::new();
        for c in self.items.values().filter(|c| c.row.vault_id == vault_id) {
            let old_key = v.keys.get(&c.row.key_version).ok_or(Error::Locked)?;
            let r = item::rewrap_item_key(&c.row.encrypted(), old_key, &new_key, new_version)?;
            items.push(json!({
                "id": r.id, "version": r.version, "key_version": r.key_version, "wrapped_key": r.wrapped_key,
                "share_key": r.share_key,
            }));
        }
        let req = json!({
            "key_version": new_version,
            "name_enc": b64(&envelope::seal(&new_key, v.name.as_bytes(), &vault_meta_aad(&vault_id, new_version))),
            "admin_wrapped_key": b64(&envelope::seal(&admin_key, new_key.as_bytes(), &vault_admin_aad(&vault_id, new_version))),
            "grants": grants,
            "items": items,
        });
        if let Some(v) = self.vaults.get_mut(&vault_id) {
            v.keys.insert(new_version, new_key);
        }
        Ok(req)
    }

    /// Admin approves a pending member: issue a certificate (after the admin has
    /// compared fingerprints out of band) and grant the directory (+admin) key.
    fn approve_member(&self, a: &Value) -> Result<Value> {
        let ks = self.ks()?;
        let org = self.org()?;
        let sign_sk = org.sign_sk.as_ref().ok_or(Error::Invalid("organization signing key unavailable".into()))?;
        let user_id: String = arg(a, "user_id")?;
        let email: String = arg(a, "email")?;
        let public_keys: PublicKeys = arg(a, "public_keys")?;
        let make_admin = opt_arg::<bool>(a, "admin")?.unwrap_or(false);
        let cert = MembershipCert::issue(
            &org.id,
            &user_id,
            &email,
            &public_keys.x25519,
            &public_keys.ed25519,
            arg(a, "now")?,
            &ks.user_id,
            sign_sk,
        );
        let x: [u8; 32] = unb64_array(&public_keys.x25519)?;
        let mut grants = Vec::new();
        if let Some(dir) = &org.dir_key {
            grants.push(KeyGrant::create(dir, &org_dir_keyring(&org.id), 1, &user_id, &x, &ks.user_id, &ks.sign_sk)?);
        }
        if make_admin {
            let ak = org.admin_key.as_ref().ok_or(Error::Locked)?;
            grants.push(KeyGrant::create(ak, &org_admin_keyring(&org.id), 1, &user_id, &x, &ks.user_id, &ks.sign_sk)?);
        }
        Ok(json!({ "cert": cert, "grants": grants, "fingerprint": sign::fingerprint(&unb64(&public_keys.ed25519)?) }))
    }

    fn verify_member(&self, a: &Value) -> Result<Value> {
        let user_id: String = arg(a, "user_id")?;
        let m = self.members.iter().find(|m| m.user_id == user_id);
        Ok(json!({
            "verified": self.verified_members.contains_key(&user_id),
            "fingerprint": m.map(|m| unb64(&m.public_keys.ed25519).map(|b| sign::fingerprint(&b))).transpose()?,
        }))
    }

    // ------------------------------------------------------------------ tools

    fn totp(&self, a: &Value) -> Result<Value> {
        let now: u64 = arg(a, "now")?;
        let cfg = if let Some(id) = opt_arg::<String>(a, "item_id")? {
            let c = self.cached(&id)?;
            match &c.item.data {
                ItemData::Login { totp: Some(t), .. } if !t.is_empty() => TotpConfig::parse(t)?,
                ItemData::Authenticator { secret, algorithm, digits, period, issuer, account } => TotpConfig {
                    issuer: issuer.clone(),
                    account: account.clone(),
                    secret: secret.clone(),
                    algorithm: crate::totp::Algorithm::parse(algorithm)?,
                    digits: *digits,
                    period: *period,
                },
                _ => return Err(Error::NotFound("item has no TOTP".into())),
            }
        } else {
            TotpConfig::parse(&arg::<String>(a, "secret")?)?
        };
        Ok(serde_json::to_value(cfg.code_at(now)?)?)
    }

    fn security_report(&self, a: &Value) -> Result<Value> {
        self.ks()?;
        let now: i64 = arg(a, "now")?;
        let inputs: Vec<security::ReportInput> = self
            .items
            .values()
            .filter(|c| c.row.deleted_at.is_none())
            .map(|c| security::ReportInput { id: &c.row.id, item: &c.item, updated_at: c.row.updated_at })
            .collect();
        Ok(serde_json::to_value(security::report(&inputs, now))?)
    }

    fn known_domains(&self) -> Vec<String> {
        let mut d: Vec<String> = self
            .items
            .values()
            .filter(|c| c.row.deleted_at.is_none())
            .flat_map(|c| match &c.item.data {
                ItemData::Login { urls, .. } => urls.iter().filter_map(|u| matching::parse(&u.url)?.registrable_domain).collect(),
                _ => vec![],
            })
            .collect();
        d.sort();
        d.dedup();
        d
    }

    /// Autofill candidates for a page. `url` must come from the browser
    /// (`MessageSender.url`), never from a content script.
    fn match_url(&self, a: &Value) -> Result<Value> {
        self.ks()?;
        let url: String = arg(a, "url")?;
        let top_url: Option<String> = opt_arg(a, "top_url")?;
        let page = matching::parse(&url);
        let lookalike = matching::detect_lookalike(&url, &self.known_domains());
        let cross_origin_frame = match (&top_url, &page) {
            (Some(t), Some(p)) => matching::parse(t).map(|t| t.registrable_domain != p.registrable_domain).unwrap_or(true),
            _ => false,
        };
        let mut matches = Vec::new();
        if lookalike.is_none() {
            for c in self.items.values().filter(|c| c.row.deleted_at.is_none()) {
                if let ItemData::Login { urls, .. } = &c.item.data {
                    let hit = urls.iter().find(|u| matching::url_matches(u, &url));
                    if let Some(entry) = hit {
                        let frame_ok = !cross_origin_frame
                            || entry.allowed_frames.iter().any(|f| matching::parse(f).map(|f| Some(&f.host) == page.as_ref().map(|p| &p.host)).unwrap_or(false));
                        if frame_ok {
                            let mut s = self.summary(c);
                            s["insecure"] = json!(matching::is_insecure_downgrade(entry, &url));
                            matches.push(s);
                        }
                    }
                }
            }
        }
        Ok(json!({
            "matches": matches,
            "lookalike": lookalike,
            "insecure_page": page.as_ref().map(|p| p.scheme == "http").unwrap_or(false),
            "cross_origin_frame": cross_origin_frame,
        }))
    }

    /// Returns credentials for exactly one item, re-checking that it matches `url`.
    fn fill_data(&self, a: &Value) -> Result<Value> {
        let c = self.cached(&arg::<String>(a, "item_id")?)?;
        let url: String = arg(a, "url")?;
        let now: u64 = arg(a, "now")?;
        let allow_insecure = opt_arg::<bool>(a, "allow_insecure")?.unwrap_or(false);
        if matching::detect_lookalike(&url, &self.known_domains()).is_some() {
            return Err(Error::Invalid("refusing to fill on a look-alike domain".into()));
        }
        let ItemData::Login { username, password, urls, totp } = &c.item.data else {
            return Err(Error::Invalid("not a login".into()));
        };
        let entry = urls
            .iter()
            .find(|u| matching::url_matches(u, &url))
            .ok_or_else(|| Error::Invalid("item does not match this site".into()))?;
        if matching::is_insecure_downgrade(entry, &url) && !allow_insecure {
            return Err(Error::Invalid("page is not HTTPS".into()));
        }
        let code = match totp.as_deref().filter(|t| !t.is_empty()) {
            Some(t) => Some(TotpConfig::parse(t)?.code_at(now)?.code),
            None => None,
        };
        Ok(json!({ "username": username, "password": password, "totp": code }))
    }

    fn export_entries(&self, a: &Value) -> Result<Vec<ExportEntry>> {
        self.ks()?;
        let vault_ids: Option<Vec<String>> = opt_arg(a, "vault_ids")?;
        let mut out: Vec<ExportEntry> = self
            .items
            .values()
            .filter(|c| c.row.deleted_at.is_none())
            .filter(|c| vault_ids.as_ref().is_none_or(|v| v.contains(&c.row.vault_id)))
            .map(|c| {
                let v = self.vaults.get(&c.row.vault_id);
                let client = v.and_then(|v| v.row.client_id.as_ref()).and_then(|id| self.clients.get(id));
                let location = match (client, v) {
                    (Some(cl), Some(v)) => format!("{cl} / {}", v.name),
                    (None, Some(v)) => v.name.clone(),
                    _ if c.incoming.is_some() => "Shared with me".into(),
                    _ => String::new(),
                };
                ExportEntry { location, item: c.item.clone() }
            })
            .collect();
        out.sort_by(|a, b| (&a.location, &a.item.title).cmp(&(&b.location, &b.item.title)));
        Ok(out)
    }
}

/// The body of PUT /items for an encrypted item.
fn write_req(enc: &EncryptedItem, expected_version: Option<u64>) -> Value {
    json!({
        "id": enc.id,
        "vault_id": enc.vault_id,
        "version": enc.version,
        "key_version": enc.key_version,
        "wrapped_key": enc.wrapped_key,
        "payload": enc.payload,
        "share_key": enc.share_key,
        "share_key_version": enc.share_key_version,
        "expected_version": expected_version,
    })
}

fn validate_item(item: &Item) -> Result<()> {
    if item.title.trim().is_empty() {
        return Err(Error::Invalid("title is required".into()));
    }
    if item.title.len() > 512 || item.notes.len() > 100_000 || item.custom_fields.len() > 100 {
        return Err(Error::Invalid("item too large".into()));
    }
    match &item.data {
        ItemData::Authenticator { secret, algorithm, digits, period, .. } => {
            TotpConfig { issuer: String::new(), account: String::new(), secret: secret.clone(), algorithm: crate::totp::Algorithm::parse(algorithm)?, digits: *digits, period: *period }.validate()?;
        }
        ItemData::Login { totp: Some(t), .. } if !t.is_empty() => {
            TotpConfig::parse(t)?;
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;

    const PW: &str = "Correct-Horse-Battery-9";

    /// Run signup through the engine (founding user creates the org).
    fn signup(e: &mut Engine, user_id: &str, email: &str, org: Option<&str>) -> (Value, Value) {
        signup_with(e, user_id, email, org, None)
    }

    /// `secret_key`: sign up the way accounts did before the Secret Key was retired.
    fn signup_with(e: &mut Engine, user_id: &str, email: &str, org: Option<&str>, secret_key: Option<&str>) -> (Value, Value) {
        let params = e.call("new_account_params", json!({})).unwrap();
        e.call("derive", json!({"password": PW, "secret_key": secret_key, "salt": params["salt"], "kdf": params["kdf"]})).unwrap();
        let out = e
            .call(
                "create_account",
                json!({"user_id": user_id, "email": email, "salt": params["salt"], "kdf": params["kdf"], "create_org_id": org, "now": NOW}),
            )
            .unwrap();
        (out["keyset"].clone(), out["org_bootstrap"].clone())
    }

    fn login_item(title: &str, url: &str, pw: &str) -> Value {
        json!({"title": title, "data": {"type": "login", "username": "me", "password": pw, "urls": [{"url": url}]}})
    }

    fn row_from_req(req: &Value, user: &str) -> Value {
        let mut r = req.clone();
        r["created_at"] = json!(NOW);
        r["updated_at"] = json!(NOW);
        r["created_by"] = json!(user);
        r["updated_by"] = json!(user);
        r
    }

    #[test]
    fn recovery_code_replaces_password() {
        let mut e = Engine::new();
        let (keyset, _) = signup(&mut e, "u1", "a@arevei.com", None);
        let req = e.call("encrypt_item", json!({"vault_id": "u1", "item": login_item("GitHub", "https://github.com", "pw1"), "now": NOW})).unwrap();
        let rc = e.call("create_recovery_code", json!({})).unwrap();
        let code = rc["recovery_code"].as_str().unwrap().to_string();
        assert_eq!(e.call("recovery_auth", json!({"recovery_code": code})).unwrap()["auth"], rc["auth"]);
        assert!(matches!(Engine::new().call("create_recovery_code", json!({})), Err(Error::Locked)));

        // A new browser: no master password, only the recovery code.
        let mut e2 = Engine::new();
        let p2 = e2.call("new_account_params", json!({})).unwrap();
        e2.call("derive", json!({"password": "A-Brand-New-Passphrase-7", "salt": p2["salt"], "kdf": p2["kdf"]})).unwrap();
        let wrong = e2.call("create_recovery_code", json!({}));
        assert!(wrong.is_err());
        let other = RecoveryKey::generate().format();
        let args = |c: &str| json!({"recovery_code": c, "keyset": keyset, "wrapped_ask": rc["wrapped_ask"], "salt": p2["salt"], "kdf": p2["kdf"]});
        assert!(matches!(e2.call("recover", args(&other)), Err(Error::Decrypt)));
        let out = e2.call("recover", args(&code)).unwrap();
        assert_eq!(out["user_id"], "u1");
        // Same identity keys, new wrapping.
        assert_eq!(out["keyset"]["public_keys"], keyset["public_keys"]);
        assert_ne!(out["keyset"]["wrapped_ask"], keyset["wrapped_ask"]);
        e2.call("sync_apply", json!({"items": [row_from_req(&req, "u1")]})).unwrap();
        assert_eq!(e2.call("get_item", json!({"id": req["id"]})).unwrap()["item"]["data"]["password"], "pw1");

        // The new secrets unlock the new keyset; the old ones no longer do.
        let mut e3 = Engine::new();
        e3.call("derive", json!({"password": "A-Brand-New-Passphrase-7", "salt": p2["salt"], "kdf": p2["kdf"]})).unwrap();
        e3.call("unlock", json!({"keyset": out["keyset"]})).unwrap();
        let mut e4 = Engine::new();
        e4.call("derive", json!({"password": PW, "salt": p2["salt"], "kdf": p2["kdf"]})).unwrap();
        assert!(e4.call("unlock", json!({"keyset": out["keyset"]})).is_err());
    }

    #[test]
    fn signup_lock_unlock_and_personal_items() {
        let mut e = Engine::new();
        let (keyset, _) = signup(&mut e, "u1", "a@arevei.com", None);
        assert_eq!(keyset["version"], 2);
        let req = e.call("encrypt_item", json!({"vault_id": "u1", "item": login_item("GitHub", "https://github.com", "pw1"), "now": NOW})).unwrap();
        assert!(req["expected_version"].is_null());
        e.call("sync_apply", json!({"items": [row_from_req(&req, "u1")]})).unwrap();
        assert_eq!(e.call("list_items", json!({"query": "git"})).unwrap().as_array().unwrap().len(), 1);

        e.call("lock", json!({})).unwrap();
        assert!(matches!(e.call("list_items", json!({})), Err(Error::Locked)));

        // Unlock in a "second browser" with the same secrets.
        let mut e2 = Engine::new();
        e2.call("derive", json!({"password": PW, "salt": keyset["salt"], "kdf": keyset["kdf"]})).unwrap();
        e2.call("unlock", json!({"keyset": keyset})).unwrap();
        e2.call("sync_apply", json!({"items": [row_from_req(&req, "u1")]})).unwrap();
        let id = req["id"].as_str().unwrap();
        let got = e2.call("get_item", json!({"id": id})).unwrap();
        assert_eq!(got["item"]["data"]["password"], "pw1");

        // Wrong password fails.
        let mut e3 = Engine::new();
        e3.call("derive", json!({"password": "wrong", "salt": keyset["salt"], "kdf": keyset["kdf"]})).unwrap();
        assert!(e3.call("unlock", json!({"keyset": keyset})).is_err());
    }

    /// An account from before the Secret Key was retired: it still opens with both secrets,
    /// and is then re-wrapped so the master password alone opens it.
    #[test]
    fn legacy_secret_key_account_upgrades() {
        let sk = SecretKey::generate().format();
        let mut e = Engine::new();
        let (keyset, _) = signup_with(&mut e, "u1", "a@arevei.com", None, Some(&sk));
        assert_eq!(keyset["version"], 1);
        assert_eq!(e.call("validate_secret_key", json!({"secret_key": sk})).unwrap()["valid"], true);
        let req = e.call("encrypt_item", json!({"vault_id": "u1", "item": login_item("GitHub", "https://github.com", "pw1"), "now": NOW})).unwrap();

        // The password alone does not open a version 1 keyset, and a wrong Secret Key does not either.
        let mut locked = Engine::new();
        locked.call("derive", json!({"password": PW, "salt": keyset["salt"], "kdf": keyset["kdf"]})).unwrap();
        assert!(locked.call("unlock", json!({"keyset": keyset})).is_err());
        locked.call("derive", json!({"password": PW, "secret_key": SecretKey::generate().format(), "salt": keyset["salt"], "kdf": keyset["kdf"]})).unwrap();
        assert!(locked.call("unlock", json!({"keyset": keyset})).is_err());
        assert!(locked.call("derive", json!({"password": PW, "secret_key": "AV1-nonsense", "salt": keyset["salt"], "kdf": keyset["kdf"]})).is_err());

        // Sign in the old way one last time, then re-wrap under the password alone.
        let mut e2 = Engine::new();
        e2.call("derive", json!({"password": PW, "secret_key": sk, "salt": keyset["salt"], "kdf": keyset["kdf"]})).unwrap();
        e2.call("unlock", json!({"keyset": keyset})).unwrap();
        let p = e2.call("new_account_params", json!({})).unwrap();
        e2.call("derive", json!({"password": PW, "salt": p["salt"], "kdf": p["kdf"]})).unwrap();
        let upgraded = e2.call("rekey", json!({"salt": p["salt"], "kdf": p["kdf"]})).unwrap()["keyset"].clone();
        assert_eq!(upgraded["version"], 2);
        assert_eq!(upgraded["public_keys"], keyset["public_keys"]);

        let mut e3 = Engine::new();
        e3.call("derive", json!({"password": PW, "salt": upgraded["salt"], "kdf": upgraded["kdf"]})).unwrap();
        e3.call("unlock", json!({"keyset": upgraded})).unwrap();
        e3.call("sync_apply", json!({"items": [row_from_req(&req, "u1")]})).unwrap();
        assert_eq!(e3.call("get_item", json!({"id": req["id"]})).unwrap()["item"]["data"]["password"], "pw1");
        // The Secret Key no longer has any part in it.
        let mut e4 = Engine::new();
        e4.call("derive", json!({"password": PW, "secret_key": sk, "salt": upgraded["salt"], "kdf": upgraded["kdf"]})).unwrap();
        assert!(e4.call("unlock", json!({"keyset": upgraded})).is_err());
    }

    /// Alice shares one personal item with Bob, who has his own account in another
    /// organization: view, edit, then access taken away.
    #[test]
    fn item_sharing_across_accounts() {
        let mut alice = Engine::new();
        signup(&mut alice, "alice", "alice@a.com", Some("org-a"));
        let mut bob = Engine::new();
        signup(&mut bob, "bob", "bob@b.com", Some("org-b"));
        let alice_pk = alice.call("my_fingerprint", json!({})).unwrap()["public_keys"].clone();
        let bob_pk = bob.call("my_fingerprint", json!({})).unwrap()["public_keys"].clone();

        let v1 = alice.call("encrypt_item", json!({"vault_id": "alice", "item": login_item("Netflix", "https://netflix.com", "pw1"), "now": NOW})).unwrap();
        let other = alice.call("encrypt_item", json!({"vault_id": "alice", "item": login_item("Bank", "https://bank.com", "private"), "now": NOW})).unwrap();
        alice.call("sync_apply", json!({"items": [row_from_req(&v1, "alice"), row_from_req(&other, "alice")]})).unwrap();
        let id = v1["id"].as_str().unwrap().to_string();
        assert_eq!(alice.call("get_item", json!({"id": id})).unwrap()["can_share"], true);
        assert!(alice.call("grant_item_share", json!({"item_id": id, "user_id": "bob", "public_keys": bob_pk})).is_err());

        // First share: the item gets a share key (a new version, same content).
        let v2 = alice.call("share_item_prepare", json!({"item_id": id})).unwrap()["item"].clone();
        assert_eq!(v2["version"], 2);
        assert_eq!(v2["share_key_version"], 1);
        assert!(v2["share_key"].is_string());
        alice.call("sync_apply", json!({"items": [row_from_req(&v2, "alice")]})).unwrap();
        assert!(alice.call("share_item_prepare", json!({"item_id": id})).unwrap()["item"].is_null());
        assert_eq!(alice.call("get_item", json!({"id": id})).unwrap()["item"]["data"]["password"], "pw1");

        // The server lists the share without a key yet; Alice's client completes it.
        let share = |key_version: u32, role: &str| json!({
            "id": "s1", "item_id": id, "recipient_email": "bob@b.com", "recipient_id": "bob", "role": role,
            "shared_by": "alice@a.com", "created_at": NOW, "key_version": key_version, "public_keys": bob_pk,
        });
        alice.call("sync_apply", json!({"item_shares": [share(0, "viewer")]})).unwrap();
        let pending = alice.call("pending_item_shares", json!({})).unwrap();
        assert_eq!(pending.as_array().unwrap().len(), 1);
        let grant = alice.call("grant_item_share", json!({"item_id": id, "user_id": "bob", "public_keys": bob_pk})).unwrap();
        assert_eq!(grant["keyring_id"], format!("item:{id}"));
        alice.call("sync_apply", json!({"item_shares": [share(1, "viewer")]})).unwrap();
        assert!(alice.call("pending_item_shares", json!({})).unwrap().as_array().unwrap().is_empty());
        let mine = alice.call("list_items", json!({"shared": "out"})).unwrap();
        assert_eq!(mine.as_array().unwrap().len(), 1);
        assert_eq!(mine[0]["share_count"], 1);
        assert_eq!(alice.call("get_item", json!({"id": id})).unwrap()["shares"][0]["recipient_email"], "bob@b.com");

        // Bob sees exactly that item, read-only.
        let incoming = |row: &Value, grant: &Value, role: &str| json!({
            "share_id": "s1", "role": role, "shared_by": "alice@a.com", "shared_at": NOW,
            "grant": grant, "grantor_public_keys": alice_pk, "item": row,
        });
        let r = bob.call("sync_apply", json!({"shared_items": [incoming(&row_from_req(&v2, "alice"), &grant, "viewer")]})).unwrap();
        assert!(r["warnings"].as_array().unwrap().is_empty(), "{r}");
        let list = bob.call("list_items", json!({"shared": "in"})).unwrap();
        assert_eq!(list.as_array().unwrap().len(), 1);
        assert_eq!(list[0]["shared_by"], "alice@a.com");
        assert_eq!(bob.call("list_items", json!({})).unwrap().as_array().unwrap().len(), 1);
        let got = bob.call("get_item", json!({"id": id})).unwrap();
        assert_eq!(got["item"]["data"]["password"], "pw1");
        assert_eq!(got["role"], "read_only");
        assert_eq!(got["can_share"], false);
        assert_eq!(got["shared_in"]["shared_by"], "alice@a.com");
        assert!(bob.call("encrypt_item", json!({"vault_id": "alice", "item_id": id, "item": login_item("Netflix", "https://netflix.com", "x"), "now": NOW})).is_err());
        assert!(bob.call("move_item", json!({"id": id, "to_vault_id": "bob"})).is_err());
        assert!(bob.call("grant_item_share", json!({"item_id": id, "user_id": "carol", "public_keys": bob_pk})).is_err());
        // Autofill offers it like any other login.
        assert_eq!(bob.call("match_url", json!({"url": "https://www.netflix.com/login"})).unwrap()["matches"].as_array().unwrap().len(), 1);

        // A grant signed by someone else, or for another item, opens nothing.
        let mut forged = grant.clone();
        forged["grantor_id"] = json!("mallory");
        let mut fresh = Engine::new();
        signup(&mut fresh, "bob", "bob@b.com", None);
        let r = fresh.call("sync_apply", json!({"shared_items": [incoming(&row_from_req(&v2, "alice"), &forged, "viewer")]})).unwrap();
        assert!(r.to_string().contains("could not be decrypted"), "{r}");

        // As an editor Bob writes version 3 without ever holding Alice's vault key.
        bob.call("sync_apply", json!({"shared_items": [incoming(&row_from_req(&v2, "alice"), &grant, "editor")]})).unwrap();
        assert_eq!(bob.call("get_item", json!({"id": id})).unwrap()["role"], "member");
        let v3 = bob.call("encrypt_item", json!({"vault_id": "alice", "item_id": id, "item": login_item("Netflix", "https://netflix.com", "pw2"), "now": NOW})).unwrap();
        assert_eq!(v3["version"], 3);
        assert_eq!(v3["share_id"], "s1");
        assert_eq!(v3["share_key"], v2["share_key"]);
        // The row the server returns updates Bob's copy, and Alice reads his change.
        bob.call("sync_apply", json!({"items": [row_from_req(&v3, "bob")]})).unwrap();
        assert_eq!(bob.call("get_item", json!({"id": id})).unwrap()["item"]["data"]["password"], "pw2");
        alice.call("sync_apply", json!({"items": [row_from_req(&v3, "bob")]})).unwrap();
        let got = alice.call("get_item", json!({"id": id})).unwrap();
        assert_eq!(got["item"]["data"]["password"], "pw2");
        assert_eq!(got["item"]["password_history"][0]["value"], "pw1");

        // Alice edits: same share key, Bob follows.
        let v4 = alice.call("encrypt_item", json!({"vault_id": "alice", "item_id": id, "item": login_item("Netflix", "https://netflix.com", "pw3"), "now": NOW})).unwrap();
        assert_eq!(v4["share_key_version"], 1);
        assert!(v4["share_id"].is_null());
        alice.call("sync_apply", json!({"items": [row_from_req(&v4, "alice")]})).unwrap();
        bob.call("sync_apply", json!({"shared_items": [incoming(&row_from_req(&v4, "alice"), &grant, "editor")]})).unwrap();
        assert_eq!(bob.call("get_item", json!({"id": id})).unwrap()["item"]["data"]["password"], "pw3");

        // Access taken away: the share key is replaced, and the list Bob gets is empty.
        let v5 = alice.call("rotate_item_share", json!({"item_id": id, "recipients": []})).unwrap();
        assert_eq!(v5["share_key_version"], 2);
        assert!(v5["share_grants"].as_array().unwrap().is_empty());
        alice.call("sync_apply", json!({"items": [row_from_req(&v5, "alice")], "item_shares": []})).unwrap();
        assert_eq!(alice.call("get_item", json!({"id": id})).unwrap()["item"]["data"]["password"], "pw3");
        assert!(alice.call("list_items", json!({"shared": "out"})).unwrap().as_array().unwrap().is_empty());
        // Even if the server kept sending the row, the old key no longer opens it.
        let r = bob.call("sync_apply", json!({"shared_items": [incoming(&row_from_req(&v5, "alice"), &grant, "editor")]})).unwrap();
        assert!(r.to_string().contains("could not be decrypted"), "{r}");
        assert!(bob.call("get_item", json!({"id": id})).is_err());
        bob.call("sync_apply", json!({"shared_items": []})).unwrap();
        assert!(bob.call("list_items", json!({})).unwrap().as_array().unwrap().is_empty());

        // Rotation hands the new key to whoever stays.
        let v6 = alice.call("rotate_item_share", json!({"item_id": id, "recipients": [{"share_id": "s1", "user_id": "bob", "public_keys": bob_pk}]})).unwrap();
        assert_eq!(v6["share_key_version"], 3);
        let regrant = v6["share_grants"][0]["grant"].clone();
        bob.call("sync_apply", json!({"shared_items": [incoming(&row_from_req(&v6, "alice"), &regrant, "viewer")]})).unwrap();
        assert_eq!(bob.call("get_item", json!({"id": id})).unwrap()["item"]["data"]["password"], "pw3");
    }

    #[test]
    fn update_history_and_rollback_detection() {
        let mut e = Engine::new();
        signup(&mut e, "u1", "a@arevei.com", None);
        let v1 = e.call("encrypt_item", json!({"vault_id": "u1", "item": login_item("X", "https://x.com", "old"), "now": NOW})).unwrap();
        e.call("sync_apply", json!({"items": [row_from_req(&v1, "u1")]})).unwrap();
        let id = v1["id"].as_str().unwrap();
        let v2 = e.call("encrypt_item", json!({"vault_id": "u1", "item_id": id, "item": login_item("X", "https://x.com", "new"), "now": NOW})).unwrap();
        assert_eq!(v2["version"], 2);
        assert_eq!(v2["expected_version"], 1);
        e.call("sync_apply", json!({"items": [row_from_req(&v2, "u1")]})).unwrap();
        let got = e.call("get_item", json!({"id": id})).unwrap();
        assert_eq!(got["item"]["password_history"][0]["value"], "old");

        let res = e.call("sync_apply", json!({"items": [row_from_req(&v1, "u1")]})).unwrap();
        assert!(res["warnings"][0].as_str().unwrap().contains("rollback"));
        assert_eq!(e.call("get_item", json!({"id": id})).unwrap()["version"], 2);
    }

    #[test]
    fn autofill_matching_and_phishing() {
        let mut e = Engine::new();
        signup(&mut e, "u1", "a@arevei.com", None);
        let req = e
            .call("encrypt_item", json!({"vault_id": "u1", "item": {"title": "Arevei", "data": {"type": "login", "username": "me", "password": "pw", "urls": [{"url": "https://arevei.com"}], "totp": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}}, "now": NOW}))
            .unwrap();
        e.call("sync_apply", json!({"items": [row_from_req(&req, "u1")]})).unwrap();
        let id = req["id"].as_str().unwrap();

        let m = e.call("match_url", json!({"url": "https://login.arevei.com/x"})).unwrap();
        assert_eq!(m["matches"].as_array().unwrap().len(), 1);
        let f = e.call("fill_data", json!({"item_id": id, "url": "https://login.arevei.com/x", "now": 59})).unwrap();
        assert_eq!(f["password"], "pw");
        assert_eq!(f["totp"], "287082");

        let look = e.call("match_url", json!({"url": "https://\u{0430}revei.com"})).unwrap();
        assert!(look["matches"].as_array().unwrap().is_empty());
        assert!(!look["lookalike"].is_null());
        assert!(e.call("fill_data", json!({"item_id": id, "url": "https://\u{0430}revei.com", "now": 1})).is_err());
        assert!(e.call("fill_data", json!({"item_id": id, "url": "https://evil.com", "now": 1})).is_err());
        assert!(e.call("fill_data", json!({"item_id": id, "url": "http://arevei.com", "now": 1})).is_err());

        // Cross-origin iframe on the right top site gets nothing.
        let frame = e.call("match_url", json!({"url": "https://arevei.com/login", "top_url": "https://other.com"})).unwrap();
        assert!(frame["matches"].as_array().unwrap().is_empty());
    }

    /// Two users: owner creates org + project, approves a member, shares, then revokes and rotates.
    #[test]
    fn org_sharing_and_rotation() {
        let mut owner = Engine::new();
        let (_, boot) = signup(&mut owner, "owner", "owner@arevei.com", Some("org1"));
        let org = json!({"id": "org1", "org_sign_pk": boot["org_sign_pk"], "org_secrets": boot["org_secrets"]});
        let owner_pk = owner.call("my_fingerprint", json!({})).unwrap()["public_keys"].clone();
        let mut members = vec![json!({"user_id": "owner", "email": "owner@arevei.com", "role": "owner", "status": "active", "public_keys": owner_pk, "cert": boot["cert"]})];
        let mut owner_grants: Vec<Value> = boot["grants"].as_array().unwrap().clone();

        // Client + project.
        let client = owner.call("create_client", json!({"name": "Acme Corp"})).unwrap();
        let vault = owner.call("create_vault", json!({"name": "Website", "client_id": client["id"]})).unwrap();
        owner_grants.extend(vault["grants"].as_array().unwrap().clone());
        let vault_id = vault["id"].as_str().unwrap().to_string();
        let item_req = owner.call("encrypt_item", json!({"vault_id": vault_id, "item": login_item("WP admin", "https://acme.com/wp-admin", "s3cret"), "now": NOW})).unwrap();
        let item_row = row_from_req(&item_req, "owner");
        let vault_row = json!({"id": vault_id, "kind": "project", "client_id": client["id"], "name_enc": vault["name_enc"], "key_version": 1, "admin_wrapped_key": vault["admin_wrapped_key"], "role": "manager"});
        let res = owner
            .call("sync_apply", json!({"org": org, "members": members, "vaults": [vault_row], "clients": [{"id": client["id"], "name_enc": client["name_enc"]}], "grants": owner_grants, "items": [item_row]}))
            .unwrap();
        assert!(res["warnings"].as_array().unwrap().is_empty(), "{res}");
        let lv = owner.call("list_vaults", json!({})).unwrap();
        assert!(lv["vaults"].as_array().unwrap().iter().any(|v| v["name"] == "Website" && v["client_name"] == "Acme Corp"));

        // New member signs up (no org), owner approves.
        let mut bob = Engine::new();
        signup(&mut bob, "bob", "bob@arevei.com", None);
        let bob_pk = bob.call("my_fingerprint", json!({})).unwrap()["public_keys"].clone();
        let approval = owner.call("approve_member", json!({"user_id": "bob", "email": "bob@arevei.com", "public_keys": bob_pk, "now": NOW})).unwrap();
        members.push(json!({"user_id": "bob", "email": "bob@arevei.com", "role": "member", "status": "active", "public_keys": bob_pk, "cert": approval["cert"]}));
        let vault_row = json!({"id": vault_id, "kind": "project", "client_id": client["id"], "name_enc": vault["name_enc"], "key_version": 1, "admin_wrapped_key": vault["admin_wrapped_key"], "role": "manager"});
        owner.call("sync_apply", json!({"org": org, "members": members, "vaults": [vault_row], "clients": [{"id": client["id"], "name_enc": client["name_enc"]}], "grants": owner_grants})).unwrap();
        let bob_grant = owner.call("grant_vault", json!({"vault_id": vault_id, "user_id": "bob"})).unwrap();

        // Bob syncs: sees the client name, project name, and item.
        let mut bob_grants: Vec<Value> = approval["grants"].as_array().unwrap().clone();
        bob_grants.push(bob_grant);
        let bob_vault = json!({"id": vault_id, "kind": "project", "client_id": client["id"], "name_enc": vault["name_enc"], "key_version": 1, "role": "member"});
        let org_member_view = json!({"id": "org1", "org_sign_pk": boot["org_sign_pk"], "org_secrets": null});
        let r = bob
            .call("sync_apply", json!({"org": org_member_view, "members": members, "vaults": [bob_vault], "clients": [{"id": client["id"], "name_enc": client["name_enc"]}], "grants": bob_grants, "items": [row_from_req(&item_req, "owner")], "pinned_org_pk": boot["org_sign_pk"]}))
            .unwrap();
        assert!(r["warnings"].as_array().unwrap().is_empty(), "{r}");
        let items = bob.call("list_items", json!({"query": "acme"})).unwrap();
        assert_eq!(items.as_array().unwrap().len(), 1);
        // Bob cannot create projects (not admin).
        assert!(bob.call("create_vault", json!({"name": "x"})).is_err());

        // Pinned org key mismatch is a hard error (server swapped the org key).
        let (_, evil_pk) = sign::generate_signing_key();
        let swapped = json!({"id": "org1", "org_sign_pk": b64(&evil_pk)});
        assert!(bob.call("sync_apply", json!({"org": swapped, "pinned_org_pk": boot["org_sign_pk"]})).is_err());

        // A server-forged grant (signed by an uncertified key) is ignored.
        let (forger_sk, _) = sign::generate_signing_key();
        let bob_x: [u8; 32] = unb64_array(bob_pk["x25519"].as_str().unwrap()).unwrap();
        let fake = KeyGrant::create(&SymKey::generate(), "fake-vault", 1, "bob", &bob_x, "mallory", &forger_sk).unwrap();
        let r = bob.call("sync_apply", json!({"org": org_member_view, "members": members, "grants": [fake]})).unwrap();
        assert!(r["warnings"][0].as_str().unwrap().contains("unverified"));

        // Revoke Bob: owner rotates the vault with only themselves as member.
        let rot = owner.call("rotate_vault", json!({"vault_id": vault_id, "member_ids": ["owner"]})).unwrap();
        assert_eq!(rot["key_version"], 2);
        assert_eq!(rot["items"].as_array().unwrap().len(), 1);
        assert_eq!(rot["grants"].as_array().unwrap().len(), 1);
        // Bob's old key cannot open the re-wrapped item.
        let mut rotated_row = row_from_req(&item_req, "owner");
        rotated_row["key_version"] = rot["items"][0]["key_version"].clone();
        rotated_row["wrapped_key"] = rot["items"][0]["wrapped_key"].clone();
        let bob_vault_v2 = json!({"id": vault_id, "kind": "project", "client_id": client["id"], "name_enc": rot["name_enc"], "key_version": 2, "role": "member"});
        let r = bob
            .call("sync_apply", json!({"org": org_member_view, "members": members, "vaults": [bob_vault_v2], "grants": bob_grants, "items": [rotated_row.clone()]}))
            .unwrap();
        assert!(r.to_string().contains("could not be decrypted") || r.to_string().contains("no key"));
        // Owner (admin) still reads it via the new admin-wrapped key.
        let owner_vault_v2 = json!({"id": vault_id, "kind": "project", "client_id": client["id"], "name_enc": rot["name_enc"], "key_version": 2, "admin_wrapped_key": rot["admin_wrapped_key"], "role": "manager"});
        let mut og = owner_grants.clone();
        og.extend(rot["grants"].as_array().unwrap().clone());
        let r = owner.call("sync_apply", json!({"org": org, "members": members, "vaults": [owner_vault_v2], "clients": [{"id": client["id"], "name_enc": client["name_enc"]}], "grants": og, "items": [rotated_row]})).unwrap();
        assert!(r["warnings"].as_array().unwrap().is_empty(), "{r}");
    }

    #[test]
    fn opaque_through_engine() {
        use opaque_ke::{RegistrationRequest, RegistrationUpload, ServerRegistration, ServerSetup};
        let mut e = Engine::new();
        let params = e.call("new_account_params", json!({})).unwrap();
        e.call("derive", json!({"password": "pw-Long-Enough-1", "salt": params["salt"], "kdf": params["kdf"]})).unwrap();
        let start = e.call("opaque_register_start", json!({})).unwrap();
        let setup = ServerSetup::<opaque::Suite>::new(&mut rand::rngs::OsRng);
        let req = RegistrationRequest::deserialize(&unb64(start["message"].as_str().unwrap()).unwrap()).unwrap();
        let resp = ServerRegistration::<opaque::Suite>::start(&setup, req, b"id").unwrap();
        let fin = e.call("opaque_register_finish", json!({"response": b64(&resp.message.serialize())})).unwrap();
        let upload = RegistrationUpload::<opaque::Suite>::deserialize(&unb64(fin["upload"].as_str().unwrap()).unwrap()).unwrap();
        let _record = ServerRegistration::<opaque::Suite>::finish(upload);
    }

    #[test]
    fn tools() {
        let mut e = Engine::new();
        assert_eq!(e.call("totp", json!({"secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "now": 59})).unwrap()["code"], "287082");
        assert_eq!(e.call("generate_password", json!({})).unwrap()["value"].as_str().unwrap().len(), 20);
        assert!(e.call("strength", json!({"password": "password"})).unwrap()["score"].as_u64().unwrap() < 2);
        assert!(e.call("unknown_method", json!({})).is_err());
        assert!(matches!(e.call("security_report", json!({"now": 0})), Err(Error::Locked)));
    }
}
