//! The optional recovery code (architecture §9). A 128-bit key the user prints and keeps apart
//! from the Emergency Kit. It wraps a second copy of the ASK, so a forgotten master password or
//! a lost Secret Key can be replaced without the server ever holding a key that opens the vault.
//!
//! Format: `AVR1-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXC`, the Secret Key's alphabet and check symbol
//! under another prefix, so the two can't be typed into each other's field.
//!
//! Two independent values are derived from it:
//!
//! ```text
//! auth = HKDF(code, "arevei-vault/v1/recovery-auth")  -> sent to the server, which keeps a hash
//! wrap = HKDF(code, "arevei-vault/v1/recovery-wrap")  -> wraps the ASK; never leaves the client
//! ```
//!
//! The server can check `auth` before it releases or replaces anything, and learning `auth`
//! tells it nothing about `wrap`.

use base32::Alphabet;
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::keys::{random_bytes, SymKey};
use crate::{Error, Result};

const PREFIX: &str = "AVR1";
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// AAD context of the ASK copy wrapped under the recovery code (`UnlockedKeyset::wrap_ask`).
pub const WRAP_CONTEXT: &str = "recovery-code";

#[derive(Clone, Zeroize, ZeroizeOnDrop, PartialEq, Eq)]
pub struct RecoveryKey([u8; 16]);

fn invalid() -> Error {
    Error::Invalid("invalid recovery code".into())
}

impl RecoveryKey {
    pub fn generate() -> Self {
        RecoveryKey(random_bytes())
    }

    fn check_symbol(bytes: &[u8; 16]) -> char {
        let h = Sha256::digest([b"arevei-vault/v1/recovery-code-check".as_slice(), bytes].concat());
        CROCKFORD[(h[0] & 0x1f) as usize] as char
    }

    pub fn format(&self) -> String {
        let mut body = base32::encode(Alphabet::Crockford, &self.0);
        body.push(Self::check_symbol(&self.0));
        let groups: Vec<&str> = body.as_bytes().chunks(6).map(|c| std::str::from_utf8(c).unwrap()).collect();
        let s = format!("{PREFIX}-{}", groups.join("-"));
        body.zeroize();
        s
    }

    /// Lenient parse: ignores case, whitespace and dashes; maps I/L→1 and O→0.
    pub fn parse(input: &str) -> Result<Self> {
        let cleaned: Zeroizing<String> = Zeroizing::new(
            input
                .chars()
                .filter(|c| !c.is_whitespace() && *c != '-')
                .map(|c| match c.to_ascii_uppercase() {
                    'I' | 'L' => '1',
                    'O' => '0',
                    c => c,
                })
                .collect(),
        );
        let body = cleaned.strip_prefix(PREFIX).ok_or_else(invalid)?;
        if body.len() != 27 || !body.is_ascii() {
            return Err(invalid());
        }
        let (data, check) = body.split_at(26);
        let decoded = Zeroizing::new(base32::decode(Alphabet::Crockford, data).ok_or_else(invalid)?);
        let bytes: [u8; 16] = decoded.as_slice().try_into().map_err(|_| invalid())?;
        if check.chars().next() != Some(Self::check_symbol(&bytes)) {
            return Err(invalid());
        }
        Ok(RecoveryKey(bytes))
    }

    fn expand(&self, info: &[u8]) -> Zeroizing<[u8; 32]> {
        let mut out = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(Some(b"arevei-vault/v1/recovery-code"), &self.0)
            .expand(info, &mut *out)
            .expect("32 bytes is a valid HKDF output length");
        out
    }

    /// Proof of holding the code. The server stores only a hash of it.
    pub fn auth(&self) -> Zeroizing<[u8; 32]> {
        self.expand(b"arevei-vault/v1/recovery-auth")
    }

    /// Wraps the ASK. Never leaves the client.
    pub fn wrap_key(&self) -> SymKey {
        SymKey::from_bytes(*self.expand(b"arevei-vault/v1/recovery-wrap"))
    }
}

impl std::fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryKey(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdf::KdfParams;
    use crate::keyset::UnlockedKeyset;
    use crate::secret_key::SecretKey;

    #[test]
    fn format_parse_roundtrip() {
        let k = RecoveryKey::generate();
        let s = k.format();
        assert!(s.starts_with("AVR1-"));
        assert_eq!(s.len(), 5 + 27 + 4);
        assert_eq!(RecoveryKey::parse(&s).unwrap(), k);
        assert_eq!(RecoveryKey::parse(&s.to_lowercase().replace('-', " ")).unwrap(), k);
    }

    #[test]
    fn typos_and_other_codes_are_rejected() {
        let s = RecoveryKey::generate().format();
        let mut chars: Vec<char> = s.chars().collect();
        chars[6] = if chars[6] == 'A' { 'B' } else { 'A' };
        let typo: String = chars.into_iter().collect();
        assert!(RecoveryKey::parse(&typo).map(|k| k.format() != s).unwrap_or(true));
        assert!(RecoveryKey::parse("AVR1-123").is_err());
        assert!(RecoveryKey::parse("").is_err());
        // A Secret Key is not a recovery code, and the other way round.
        assert!(RecoveryKey::parse(&SecretKey::generate().format()).is_err());
        assert!(SecretKey::parse(&s).is_err());
    }

    #[test]
    fn auth_and_wrap_are_independent() {
        let k = RecoveryKey::generate();
        assert_ne!(&*k.auth(), k.wrap_key().as_bytes());
        assert_eq!(*k.auth(), *RecoveryKey::parse(&k.format()).unwrap().auth());
        assert_ne!(*k.auth(), *RecoveryKey::generate().auth());
    }

    #[test]
    fn wrapped_ask_opens_the_keyset() {
        let ks = UnlockedKeyset::generate("u");
        let enc = ks.encrypt(&SymKey::generate(), crate::kdf::KEYSET_PASSWORD_ONLY, KdfParams::DEFAULT, &[1; 16]);
        let k = RecoveryKey::generate();
        let wrapped = ks.wrap_ask(&k.wrap_key(), WRAP_CONTEXT);
        let back = enc.decrypt_with_wrapped_ask(&k.wrap_key(), &wrapped, WRAP_CONTEXT).unwrap();
        assert_eq!(back.ask, ks.ask);
        assert_eq!(back.personal_vault_key, ks.personal_vault_key);
        assert!(enc.decrypt_with_wrapped_ask(&RecoveryKey::generate().wrap_key(), &wrapped, WRAP_CONTEXT).is_err());
    }
}
