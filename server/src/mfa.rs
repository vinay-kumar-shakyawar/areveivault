//! Account two-step verification: the TOTP seed, single-use backup codes, and the checks shared
//! by sign-in, account recovery and re-enrolment.

use arevei_core::encoding::Aad;
use arevei_core::envelope;
use arevei_core::totp::{self, Algorithm, TotpConfig};
use hmac::{Hmac, Mac};
use rand::Rng;
use sha2::Sha256;
use uuid::Uuid;

use crate::error::{ApiResult, AppError};
use crate::state::{AppState, Tx};

pub const BACKUP_CODE_COUNT: usize = 10;
const BACKUP_CODE_LEN: usize = 10;
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

fn aad(user_id: Uuid) -> Vec<u8> {
    Aad::new("account-totp").str(&user_id.to_string()).bytes().to_vec()
}

pub fn issuer_config(secret: &str, email: &str) -> TotpConfig {
    TotpConfig {
        issuer: "Arevei Vault".into(),
        account: email.into(),
        secret: secret.into(),
        algorithm: Algorithm::Sha1,
        digits: 6,
        period: 30,
    }
}

/// A fresh TOTP seed: the base32 secret for the user, and its at-rest ciphertext.
pub fn new_seed(st: &AppState, user_id: Uuid) -> (String, Vec<u8>) {
    let secret = totp::generate_secret();
    let enc = envelope::seal(&st.keys.mfa, secret.as_bytes(), &aad(user_id));
    (secret, enc)
}

pub fn open_seed(st: &AppState, user_id: Uuid, enc: &[u8]) -> ApiResult<String> {
    let secret = envelope::open(&st.keys.mfa, enc, &aad(user_id)).map_err(|_| AppError::internal())?;
    String::from_utf8(secret.to_vec()).map_err(|_| AppError::internal())
}

/// Ten codes of 50 random bits each, shown as `xxxxx-xxxxx`.
pub fn new_backup_codes() -> Vec<String> {
    let mut rng = rand::rngs::OsRng;
    (0..BACKUP_CODE_COUNT)
        .map(|_| {
            let c: Vec<u8> = (0..BACKUP_CODE_LEN).map(|_| CROCKFORD[rng.gen_range(0..32)].to_ascii_lowercase()).collect();
            format!("{}-{}", std::str::from_utf8(&c[..5]).unwrap(), std::str::from_utf8(&c[5..]).unwrap())
        })
        .collect()
}

/// Lenient form of a typed backup code: no dashes or spaces, any case, I/L→1 and O→0.
fn normalize_backup_code(code: &str) -> Option<String> {
    let c: String = code
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| match c.to_ascii_uppercase() {
            'I' | 'L' => '1',
            'O' => '0',
            c => c,
        })
        .collect();
    (c.len() == BACKUP_CODE_LEN && c.bytes().all(|b| CROCKFORD.contains(&b))).then_some(c)
}

fn backup_code_hash(st: &AppState, user_id: Uuid, normalized: &str) -> Vec<u8> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&*st.keys.backup_codes).expect("any key length");
    mac.update(user_id.as_bytes());
    mac.update(normalized.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

/// What is stored for a set of freshly generated codes.
pub fn backup_code_hashes(st: &AppState, user_id: Uuid, codes: &[String]) -> Vec<Vec<u8>> {
    codes.iter().filter_map(|c| normalize_backup_code(c)).map(|c| backup_code_hash(st, user_id, &c)).collect()
}

/// Replace the user's backup codes: the old set stops working.
pub async fn store_backup_codes(tx: &mut Tx, user_id: Uuid, hashes: &[Vec<u8>], now: i64) -> ApiResult<()> {
    sqlx::query("DELETE FROM mfa_backup_codes WHERE user_id = $1").bind(user_id).execute(&mut **tx).await?;
    for h in hashes {
        sqlx::query("INSERT INTO mfa_backup_codes (user_id, code_hash, created_at) VALUES ($1,$2,$3)")
            .bind(user_id)
            .bind(h)
            .bind(now)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

/// New seed in place of the old one, with a new set of backup codes (returned to show once).
pub async fn replace_totp(st: &AppState, tx: &mut Tx, user_id: Uuid, secret_enc: &[u8], step: i64) -> ApiResult<Vec<String>> {
    let now = st.now();
    sqlx::query(
        "INSERT INTO mfa_totp (user_id, secret_enc, last_used_step, created_at) VALUES ($1,$2,$3,$4)
         ON CONFLICT (user_id) DO UPDATE SET secret_enc = EXCLUDED.secret_enc, last_used_step = EXCLUDED.last_used_step, created_at = EXCLUDED.created_at",
    )
    .bind(user_id)
    .bind(secret_enc)
    .bind(step)
    .bind(now)
    .execute(&mut **tx)
    .await?;
    let codes = new_backup_codes();
    store_backup_codes(tx, user_id, &backup_code_hashes(st, user_id, &codes), now).await?;
    Ok(codes)
}

pub async fn backup_codes_remaining(st: &AppState, user_id: Uuid) -> ApiResult<i64> {
    let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM mfa_backup_codes WHERE user_id = $1 AND used_at IS NULL")
        .bind(user_id)
        .fetch_one(&st.db)
        .await?;
    Ok(n)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Factor {
    Totp,
    BackupCode,
}

/// Check a second factor: the authenticator's 6-digit code, or one unused backup code.
/// A code is accepted once; `None` means it was wrong, already used, or a replay.
pub async fn verify(st: &AppState, user_id: Uuid, email: &str, code: &str) -> ApiResult<Option<Factor>> {
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()) {
        let row: Option<(Vec<u8>, i64)> = sqlx::query_as("SELECT secret_enc, last_used_step FROM mfa_totp WHERE user_id = $1")
            .bind(user_id)
            .fetch_optional(&st.db)
            .await?;
        let Some((secret_enc, last_step)) = row else { return Ok(None) };
        let secret = open_seed(st, user_id, &secret_enc)?;
        let step = issuer_config(&secret, email).verify(&code, st.now() as u64, 1).map(|s| s as i64);
        // Replay protection: each time step may be used once, and never an older one.
        let accepted = match step {
            Some(s) if s > last_step => sqlx::query("UPDATE mfa_totp SET last_used_step = $2 WHERE user_id = $1 AND last_used_step < $2")
                .bind(user_id)
                .bind(s)
                .execute(&st.db)
                .await?
                .rows_affected()
                == 1,
            _ => false,
        };
        return Ok(accepted.then_some(Factor::Totp));
    }
    let Some(normalized) = normalize_backup_code(&code) else { return Ok(None) };
    let used = sqlx::query("UPDATE mfa_backup_codes SET used_at = $3 WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL")
        .bind(user_id)
        .bind(backup_code_hash(st, user_id, &normalized))
        .bind(st.now())
        .execute(&st.db)
        .await?
        .rows_affected()
        == 1;
    Ok(used.then_some(Factor::BackupCode))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_codes_are_distinct_and_normalize() {
        let codes = new_backup_codes();
        assert_eq!(codes.len(), BACKUP_CODE_COUNT);
        let mut unique = codes.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), BACKUP_CODE_COUNT);
        for c in &codes {
            assert_eq!(c.len(), 11);
            let n = normalize_backup_code(c).unwrap();
            assert_eq!(normalize_backup_code(&c.to_uppercase().replace('-', " ")).unwrap(), n);
        }
        assert_eq!(normalize_backup_code("oil00-aaaaa").unwrap(), "01100AAAAA");
        assert!(normalize_backup_code("123456").is_none());
        assert!(normalize_backup_code("uuuuu-uuuuu").is_none());
    }
}
