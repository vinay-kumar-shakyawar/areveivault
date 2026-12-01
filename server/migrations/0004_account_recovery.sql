-- Account recovery (architecture §9). User-scoped like mfa_totp, so no RLS.

-- Single-use codes that stand in for the authenticator app's 6-digit code.
CREATE TABLE mfa_backup_codes (
    user_id     uuid   NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash   bytea  NOT NULL,                -- HMAC-SHA256 of the code under a server key
    used_at     bigint,
    created_at  bigint NOT NULL,
    PRIMARY KEY (user_id, code_hash)
);

-- A requested reset of two-step verification. It takes effect only after the email link is
-- opened (confirmed_at) and a waiting period has passed (effective_at); cancellable until then.
CREATE TABLE mfa_resets (
    user_id       uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    confirm_hash  bytea  NOT NULL,              -- SHA-256 of the emailed confirmation token
    requested_at  bigint NOT NULL,
    confirmed_at  bigint,
    effective_at  bigint,
    reminded_at   bigint,
    ip            text
);

-- The optional recovery code: a second copy of the ASK, wrapped by a key only the user holds.
CREATE TABLE recovery_keys (
    user_id      uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    auth_hash    bytea  NOT NULL,               -- SHA-256 of the code's auth value (256-bit, random)
    wrapped_ask  text   NOT NULL,               -- ASK under the code's wrapping key (ciphertext)
    created_at   bigint NOT NULL
);

GRANT SELECT, INSERT, UPDATE, DELETE ON mfa_backup_codes, mfa_resets, recovery_keys TO arevei_app;
