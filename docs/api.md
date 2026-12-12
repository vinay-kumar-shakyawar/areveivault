# Arevei Vault — API contract (v1)

The source of truth for `/server`, `/web`, and `/extension`. The machine-readable version is [`openapi.yaml`](openapi.yaml).

## Conventions

- Base path `/api/v1`. JSON request and response bodies. Binary data is base64.
- Every state-changing request needs the header `X-Arevei-Request: 1`, and must carry an `Origin` that matches the server's configured origin (or no Origin at all, which is how extensions send it). Otherwise the server returns `403`.
- Auth is the `__Host-av_session` cookie (HttpOnly, Secure, SameSite=Strict, Path=/). Non-browser clients can send `Authorization: Bearer <session token>` instead. The extension uses this because an MV3 service worker can't rely on SameSite=Strict cookies.
- Errors: `{ "error": "<code>", "message": "<human text>" }`. Codes: `bad_request`, `unauthorized`, `forbidden`, `not_found`, `conflict`, `rate_limited`, `mfa_required`, `internal`.
- IDs are client-generated UUIDv4 strings unless noted otherwise. **A user's personal vault id is the user id.**
- Timestamps are Unix seconds (integer).
- `revision` is a per-organization monotonic bigint. Every mutation stamps the rows it touches.

## Auth

| Method & path | Body | Response |
|---|---|---|
| `POST /auth/prelogin` | `{email}` | `{salt, kdf:{m_kib,t,p}}`. Unknown emails get deterministic fake values. |
| `POST /auth/register/start` | `{email, invite_token?, registration_request}` | `{registration_response, signup_token}`. With no `invite_token`, this succeeds only when the server has zero orgs (bootstrap), or for a self-signup org when `ALLOW_SIGNUP=true`. |
| `POST /auth/register/finish` | `{signup_token, user_id, registration_upload, keyset, org_bootstrap?}` | `{pending_token, totp_secret, otpauth_uri, backup_codes:[10]}`. The user exists but is inactive until MFA is confirmed; the backup codes start working then. |
| `POST /auth/mfa/totp/confirm` | `{pending_token, code, device_name}` | Sets the session cookie. Returns `Session` and `session_token`. |
| `POST /auth/login/start` | `{email, credential_request}` | `{credential_response, login_token}` |
| `POST /auth/login/finish` | `{login_token, credential_finalization}` | `{mfa_token, methods:["totp","backup_code"], mfa_reset?}`, or `401`. `mfa_reset` is present while a reset of two-step verification is waiting or ready (see Account recovery). |
| `POST /auth/mfa/verify` | `{mfa_token, code, device_name, persistent?}` | Sets the session cookie. Returns `Session` and `session_token`. `code` is the authenticator's 6-digit code or an unused backup code (`xxxxx-xxxxx`; case, dashes and spaces are ignored). `persistent: true` (browser extension) gives a session with no idle or absolute timeout. |
| `POST /auth/logout` | — | `204` |
| `GET /auth/session` | — | `Session`, or `401` |

`Session = {user_id, email, org_id, role, status, device_id}`. `role` is one of `owner | admin | member`. `status` is one of `active | pending_approval`.

`org_bootstrap` (first user only) = `{org_id, org_sign_pk, org_secrets, grants:[KeyGrant], cert}`.

**Rate limits:** login and prelogin allow 10 per minute per IP and 5 failures per account before exponential backoff. MFA allows 5 attempts per token. A wrong backup code counts like a wrong 6-digit code.

## Account recovery

See architecture §9. Emailed links open `PUBLIC_ORIGIN/signin#<action>=<token>`; the token is in the fragment and reaches the server only in a request body.

**Lost authenticator.** The web app offers this from the code step of sign-in.

| Method & path | Body | Response |
|---|---|---|
| `POST /auth/mfa/reset/request` | `{mfa_token}` (from `login/finish`, not consumed) | `MfaReset`. Emails a confirmation link (`#mfa-reset-confirm=`), valid 24 hours; a repeat within 10 minutes sends nothing. `400` when the server has no SMTP. |
| `POST /auth/mfa/reset/confirm` | `{token}` | `{status:"pending", effective_at}`. Starts the 7-day wait and emails a cancel link (`#mfa-reset-cancel=`). A reminder is emailed one day before `effective_at`. |
| `POST /auth/mfa/reset/cancel` | `{token}` | `204`. Needs no session. |
| `POST /auth/mfa/reset/start` | `{mfa_token}` | `{enroll_token, totp_secret, otpauth_uri}`, or `403` unless the reset is `ready`. |
| `POST /auth/mfa/reset/finish` | `{enroll_token, code, device_name, persistent?}` | Replaces the authenticator and the backup codes, sets the session cookie. Returns `Session`, `session_token` and `backup_codes`. A wrong code is `400`. |

`MfaReset = {status, confirmed_at?, effective_at?}` with `status` one of `email_sent | pending | ready`. A reset is dropped when it is cancelled, when the account signs in with its authenticator code, when the authenticator is changed from a signed-in device, when the email link is not opened within 24 hours, or 7 days after it became ready.

**Forgotten master password.** Works only for an account that created a recovery code.

| Method & path | Body | Response |
|---|---|---|
| `POST /auth/recovery/request` | `{email}` | Always `204`. If the account has a recovery code, emails a link (`#recover=`), valid 1 hour. One email per account per 5 minutes. |
| `POST /auth/recovery/start` | `{token, auth, code, registration_request}` | `{recovery_token, email, keyset, wrapped_ask, registration_response}`, or `401` when the recovery code's `auth` value or the second factor (`code`: authenticator or backup code) is wrong. The link allows 5 attempts. `registration_request` is the OPAQUE request for the new master password and new Secret Key. |
| `POST /auth/recovery/finish` | `{recovery_token, registration_upload, keyset, device_name}` | Stores the new OPAQUE record and the re-wrapped keyset (same `user_id` and `public_keys`, else `400`), deletes the recovery code, signs out every device, sets the session cookie. Returns `Session` and `session_token`. `recovery_token` lives 15 minutes. |

**Signed in.** `proof` is a fresh `mfa_token`: the client runs `login/start` + `login/finish` again to prove the master password, and the token is consumed. A missing or foreign proof is `403`.

| Method & path | Body | Response |
|---|---|---|
| `GET /account/security` | — | `{email_enabled, authenticator_since, backup_codes:{remaining,total}, recovery_code:{created_at}\|null, mfa_reset:MfaReset\|null}` |
| `POST /account/mfa/backup-codes` | `{proof}` | `{backup_codes:[10]}`. The previous set stops working. |
| `POST /account/mfa/totp/start` | `{proof}` | `{enroll_token, totp_secret, otpauth_uri}` |
| `POST /account/mfa/totp/confirm` | `{enroll_token, code}` | `{backup_codes:[10]}`. Replaces the authenticator and the backup codes. A wrong code is `400`. |
| `DELETE /account/mfa/reset` | — | `204`. Cancels a waiting reset. |
| `PUT /account/recovery-code` | `{proof, auth, wrapped_ask}` | `204`. `auth` is 32 bytes derived from the code (the server stores its SHA-256); `wrapped_ask` is the ASK under the code's wrapping key. Replaces an earlier code. |
| `DELETE /account/recovery-code` | — | `204` |
| `PUT /account/phone` | `{phone}` | `{phone}`: the primary phone number, `+` and digits (empty removes it). Support uses it to confirm who someone is. |
| `POST /account/delete` | `{proof, confirm_email}` | `204`. Deletes the account for good. Alone in its organization: everything in it goes. In a team: the Personal Vault goes and projects stay; the last owner of a team with other members gets `409`. Every secret held for the account is erased and the address is freed; a confirmation is emailed. |

Each of these changes is written to the audit log and emailed to the account holder.

## Contact (public)

| Method & path | Body | Response |
|---|---|---|
| `POST /contact/self-host` | HTML form (`application/x-www-form-urlencoded`): `name`, `email`, `company?`, `team_size?` (`1 \| 2-10 \| 11-50 \| 51+`), `hosting?` (`own \| arevei \| unsure`), `message?`, `website` (honeypot, must be empty) | `303` to `LANDING_URL/thanks.html`, or to `LANDING_URL/request-failed.html` when the input is invalid or rate-limited |

| `POST /contact/support` | HTML form: `topic` (`forgot-password \| lost-2fa \| locked-out \| extension \| delete-account \| billing \| other`), `name`, `email`, `phone?`, `message`, `website` (honeypot) | `303` to `LANDING_URL/support-thanks.html`, or `request-failed.html`. Stored in `support_requests` and emailed to `CONTACT_NOTIFY_TO` with Reply-To set to the person; an account holder also gets an acknowledgement. |

This is the landing page's "talk to us about self-hosting" form. It's the one state-changing route that doesn't need `X-Arevei-Request`, because a plain HTML form can't send it. It reads no cookie or session and only adds a row to `selfhost_requests`. If SMTP is configured, the request is also emailed to `CONTACT_NOTIFY_TO` / `CONTACT_NOTIFY_CC`. Limits: 10 per minute per IP, 16 KB body.

## Account

| Method & path | Body | Response |
|---|---|---|
| `GET /keyset` | — | `EncryptedKeyset` (see the core `keyset.rs` JSON) |
| `GET /prefs` / `PUT /prefs` | `{blob}` (ASK-encrypted) | `{blob}` |
| `GET /devices` | — | `[{id, name, created_at, last_seen_at, current}]` |
| `DELETE /devices/{id}` | — | `204` (revokes the device's sessions) |

## Sync

`GET /sync?since=<revision>` (`since=0` gets everything):

```json
{
  "revision": 123,
  "org": {"id": "...", "org_sign_pk": "b64", "org_secrets": "b64 | null"},
  "me": {"user_id": "...", "role": "owner", "status": "active"},
  "members": [{"user_id","email","role","status","public_keys":{"x25519","ed25519"},"cert": MembershipCert|null}],
  "vaults": [{"id","kind":"personal|project","client_id":null,"name_enc":"b64|null","key_version":1,
              "admin_wrapped_key":"b64|null","role":"manager|member|read_only","copy_only":false,"revision":5}],
  "clients": [{"id","name_enc","revision"}],
  "grants": [KeyGrant],
  "items": [{"id","vault_id","version","key_version","wrapped_key","payload",
             "revision","created_at","updated_at","created_by","updated_by","deleted_at":null}],
  "purged_item_ids": ["..."]
}
```

- `vaults`, `clients`, `grants`, and `members` are always the **full** current lists. They're small, and a full list means revocations show up immediately. `items` holds only rows with `revision > since` that are in vaults the caller can access. `org_secrets` is non-null only for owners and admins. `admin_wrapped_key` is non-null only for owners and admins.
- `members` is visible to every active member, because grantor certificates are needed to verify grants.

`GET /events` is Server-Sent Events. It emits `event: sync` with `data: {"revision": N}` whenever something the caller can see changes, and a keep-alive comment every 25 s.

## Items

| Method & path | Body | Response |
|---|---|---|
| `PUT /items/{id}` | `{vault_id, version, key_version, wrapped_key, payload, expected_version: int\|null}` | `200` with the stored item row. `409` with `{error:"conflict", current: row}` if `expected_version` doesn't match. `null` means create, and is `409` if the item already exists. Moving an item is a PUT with a new `vault_id`, and needs write access to both vaults. |
| `DELETE /items/{id}` | — | Soft delete (sets `deleted_at`). The trash is purged after 30 days. |
| `POST /items/{id}/restore` | — | Clears `deleted_at` |
| `DELETE /items/{id}?purge=true` | — | Hard delete, with a tombstone in `purged_item_ids` |

Write access: personal vault owner, or project `manager`/`member`, or org `owner`/`admin`. `read_only` gets `403`.

## Clients and projects (vaults)

| Method & path | Who | Body |
|---|---|---|
| `POST /clients` | admin+ | `{id, name_enc}` |
| `PUT /clients/{id}` | admin+ | `{name_enc}` |
| `DELETE /clients/{id}` | admin+ | Only when the client has no projects |
| `POST /vaults` | admin+ | `{id, client_id, name_enc, key_version:1, admin_wrapped_key, grants:[KeyGrant]}` |
| `PUT /vaults/{id}` | admin+ or manager | `{name_enc}` |
| `DELETE /vaults/{id}` | admin+ | Soft-deletes every item, then removes the vault |
| `GET /vaults/{id}/members` | members of the vault, admin+ | `[{user_id, role, copy_only}]` |
| `PUT /vaults/{id}/members/{user_id}` | admin+ or manager | `{role, copy_only, grant: KeyGrant\|null}`. A grant is required when the user doesn't already have one for the current key version. |
| `DELETE /vaults/{id}/members/{user_id}` | admin+ or manager | Removes the permission and all of that user's grants for the vault |
| `POST /vaults/{id}/rotate` | admin+ or manager | `{key_version, name_enc, admin_wrapped_key, grants:[KeyGrant], items:[{id, version, key_version, wrapped_key}]}`. Atomic. `key_version` must be the current version + 1, and `items` must cover every item in the vault. |

## Organization and members

| Method & path | Who | Body / Response |
|---|---|---|
| `POST /org/invites` | admin+ | `{email, role}` → `{invite_token, expires_at}` (7 days, single use) |
| `GET /org/invites` / `DELETE /org/invites/{token_id}` | admin+ | — |
| `POST /org/members/{user_id}/approve` | admin+ | `{cert, grants:[KeyGrant]}`. Grants include the directory key, plus the org admin key if the role is admin. |
| `PATCH /org/members/{user_id}` | owner (for admin/owner roles), admin+ | `{role, grants?:[KeyGrant]}` |
| `DELETE /org/members/{user_id}` | admin+ | Offboarding: disables the user, kills sessions, and deletes their permissions and grants. Returns `{affected_vault_ids}` so the client can rotate them. |

## Attachments

| Method & path | Body |
|---|---|
| `PUT /attachments/{id}?item_id=...` | Raw `application/octet-stream` (STREAM ciphertext, ≤ 10 MB + overhead) |
| `GET /attachments/{id}` | Raw ciphertext |
| `DELETE /attachments/{id}` | — |

## Audit

| Method & path | Body / Response |
|---|---|
| `POST /audit/events` | `{events:[{event_type, target_type, target_id, vault_id?, client_ts}]}`. Client-reported (view, reveal, copy, autofill, export). Max 100 per request. |
| `GET /audit?before=<id>&limit=100` | admin+ → `[{id, ts, actor_user_id, actor_email, device_id, ip, user_agent, event_type, target_type, target_id, vault_id, entry_hash}]` |
| `GET /audit/verify` | admin+ → `{ok, count, head_hash, checkpoints:[{ts, count, head_hash, signature}]}` |

The server records its own events (login, failed login, MFA, item writes, shares, revocations, rotations, membership changes) without any client involvement.
