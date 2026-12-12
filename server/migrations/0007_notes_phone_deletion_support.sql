-- A note from the sharer to the recipient, sent in the notification email and shown under
-- "Shared with me". Plain text written to be read by the recipient, not vault data.
ALTER TABLE item_shares ADD COLUMN note text;
ALTER TABLE vault_shares ADD COLUMN note text;

-- The account holder's primary phone number (+ and digits), so support can confirm who they are
-- when they are locked out. Verification by SMS is not wired up yet: phone_verified_at stays NULL.
ALTER TABLE users ADD COLUMN phone text;
ALTER TABLE users ADD COLUMN phone_verified_at bigint;

-- Set when the account holder deleted their account. The row stays (other rows and the
-- append-only audit log point at it) but its email is replaced and every secret is gone.
ALTER TABLE users ADD COLUMN deleted_at bigint;

-- "Get help" requests from the public support page (landing/support.html). What the person
-- typed in, not vault data; no org, so no RLS. The application role may only add rows.
CREATE TABLE support_requests (
    id          uuid PRIMARY KEY,
    email       text   NOT NULL,
    name        text   NOT NULL,
    phone       text   NOT NULL,
    topic       text   NOT NULL,
    message     text   NOT NULL,
    has_account boolean NOT NULL,
    created_at  bigint NOT NULL
);
REVOKE ALL ON support_requests FROM arevei_app;
GRANT INSERT ON support_requests TO arevei_app;
