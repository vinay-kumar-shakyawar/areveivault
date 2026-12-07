-- Sharing single items by email, with people inside or outside the organization.

-- A shared item has a share key between the vault key and the item key (core/src/item.rs).
-- share_key is that key wrapped by the vault key; share_key_version 0 means "never shared".
ALTER TABLE items ADD COLUMN share_key text;
ALTER TABLE items ADD COLUMN share_key_version int NOT NULL DEFAULT 0;

-- Set once the account holder has opened a link that was emailed to them. An item shared
-- with an address goes straight to its account only when the address is verified; until
-- then the share waits for the emailed link.
ALTER TABLE users ADD COLUMN email_verified_at bigint;

CREATE TABLE item_shares (
    id               uuid PRIMARY KEY,
    org_id           uuid NOT NULL REFERENCES organizations(id),   -- the item's organization
    item_id          uuid NOT NULL REFERENCES items(id) ON DELETE CASCADE,
    recipient_email  text NOT NULL,
    recipient_id     uuid REFERENCES users(id) ON DELETE CASCADE,  -- NULL until the recipient accepts
    role             text NOT NULL CHECK (role IN ('viewer', 'editor')),
    shared_by        uuid NOT NULL REFERENCES users(id),
    claim_hash       bytea,                                        -- SHA-256 of the emailed acceptance token
    key_version      int  NOT NULL DEFAULT 0,                      -- share key version handed over; 0 = none yet
    wrapped          text,                                         -- share key, HPKE-sealed to the recipient
    signature        text,                                         -- grantor's Ed25519 signature
    grantor_id       uuid REFERENCES users(id),
    created_at       bigint NOT NULL,
    UNIQUE (item_id, recipient_email)
);
CREATE INDEX item_shares_recipient_idx ON item_shares(recipient_id);
CREATE INDEX item_shares_email_idx ON item_shares(recipient_email) WHERE recipient_id IS NULL;
CREATE INDEX item_shares_org_idx ON item_shares(org_id);

-- Org-scoped like the items it belongs to. A recipient in another organization reads their
-- shares through a system transaction that filters on recipient_id (routes/shares.rs).
ALTER TABLE item_shares ENABLE ROW LEVEL SECURITY;
ALTER TABLE item_shares FORCE ROW LEVEL SECURITY;
CREATE POLICY org_isolation ON item_shares
    USING (org_id::text = current_setting('app.org_id', true) OR current_setting('app.org_id', true) = '*')
    WITH CHECK (org_id::text = current_setting('app.org_id', true) OR current_setting('app.org_id', true) = '*');

GRANT SELECT, INSERT, UPDATE, DELETE ON item_shares TO arevei_app;
