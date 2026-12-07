-- Sharing a whole project by email with someone who is not a member of it.
--
-- A project share is a standing rule: every item in the vault, now and later, is shared with
-- the address (as an ordinary item share that points back here). Removing the rule removes
-- those item shares with it.
CREATE TABLE vault_shares (
    id               uuid PRIMARY KEY,
    org_id           uuid NOT NULL REFERENCES organizations(id),
    vault_id         uuid NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    recipient_email  text NOT NULL,
    role             text NOT NULL CHECK (role IN ('viewer', 'editor')),
    shared_by        uuid NOT NULL REFERENCES users(id),
    created_at       bigint NOT NULL,
    UNIQUE (vault_id, recipient_email)
);
CREATE INDEX vault_shares_org_idx ON vault_shares(org_id);

ALTER TABLE item_shares ADD COLUMN vault_share_id uuid REFERENCES vault_shares(id) ON DELETE CASCADE;
CREATE INDEX item_shares_vault_share_idx ON item_shares(vault_share_id);

ALTER TABLE vault_shares ENABLE ROW LEVEL SECURITY;
ALTER TABLE vault_shares FORCE ROW LEVEL SECURITY;
CREATE POLICY org_isolation ON vault_shares
    USING (org_id::text = current_setting('app.org_id', true) OR current_setting('app.org_id', true) = '*')
    WITH CHECK (org_id::text = current_setting('app.org_id', true) OR current_setting('app.org_id', true) = '*');

GRANT SELECT, INSERT, UPDATE, DELETE ON vault_shares TO arevei_app;
