-- Per-webhook signature versions (#226).
--   'all' : every signature version the server supports (V1, V2, V3 today).
--   'v3'  : only X-Webhook-Timestamp + X-Webhook-Signature-V3 (CNSA 2.0 mode).
-- Existing rows and new rows default to 'all' (owner decision on #226).
-- Unlike `flavor`, the values are constrained here: this column decides which
-- MACs are sent, so an unknown value must not be storable. A later profile
-- replaces the first constraint in its own migration.
-- The second constraint backs the HTTP-layer rule: a V3-only webhook must
-- have a secret of at least 48 bytes (octet_length = UTF-8 bytes in a UTF8
-- database, which is the HMAC key length).
ALTER TABLE webhooks
    ADD COLUMN signature_versions TEXT NOT NULL DEFAULT 'all'
        CONSTRAINT webhooks_signature_versions_known
            CHECK (signature_versions IN ('all', 'v3')),
    ADD CONSTRAINT webhooks_v3_only_secret_min
        CHECK (signature_versions <> 'v3' OR octet_length(secret) >= 48);
