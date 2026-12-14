-- Webhook delivery no longer stores anything derived from the remote
-- response (SSRF read-back). Scrub what older versions stored: response
-- bodies, and raw reqwest error strings (which can embed URLs).
-- The allow-list below must match DeliveryError::as_str() and the
-- SIGNING_REFUSAL_* consts in api/webhooks.rs; a unit test pins them.
UPDATE webhook_deliveries SET response = NULL WHERE response IS NOT NULL;

UPDATE webhook_deliveries
   SET error = 'other'
 WHERE error IS NOT NULL
   AND error NOT IN (
       'timeout',
       'connect',
       'tls',
       'blocked_address',
       'redirect_not_followed',
       'other',
       'V3-only webhook has no secret of at least 48 bytes; delivery refused'
   );
