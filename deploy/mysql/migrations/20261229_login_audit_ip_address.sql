-- Run against the Identity schema before enabling login audit in shared mode.
-- The existing hash alone cannot recover historical IP addresses.
SET @audit_ip_ddl = IF(
  (SELECT COUNT(*) FROM information_schema.COLUMNS
   WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'auth_login_events' AND COLUMN_NAME = 'ip_address') = 0,
  'ALTER TABLE auth_login_events ADD COLUMN ip_address VARCHAR(45) NULL AFTER occurred_at',
  'SELECT 1'
);
PREPARE audit_ip_migration FROM @audit_ip_ddl;
EXECUTE audit_ip_migration;
DEALLOCATE PREPARE audit_ip_migration;
