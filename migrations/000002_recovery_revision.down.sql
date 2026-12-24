BEGIN;

ALTER TABLE recovery_backups
    DROP CONSTRAINT IF EXISTS recovery_backups_kdf_object_chk,
    DROP CONSTRAINT IF EXISTS recovery_backups_version_chk,
    DROP CONSTRAINT IF EXISTS recovery_backups_blob_size_chk;

ALTER TABLE recovery_backups
    DROP COLUMN IF EXISTS revision;

COMMIT;
