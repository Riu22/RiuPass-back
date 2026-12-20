BEGIN;

DROP FUNCTION IF EXISTS purge_expired_messages();

DROP TABLE IF EXISTS messages;
DROP TABLE IF EXISTS friendships;
DROP FUNCTION IF EXISTS friendships_purge_messages();
DROP TABLE IF EXISTS recovery_backups;
DROP TABLE IF EXISTS devices;
DROP TABLE IF EXISTS second_factors;
DROP TABLE IF EXISTS users;
DROP FUNCTION IF EXISTS touch_updated_at();

COMMIT;
