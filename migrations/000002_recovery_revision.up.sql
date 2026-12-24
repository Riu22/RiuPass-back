-- Backup de recuperacion: control de concurrencia y limites.
--
-- revision: contador que sube en cada escritura. El cliente envia la revision que
-- vio al descargar (expected_revision); si otro dispositivo guardo entre medias,
-- el servidor rechaza la escritura en lugar de pisar el backup mas reciente.
-- (La columna "version" que ya existia es la version del FORMATO del blob.)

BEGIN;

ALTER TABLE recovery_backups
    ADD COLUMN revision bigint NOT NULL DEFAULT 1;

ALTER TABLE recovery_backups
    ADD CONSTRAINT recovery_backups_blob_size_chk    CHECK (octet_length(blob) BETWEEN 32 AND 524288),
    ADD CONSTRAINT recovery_backups_version_chk      CHECK (version >= 1),
    ADD CONSTRAINT recovery_backups_kdf_object_chk   CHECK (jsonb_typeof(kdf_params) = 'object');

COMMIT;
