-- RiuPass: esquema completo (segun SRS)
-- Todo el servidor opera con UUID opacos. El alias solo se usa de cara al usuario.
-- Las claves PRIVADAS nunca llegan aqui: solo claves publicas y blobs cifrados.
-- Datos efimeros (invitaciones QR, emparejamiento de dispositivos, presencia,
-- rate limiting) viven en Redis, no aqui.

BEGIN;

-- gen_random_uuid() es nativo desde PG13. Para UUID v7 genera el id en Go
-- con uuid.NewV7().

-- ---------------------------------------------------------------------------
-- Utilidades
-- ---------------------------------------------------------------------------
CREATE FUNCTION touch_updated_at() RETURNS trigger AS $$
BEGIN
    NEW.updated_at = now();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- ---------------------------------------------------------------------------
-- USUARIOS
-- ---------------------------------------------------------------------------
CREATE TABLE users (
    id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    -- Normalizado a minusculas en la app; el CHECK lo garantiza.
    alias                 text        NOT NULL CHECK (alias ~ '^[a-z0-9_]{3,32}$'),
    -- Claves publicas de identidad (32 bytes cada una)
    identity_x25519_pub   bytea       NOT NULL CHECK (octet_length(identity_x25519_pub) = 32),
    identity_ed25519_pub  bytea       NOT NULL CHECK (octet_length(identity_ed25519_pub) = 32),
    -- Sincronizacion de contactos: hash con sal del correo/telefono (opcional).
    -- NUNCA se guarda el correo o telefono en claro.
    contact_hash          bytea       UNIQUE CHECK (contact_hash IS NULL OR octet_length(contact_hash) = 32),
    -- Identificador de recuperacion: hash con OTRA sal distinta de contact_hash,
    -- para que ambos usos no se puedan correlacionar entre si.
    recovery_hash         bytea       UNIQUE CHECK (recovery_hash IS NULL OR octet_length(recovery_hash) = 32),
    created_at            timestamptz NOT NULL DEFAULT now(),
    deleted_at            timestamptz
);

CREATE UNIQUE INDEX users_alias_key ON users (alias);

-- ---------------------------------------------------------------------------
-- SEGUNDO FACTOR (opcional, usado en la recuperacion de cuenta)
-- ---------------------------------------------------------------------------
CREATE TABLE second_factors (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id        uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    kind           text        NOT NULL CHECK (kind IN ('totp', 'webauthn')),
    credential_id  bytea,                       -- solo webauthn
    -- totp: secreto cifrado con una clave del servidor (KMS/env)
    -- webauthn: clave publica de la credencial
    data           bytea       NOT NULL,
    confirmed_at   timestamptz,                 -- NULL hasta verificar el primer codigo
    created_at     timestamptz NOT NULL DEFAULT now(),
    CHECK (kind <> 'webauthn' OR credential_id IS NOT NULL)
);

CREATE UNIQUE INDEX second_factors_one_totp_idx ON second_factors (user_id) WHERE kind = 'totp';
CREATE UNIQUE INDEX second_factors_webauthn_idx ON second_factors (credential_id) WHERE kind = 'webauthn';
CREATE INDEX second_factors_user_idx ON second_factors (user_id);

-- ---------------------------------------------------------------------------
-- DISPOSITIVOS / SESIONES
-- ---------------------------------------------------------------------------
CREATE TABLE devices (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    platform            text        NOT NULL CHECK (platform IN ('android', 'ios', 'web', 'desktop')),
    name                text        NOT NULL,                 -- "Pixel 8", "Chrome en Windows"...
    -- Clave publica X25519 del dispositivo: los mensajes se cifran por dispositivo.
    device_pub_key      bytea       NOT NULL CHECK (octet_length(device_pub_key) = 32),
    -- Firma Ed25519 (con la clave de identidad del usuario) sobre device_pub_key.
    -- Los emisores la verifican para que un servidor malicioso no pueda inyectar
    -- dispositivos falsos y recibir copias de los mensajes.
    device_signature    bytea       NOT NULL CHECK (octet_length(device_signature) = 64),
    refresh_token_hash  bytea       NOT NULL UNIQUE,          -- hash del token, nunca el token
    created_at          timestamptz NOT NULL DEFAULT now(),   -- "fecha de vinculacion"
    last_seen_at        timestamptz NOT NULL DEFAULT now(),   -- "ultima conexion"
    revoked_at          timestamptz
);

CREATE INDEX devices_user_active_idx ON devices (user_id) WHERE revoked_at IS NULL;

-- ---------------------------------------------------------------------------
-- BACKUP DE RECUPERACION (blob opaco cifrado en cliente con la Recovery Key)
-- ---------------------------------------------------------------------------
CREATE TABLE recovery_backups (
    user_id     uuid        PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    blob        bytea       NOT NULL,
    kdf_params  jsonb       NOT NULL,       -- sal, coste Argon2id, version del formato...
    version     integer     NOT NULL DEFAULT 1,
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TRIGGER recovery_backups_touch
    BEFORE UPDATE ON recovery_backups
    FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

-- ---------------------------------------------------------------------------
-- AMISTADES
-- Una sola fila por pareja: user_low < user_high (comparacion de uuid).
-- Evita duplicados (A,B) y (B,A) y simplifica las consultas.
-- ---------------------------------------------------------------------------
CREATE TABLE friendships (
    user_low      uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    user_high     uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    status        text        NOT NULL CHECK (status IN ('pending', 'accepted', 'blocked')),
    source        text        NOT NULL CHECK (source IN ('qr', 'contact_sync')),
    requested_by  uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    blocked_by    uuid                 REFERENCES users (id) ON DELETE SET NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_low, user_high),
    CHECK (user_low < user_high),
    CHECK (requested_by IN (user_low, user_high)),
    CHECK (status <> 'blocked' OR blocked_by IN (user_low, user_high))
);

-- El PK cubre las busquedas por user_low al principio; estos cubren listados por usuario.
CREATE INDEX friendships_low_idx  ON friendships (user_low, status);
CREATE INDEX friendships_high_idx ON friendships (user_high, status);

CREATE TRIGGER friendships_touch
    BEFORE UPDATE ON friendships
    FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

-- ---------------------------------------------------------------------------
-- COLA DE MENSAJES CIFRADOS
-- Un sobre por dispositivo destinatario (fan-out), todos con el mismo logical_id.
--  - kind = 'text'   : se borra (hard delete) al confirmar la entrega.
--  - kind = 'secret' : NO se borra al entregar; se borra al "quemar" (leido)
--                      o al expirar expires_at (purge_expired_messages()).
-- ---------------------------------------------------------------------------
CREATE TABLE messages (
    id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    logical_id           uuid        NOT NULL,   -- mismo valor en todos los sobres del mismo mensaje
    sender_id            uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    recipient_id         uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    -- Si se revoca/borra el dispositivo, sus mensajes pendientes desaparecen.
    recipient_device_id  uuid        NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    kind                 text        NOT NULL CHECK (kind IN ('text', 'secret')),
    ciphertext           bytea       NOT NULL,   -- sobre cifrado opaco para el servidor
    burn_on_read         boolean     NOT NULL DEFAULT false,
    expires_at           timestamptz,
    created_at           timestamptz NOT NULL DEFAULT now(),
    delivered_at         timestamptz,
    -- Un secreto debe autodestruirse por lectura o por TTL (o ambos).
    CHECK (kind <> 'secret' OR burn_on_read OR expires_at IS NOT NULL),
    CHECK (sender_id <> recipient_id)
);

-- Entrega: pendientes de un dispositivo en orden de llegada.
CREATE INDEX messages_pending_idx ON messages (recipient_device_id, created_at)
    WHERE delivered_at IS NULL;
-- Worker de purga por TTL.
CREATE INDEX messages_expires_idx ON messages (expires_at)
    WHERE expires_at IS NOT NULL;
-- Quemar un secreto = borrar todos los sobres con el mismo logical_id.
CREATE INDEX messages_logical_idx ON messages (logical_id);
-- Limpieza al bloquear/eliminar amigos.
CREATE INDEX messages_pair_idx ON messages (sender_id, recipient_id);

-- ---------------------------------------------------------------------------
-- Al bloquear o eliminar una amistad: borrado fisico de todo lo pendiente entre
-- ambos (el canal queda invalidado, tal y como exige el SRS).
-- ---------------------------------------------------------------------------
CREATE FUNCTION friendships_purge_messages() RETURNS trigger AS $$
DECLARE
    f friendships;
BEGIN
    IF TG_OP = 'DELETE' THEN f := OLD; ELSE f := NEW; END IF;

    DELETE FROM messages
    WHERE (sender_id = f.user_low  AND recipient_id = f.user_high)
       OR (sender_id = f.user_high AND recipient_id = f.user_low);

    RETURN f;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER friendships_on_delete
    AFTER DELETE ON friendships
    FOR EACH ROW EXECUTE FUNCTION friendships_purge_messages();

CREATE TRIGGER friendships_on_block
    AFTER UPDATE OF status ON friendships
    FOR EACH ROW
    WHEN (NEW.status = 'blocked' AND OLD.status <> 'blocked')
    EXECUTE FUNCTION friendships_purge_messages();

-- ---------------------------------------------------------------------------
-- Purga fisica de mensajes/secretos caducados. La llama el worker de Go
-- periodicamente (p. ej. cada 30 s) y devuelve cuantas filas borro.
-- ---------------------------------------------------------------------------
CREATE FUNCTION purge_expired_messages() RETURNS bigint AS $$
    WITH d AS (
        DELETE FROM messages
        WHERE expires_at IS NOT NULL AND expires_at <= now()
        RETURNING 1
    )
    SELECT count(*) FROM d;
$$ LANGUAGE sql;

COMMIT;
