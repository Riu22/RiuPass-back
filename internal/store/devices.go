package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const deviceCols = `id, user_id, platform, name, device_pub_key, device_signature, created_at, last_seen_at, revoked_at`

func scanDevice(row scanner) (Device, error) {
	var d Device
	err := row.Scan(&d.ID, &d.UserID, &d.Platform, &d.Name, &d.DevicePubKey, &d.DeviceSignature,
		&d.CreatedAt, &d.LastSeenAt, &d.RevokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Device{}, ErrNotFound
	}
	return d, err
}

func insertDevice(ctx context.Context, db execer, d Device) error {
	_, err := db.Exec(ctx,
		`INSERT INTO devices (id, user_id, platform, name, device_pub_key, device_signature, refresh_token_hash)
		 VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		d.ID, d.UserID, d.Platform, d.Name, d.DevicePubKey, d.DeviceSignature, d.RefreshTokenHash)
	return err
}

func (s *Store) CreateDevice(ctx context.Context, d Device) error {
	return insertDevice(ctx, s.pool, d)
}

// DeviceByID devuelve el dispositivo aunque este revocado (mira RevokedAt).
func (s *Store) DeviceByID(ctx context.Context, id uuid.UUID) (Device, error) {
	return scanDevice(s.pool.QueryRow(ctx,
		`SELECT `+deviceCols+` FROM devices WHERE id = $1`, id))
}

// SetRefreshHash sustituye el refresh token de un dispositivo activo y marca
// actividad. Devuelve ErrNotFound si no existe o esta revocado.
func (s *Store) SetRefreshHash(ctx context.Context, deviceID uuid.UUID, newHash []byte) error {
	tag, err := s.pool.Exec(ctx,
		`UPDATE devices SET refresh_token_hash = $2, last_seen_at = now()
		 WHERE id = $1 AND revoked_at IS NULL`, deviceID, newHash)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// RotateRefreshToken canjea de forma atomica un refresh token por otro nuevo.
// Solo vale si el dispositivo no esta revocado, el usuario no esta borrado y el
// dispositivo se vio despues de idleCutoff. Un token ya rotado no vuelve a
// funcionar. Devuelve ErrNotFound en cualquier otro caso.
func (s *Store) RotateRefreshToken(ctx context.Context, oldHash, newHash []byte, idleCutoff time.Time) (Device, error) {
	return scanDevice(s.pool.QueryRow(ctx,
		`UPDATE devices d
		    SET refresh_token_hash = $2, last_seen_at = now()
		   FROM users u
		  WHERE d.refresh_token_hash = $1
		    AND d.revoked_at IS NULL
		    AND d.last_seen_at > $3
		    AND u.id = d.user_id
		    AND u.deleted_at IS NULL
		RETURNING d.id, d.user_id, d.platform, d.name, d.device_pub_key, d.device_signature,
		          d.created_at, d.last_seen_at, d.revoked_at`,
		oldHash, newHash, idleCutoff))
}

// RevokeDevice revoca un dispositivo del usuario y descarta su cola de mensajes
// pendientes (no podra descifrarlos nunca). Devuelve false si no existia, no era
// suyo o ya estaba revocado.
func (s *Store) RevokeDevice(ctx context.Context, userID, deviceID uuid.UUID) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	tag, err := tx.Exec(ctx,
		`UPDATE devices SET revoked_at = now()
		 WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL`, deviceID, userID)
	if err != nil {
		return false, err
	}
	if tag.RowsAffected() == 0 {
		return false, nil
	}
	if _, err := tx.Exec(ctx,
		`DELETE FROM messages WHERE recipient_device_id = $1`, deviceID); err != nil {
		return false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}

// ActiveDevices lista los dispositivos no revocados de un usuario.
func (s *Store) ActiveDevices(ctx context.Context, userID uuid.UUID) ([]Device, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+deviceCols+` FROM devices
		 WHERE user_id = $1 AND revoked_at IS NULL
		 ORDER BY created_at`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Device
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
