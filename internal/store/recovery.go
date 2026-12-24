package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrRevisionConflict: la revision esperada no coincide con la guardada (otro
// dispositivo escribio antes), o se intento crear un backup que ya existe.
var ErrRevisionConflict = errors.New("store: recovery backup revision conflict")

// RecoveryBackup es un blob opaco para el servidor: cifrado en el cliente con una
// clave derivada de la Recovery Key. KDFParams es JSON (sal, algoritmo, costes...).
type RecoveryBackup struct {
	UserID    uuid.UUID
	Blob      []byte
	KDFParams []byte
	Version   int   // version del formato del blob (la define el cliente)
	Revision  int64 // contador de escrituras (concurrencia optimista)
	UpdatedAt time.Time
}

func (s *Store) RecoveryBackup(ctx context.Context, userID uuid.UUID) (RecoveryBackup, error) {
	b := RecoveryBackup{UserID: userID}
	err := s.pool.QueryRow(ctx,
		`SELECT blob, kdf_params, version, revision, updated_at
		   FROM recovery_backups WHERE user_id = $1`, userID).
		Scan(&b.Blob, &b.KDFParams, &b.Version, &b.Revision, &b.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return RecoveryBackup{}, ErrNotFound
	}
	return b, err
}

// PutRecoveryBackup crea o sustituye el backup de un usuario de forma atomica.
//
//   - expectedRevision == 0: crea el backup; falla si ya existe.
//   - expectedRevision  > 0: lo sustituye solo si la revision guardada coincide.
//
// En ambos casos un desajuste devuelve ErrRevisionConflict. Devuelve la nueva
// revision y la fecha de actualizacion.
func (s *Store) PutRecoveryBackup(ctx context.Context, b RecoveryBackup, expectedRevision int64) (RecoveryBackup, error) {
	var row pgx.Row
	if expectedRevision == 0 {
		row = s.pool.QueryRow(ctx,
			`INSERT INTO recovery_backups (user_id, blob, kdf_params, version)
			 VALUES ($1, $2, $3, $4)
			 ON CONFLICT (user_id) DO NOTHING
			 RETURNING revision, updated_at`,
			b.UserID, b.Blob, b.KDFParams, b.Version)
	} else {
		row = s.pool.QueryRow(ctx,
			`UPDATE recovery_backups
			    SET blob = $2, kdf_params = $3, version = $4, revision = revision + 1
			  WHERE user_id = $1 AND revision = $5
			RETURNING revision, updated_at`,
			b.UserID, b.Blob, b.KDFParams, b.Version, expectedRevision)
	}
	if err := row.Scan(&b.Revision, &b.UpdatedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return RecoveryBackup{}, ErrRevisionConflict
		}
		return RecoveryBackup{}, err
	}
	return b, nil
}
