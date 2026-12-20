// Package store es la capa de acceso a datos (PostgreSQL via pgx).
// Solo maneja IDs internos (UUID) y datos publicos/cifrados: nunca claves privadas.
package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrNotFound   = errors.New("store: not found")
	ErrAliasTaken = errors.New("store: alias already taken")
)

type Store struct {
	pool *pgxpool.Pool
}

func New(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

type User struct {
	ID                 uuid.UUID
	Alias              string
	IdentityX25519Pub  []byte
	IdentityEd25519Pub []byte
	CreatedAt          time.Time
}

type Device struct {
	ID              uuid.UUID
	UserID          uuid.UUID
	Platform        string
	Name            string
	DevicePubKey    []byte
	DeviceSignature []byte
	// RefreshTokenHash solo se rellena al insertar; nunca se carga de la BD.
	RefreshTokenHash []byte
	CreatedAt        time.Time
	LastSeenAt       time.Time
	RevokedAt        *time.Time
}

// execer lo cumplen tanto *pgxpool.Pool como pgx.Tx.
type execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// scanner lo cumplen pgx.Row y pgx.Rows.
type scanner interface {
	Scan(dest ...any) error
}

func isUniqueViolation(err error, constraint string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == constraint
}
