package store

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const userCols = `id, alias, identity_x25519_pub, identity_ed25519_pub, created_at`

func scanUser(row scanner) (User, error) {
	var u User
	err := row.Scan(&u.ID, &u.Alias, &u.IdentityX25519Pub, &u.IdentityEd25519Pub, &u.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, ErrNotFound
	}
	return u, err
}

// UserByAlias busca un usuario activo. alias debe venir ya normalizado.
func (s *Store) UserByAlias(ctx context.Context, alias string) (User, error) {
	return scanUser(s.pool.QueryRow(ctx,
		`SELECT `+userCols+` FROM users WHERE alias = $1 AND deleted_at IS NULL`, alias))
}

func (s *Store) UserByID(ctx context.Context, id uuid.UUID) (User, error) {
	return scanUser(s.pool.QueryRow(ctx,
		`SELECT `+userCols+` FROM users WHERE id = $1 AND deleted_at IS NULL`, id))
}

// AliasTaken indica si el alias esta reservado. Incluye cuentas borradas: un
// alias no se reutiliza para evitar suplantaciones.
func (s *Store) AliasTaken(ctx context.Context, alias string) (bool, error) {
	var taken bool
	err := s.pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM users WHERE alias = $1)`, alias).Scan(&taken)
	return taken, err
}

// CreateUserWithDevice crea usuario y primer dispositivo de forma atomica.
// Devuelve ErrAliasTaken si el alias ya existe (la restriccion unica de la BD
// es la fuente de verdad, asi no hay carreras entre comprobar e insertar).
func (s *Store) CreateUserWithDevice(ctx context.Context, u User, d Device) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // tras Commit devuelve ErrTxClosed, es esperado

	_, err = tx.Exec(ctx,
		`INSERT INTO users (id, alias, identity_x25519_pub, identity_ed25519_pub)
		 VALUES ($1, $2, $3, $4)`,
		u.ID, u.Alias, u.IdentityX25519Pub, u.IdentityEd25519Pub)
	if err != nil {
		if isUniqueViolation(err, "users_alias_key") {
			return ErrAliasTaken
		}
		return err
	}
	if err := insertDevice(ctx, tx, d); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
