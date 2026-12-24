// Package recovery gestiona el backup cifrado de recuperacion de cuenta.
//
// El servidor solo guarda un blob opaco: el cliente lo cifra localmente con una
// clave derivada de la Recovery Key (que el servidor nunca ve). Aqui se valida
// el tamano y el formato del envoltorio, no su contenido.
package recovery

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"

	"riupass/internal/auth"
	"riupass/internal/store"
)

const (
	MinBlobSize      = 32
	MaxBlobSize      = 512 << 10 // 512 KiB
	MaxKDFParamsSize = 4 << 10   // 4 KiB
	MaxFormatVersion = 1 << 16
)

var (
	ErrInvalidInput     = auth.ErrInvalidInput
	ErrRevisionConflict = store.ErrRevisionConflict
	ErrNotFound         = store.ErrNotFound
)

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidInput, fmt.Sprintf(format, a...))
}

type Service struct {
	store *store.Store
}

func NewService(st *store.Store) *Service {
	return &Service{store: st}
}

// Backup es lo que se devuelve al cliente. []byte viaja como base64 en JSON.
type Backup struct {
	Blob      []byte          `json:"blob"`
	KDFParams json.RawMessage `json:"kdf_params"`
	Version   int             `json:"version"`
	Revision  int64           `json:"revision"`
	UpdatedAt time.Time       `json:"updated_at"`
}

type PutRequest struct {
	Blob      []byte          `json:"blob"`
	KDFParams json.RawMessage `json:"kdf_params"`
	// Version del formato del blob (la define el cliente, >= 1).
	Version int `json:"version"`
	// ExpectedRevision: 0 para crear; si no, la revision que el cliente vio.
	ExpectedRevision int64 `json:"expected_revision"`
}

type PutResult struct {
	Revision  int64     `json:"revision"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Get devuelve el backup del usuario o ErrNotFound si no tiene.
func (s *Service) Get(ctx context.Context, userID uuid.UUID) (Backup, error) {
	b, err := s.store.RecoveryBackup(ctx, userID)
	if err != nil {
		return Backup{}, err
	}
	return Backup{
		Blob:      b.Blob,
		KDFParams: b.KDFParams,
		Version:   b.Version,
		Revision:  b.Revision,
		UpdatedAt: b.UpdatedAt,
	}, nil
}

// Put crea o sustituye el backup (ver PutRecoveryBackup para la semantica de
// ExpectedRevision).
func (s *Service) Put(ctx context.Context, userID uuid.UUID, req PutRequest) (PutResult, error) {
	if err := validate(req); err != nil {
		return PutResult{}, err
	}
	saved, err := s.store.PutRecoveryBackup(ctx, store.RecoveryBackup{
		UserID:    userID,
		Blob:      req.Blob,
		KDFParams: req.KDFParams,
		Version:   req.Version,
	}, req.ExpectedRevision)
	if err != nil {
		return PutResult{}, err
	}
	return PutResult{Revision: saved.Revision, UpdatedAt: saved.UpdatedAt}, nil
}

func validate(req PutRequest) error {
	if n := len(req.Blob); n < MinBlobSize || n > MaxBlobSize {
		return invalid("blob must be between %d and %d bytes", MinBlobSize, MaxBlobSize)
	}
	if req.Version < 1 || req.Version > MaxFormatVersion {
		return invalid("version must be between 1 and %d", MaxFormatVersion)
	}
	if req.ExpectedRevision < 0 {
		return invalid("expected_revision must be >= 0")
	}
	if len(req.KDFParams) == 0 || len(req.KDFParams) > MaxKDFParamsSize {
		return invalid("kdf_params must be a JSON object of at most %d bytes", MaxKDFParamsSize)
	}
	// Debe ser un objeto JSON no vacio (sal, algoritmo, costes...). El servidor no
	// interpreta su contenido. "null" se deserializa a un mapa nil: se rechaza.
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(req.KDFParams, &obj); err != nil || len(obj) == 0 {
		return invalid("kdf_params must be a non-empty JSON object")
	}
	return nil
}
