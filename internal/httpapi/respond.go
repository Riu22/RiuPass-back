package httpapi

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"riupass/internal/auth"
	"riupass/internal/pairing"
	"riupass/internal/recovery"
)

type errorBody struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	var b errorBody
	b.Error.Code = code
	b.Error.Message = msg
	writeJSON(w, status, b)
}

const defaultBodyLimit = 64 << 10

// decodeJSON lee el cuerpo con el limite por defecto (64 KiB).
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	return decodeJSONLimit(w, r, dst, defaultBodyLimit)
}

// decodeJSONLimit lee el cuerpo con un limite de tamano y rechaza campos desconocidos.
func decodeJSONLimit(w http.ResponseWriter, r *http.Request, dst any, limit int64) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "request body too large")
			return false
		}
		writeError(w, http.StatusBadRequest, "bad_json", "malformed request body")
		return false
	}
	return true
}

// fail traduce errores del servicio a respuestas HTTP. Los errores internos se
// registran pero nunca se devuelven al cliente.
func fail(log *slog.Logger, w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, auth.ErrInvalidInput):
		writeError(w, http.StatusBadRequest, "invalid_input", err.Error())
	case errors.Is(err, auth.ErrInvalidCredentials):
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid credentials")
	case errors.Is(err, auth.ErrAliasTaken):
		writeError(w, http.StatusConflict, "alias_taken", "alias already taken")
	case errors.Is(err, pairing.ErrConflict):
		writeError(w, http.StatusConflict, "pairing_conflict", "pairing session already has a bundle")
	case errors.Is(err, recovery.ErrRevisionConflict):
		writeError(w, http.StatusConflict, "revision_conflict", "backup was modified elsewhere; fetch it again")
	case errors.Is(err, auth.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "not found")
	case errors.Is(err, auth.ErrRateLimited):
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
	default:
		log.Error("request failed", "err", err, "method", r.Method)
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
	}
}
