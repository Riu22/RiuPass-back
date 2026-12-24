package httpapi

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"riupass/internal/auth"
	"riupass/internal/pairing"
	"riupass/internal/recovery"
)

type handlers struct {
	log  *slog.Logger
	svc  *auth.Service
	rec  *recovery.Service
	pair *pairing.Service
}

// maxBackupBody: el blob admite 512 KiB y viaja en base64 (x4/3) dentro del JSON.
const maxBackupBody = 1 << 20

// ---- Publicos -------------------------------------------------------------

func (h *handlers) aliasAvailable(w http.ResponseWriter, r *http.Request) {
	ok, err := h.svc.AliasAvailable(r.Context(), chi.URLParam(r, "alias"))
	if err != nil {
		fail(h.log, w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"available": ok})
}

func (h *handlers) register(w http.ResponseWriter, r *http.Request) {
	var req auth.RegisterRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	sess, err := h.svc.Register(r.Context(), req)
	if err != nil {
		fail(h.log, w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, sess)
}

func (h *handlers) challenge(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Alias string `json:"alias"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	ch, err := h.svc.Challenge(r.Context(), req.Alias)
	if err != nil {
		fail(h.log, w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, ch)
}

func (h *handlers) login(w http.ResponseWriter, r *http.Request) {
	var req auth.LoginRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	sess, err := h.svc.Login(r.Context(), req)
	if err != nil {
		fail(h.log, w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, sess)
}

func (h *handlers) refresh(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RefreshToken string `json:"refresh_token"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	sess, err := h.svc.Refresh(r.Context(), req.RefreshToken)
	if err != nil {
		fail(h.log, w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, sess)
}

// ---- Autenticados ---------------------------------------------------------

func (h *handlers) logout(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	if err := h.svc.RevokeDevice(r.Context(), p.UserID, p.DeviceID); err != nil {
		fail(h.log, w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *handlers) me(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	u, err := h.svc.Me(r.Context(), p.UserID)
	if err != nil {
		fail(h.log, w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		ID                 uuid.UUID `json:"id"`
		Alias              string    `json:"alias"`
		IdentityX25519Pub  []byte    `json:"identity_x25519_pub"`
		IdentityEd25519Pub []byte    `json:"identity_ed25519_pub"`
		CreatedAt          time.Time `json:"created_at"`
	}{u.ID, u.Alias, u.IdentityX25519Pub, u.IdentityEd25519Pub, u.CreatedAt})
}

type deviceView struct {
	ID         uuid.UUID `json:"id"`
	Platform   string    `json:"platform"`
	Name       string    `json:"name"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	Current    bool      `json:"current"`
}

func (h *handlers) listDevices(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	devs, err := h.svc.Devices(r.Context(), p.UserID)
	if err != nil {
		fail(h.log, w, r, err)
		return
	}
	out := make([]deviceView, 0, len(devs))
	for _, d := range devs {
		out = append(out, deviceView{
			ID: d.ID, Platform: d.Platform, Name: d.Name,
			CreatedAt: d.CreatedAt, LastSeenAt: d.LastSeenAt,
			Current: d.ID == p.DeviceID,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": out})
}

func (h *handlers) revokeDevice(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_input", "invalid device id")
		return
	}
	if err := h.svc.RevokeDevice(r.Context(), p.UserID, id); err != nil {
		fail(h.log, w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- Backup de recuperacion ----------------------------------------------

func (h *handlers) getBackup(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	b, err := h.rec.Get(r.Context(), p.UserID)
	if err != nil {
		fail(h.log, w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, b)
}

func (h *handlers) putBackup(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	var req recovery.PutRequest
	if !decodeJSONLimit(w, r, &req, maxBackupBody) {
		return
	}
	res, err := h.rec.Put(r.Context(), p.UserID, req)
	if err != nil {
		fail(h.log, w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// ---- Emparejamiento de dispositivos ---------------------------------------

// maxBundleBody: el paquete admite 8 KiB y viaja en base64 dentro del JSON.
const maxBundleBody = 16 << 10

// createPairing: publico. Lo llama el dispositivo NUEVO, que aun no tiene sesion.
func (h *handlers) createPairing(w http.ResponseWriter, r *http.Request) {
	sess, err := h.pair.Create(r.Context())
	if err != nil {
		fail(h.log, w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, sess)
}

// putPairingBundle: autenticado. Lo llama el dispositivo de CONFIANZA.
func (h *handlers) putPairingBundle(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Bundle []byte `json:"bundle"`
	}
	if !decodeJSONLimit(w, r, &req, maxBundleBody) {
		return
	}
	if err := h.pair.PutBundle(r.Context(), chi.URLParam(r, "id"), req.Bundle); err != nil {
		fail(h.log, w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// pollPairing: publico, protegido por el poll_token. POST (no GET) para que el
// token viaje en el cuerpo y no en la URL, y porque entregar el paquete consume
// la sesion.
func (h *handlers) pollPairing(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PollToken string `json:"poll_token"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	res, err := h.pair.Poll(r.Context(), chi.URLParam(r, "id"), req.PollToken)
	if err != nil {
		fail(h.log, w, r, err)
		return
	}
	status := http.StatusOK
	if res.Status == "pending" {
		status = http.StatusAccepted
	}
	writeJSON(w, status, res)
}
