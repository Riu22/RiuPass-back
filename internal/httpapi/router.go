// Package httpapi expone la API REST sobre net/http + chi.
package httpapi

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/httprate"

	"riupass/internal/auth"
	"riupass/internal/pairing"
	"riupass/internal/recovery"
)

type ctxKey struct{}

func principalFrom(ctx context.Context) (auth.Principal, bool) {
	p, ok := ctx.Value(ctxKey{}).(auth.Principal)
	return p, ok
}

// Services agrupa los servicios que usan los handlers (asi anadir uno nuevo no
// cambia la firma de NewRouter).
type Services struct {
	Auth     *auth.Service
	Recovery *recovery.Service
	Pairing  *pairing.Service
}

// NewRouter monta las rutas.
//
// IMPORTANTE (rate limiting por IP): httprate.LimitByIP lee cabeceras como
// X-Forwarded-For / X-Real-IP. En produccion el servidor debe ir detras de un
// proxy de confianza que las sobrescriba; si no, un cliente las puede falsear.
func NewRouter(log *slog.Logger, s Services) http.Handler {
	h := &handlers{log: log, svc: s.Auth, rec: s.Recovery, pair: s.Pairing}

	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(middleware.Recoverer)
	r.Use(requestLogger(log))

	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	r.Route("/v1", func(r chi.Router) {
		// Endpoints publicos de autenticacion, limitados por IP.
		r.Group(func(r chi.Router) {
			r.Use(httprate.LimitByIP(30, time.Minute))

			// Comprobar alias es enumerable por naturaleza: limite mas estricto.
			r.With(httprate.LimitByIP(10, time.Minute)).Get("/auth/alias/{alias}", h.aliasAvailable)
			r.Post("/auth/register", h.register)
			r.Post("/auth/challenge", h.challenge)
			r.Post("/auth/login", h.login)
			r.Post("/auth/refresh", h.refresh)
		})

		// Emparejamiento de dispositivo: publico, pero NO dentro del grupo de arriba
		// porque el sondeo (cada 1-2 s) agotaria su limite de 30/min.
		r.Group(func(r chi.Router) {
			r.With(httprate.LimitByIP(10, time.Minute)).Post("/pairing", h.createPairing)
			r.With(httprate.LimitByIP(120, time.Minute)).Post("/pairing/{id}/poll", h.pollPairing)
		})

		// Endpoints que exigen access token valido y dispositivo no revocado.
		r.Group(func(r chi.Router) {
			r.Use(h.requireAuth)

			r.Post("/auth/logout", h.logout)
			r.Get("/me", h.me)
			r.Get("/devices", h.listDevices)
			r.Delete("/devices/{id}", h.revokeDevice)

			// Backup cifrado de recuperacion (blob opaco). Limite por IP: es un
			// endpoint autenticado, pero el cuerpo de PUT puede ser grande.
			r.With(httprate.LimitByIP(30, time.Minute)).Get("/recovery/backup", h.getBackup)
			r.With(httprate.LimitByIP(30, time.Minute)).Put("/recovery/backup", h.putBackup)

			// El dispositivo de confianza deposita el paquete cifrado.
			r.With(httprate.LimitByIP(20, time.Minute)).Put("/pairing/{id}/bundle", h.putPairingBundle)
		})
	})

	return r
}

func (h *handlers) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || token == "" {
			writeError(w, http.StatusUnauthorized, "invalid_credentials", "missing bearer token")
			return
		}
		p, err := h.svc.Authenticate(r.Context(), token)
		if err != nil {
			fail(h.log, w, r, err)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, p)))
	})
}

// requestLogger registra metodo, patron de ruta y estado. Usa el PATRON de ruta
// (p. ej. /v1/auth/alias/{alias}), no la URL real, para no dejar aliases ni IDs
// en los logs.
func requestLogger(log *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
			start := time.Now()
			next.ServeHTTP(ww, r)

			route := "unmatched"
			if rc := chi.RouteContext(r.Context()); rc != nil && rc.RoutePattern() != "" {
				route = rc.RoutePattern()
			}
			log.Info("http",
				"method", r.Method,
				"route", route,
				"status", ww.Status(),
				"dur", time.Since(start),
				"req_id", middleware.GetReqID(r.Context()),
			)
		})
	}
}
