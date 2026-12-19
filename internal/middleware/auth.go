/*
👤 Middlewares de autenticação JWT, autorização por perfil (RBAC),
limite de payload (1 MB), rate limiting no login e validação de origem CORS.
Fica em arquivo separado no mesmo package middleware para manter middleware.go quase intocado.
*/
package middleware

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"API_09/internal/auth"
	"API_09/internal/models"

	"golang.org/x/time/rate"
)

const maxBodyBytes int64 = 1 << 20 // 1 MB

func RequireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		principal, ok := authenticateRequest(r)
		if !ok {
			unauthorized(w)
			return
		}
		ctx := auth.WithPrincipal(r.Context(), principal)
		next(w, r.WithContext(ctx))
	}
}

func RequireRole(next http.HandlerFunc, roles ...string) http.HandlerFunc {
	allowed := make(map[string]struct{}, len(roles))
	for _, role := range roles {
		if trimmed := strings.TrimSpace(role); trimmed != "" {
			allowed[trimmed] = struct{}{}
		}
	}

	return func(w http.ResponseWriter, r *http.Request) {
		principal, ok := authenticateRequest(r)
		if !ok {
			unauthorized(w)
			return
		}

		if _, permitted := allowed[principal.Role]; !permitted {
			models.ResponderJSON(w, http.StatusForbidden, models.ErroJSON{
				Mensagem: "Acesso negado. Permissão insuficiente para esta operação.",
			})
			return
		}

		ctx := auth.WithPrincipal(r.Context(), principal)
		next(w, r.WithContext(ctx))
	}
}

func LimitBody(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		next(w, r)
	}
}

func authenticateRequest(r *http.Request) (auth.Principal, bool) {
	token, ok := extractBearerToken(r.Header.Get("Authorization"))
	if !ok {
		return auth.Principal{}, false
	}

	claimsPrincipal, err := auth.ParseToken(token)
	if err != nil || models.DB == nil {
		return auth.Principal{}, false
	}

	var (
		username  string
		role      string
		activeInt int
	)
	err = models.DB.QueryRowContext(r.Context(), `
		SELECT username, role, active
		FROM users
		WHERE id = ?
		LIMIT 1
	`, claimsPrincipal.UserID).Scan(&username, &role, &activeInt)
	if err != nil || errors.Is(err, sql.ErrNoRows) || activeInt != 1 {
		return auth.Principal{}, false
	}

	return auth.Principal{
		UserID:   claimsPrincipal.UserID,
		Username: username,
		Role:     role,
	}, true
}

func extractBearerToken(header string) (string, bool) {
	header = strings.TrimSpace(header)
	if len(header) <= 7 || !strings.EqualFold(header[:7], "Bearer ") {
		return "", false
	}
	token := strings.TrimSpace(header[7:])
	return token, token != ""
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	models.ResponderJSON(w, http.StatusUnauthorized, models.ErroJSON{
		Mensagem: "Não autorizado. Informe um Bearer token válido.",
	})
}

func isOriginAllowed(origin string) bool {
	for _, allowed := range auth.AllowedOrigins() {
		if origin == allowed {
			return true
		}
	}
	return false
}

type ipVisitor struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

var (
	loginLimiterMu   sync.Mutex
	loginVisitors    = make(map[string]*ipVisitor)
	loginLastCleanup = time.Now()
)

func RateLimitLogin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r) // helper já existente em middleware.go
		if !getLoginLimiter(ip).Allow() {
			w.Header().Set("Retry-After", "60")
			models.ResponderJSON(w, http.StatusTooManyRequests, models.ErroJSON{
				Mensagem: "Muitas tentativas de login. Aguarde um momento e tente novamente.",
			})
			return
		}
		next(w, r)
	}
}

func getLoginLimiter(ip string) *rate.Limiter {
	loginLimiterMu.Lock()
	defer loginLimiterMu.Unlock()

	now := time.Now()
	if now.Sub(loginLastCleanup) > 5*time.Minute {
		for k, v := range loginVisitors {
			if now.Sub(v.lastSeen) > 10*time.Minute {
				delete(loginVisitors, k)
			}
		}
		loginLastCleanup = now
	}

	v, exists := loginVisitors[ip]
	if !exists {
		v = &ipVisitor{limiter: rate.NewLimiter(rate.Limit(5.0/60.0), 5)}
		loginVisitors[ip] = v
	}
	v.lastSeen = now
	return v.limiter
}
