/*
👤 Núcleo de autenticação própria + JWT (Bearer) + RBAC do PLANO_Login_JWT_ii:
  - Setup(db, logger): valida variáveis de ambiente (fail-fast), aplica schema.sql (//go:embed)
    e executa o bootstrap do primeiro utilizador admin;
  - Senhas: validação (8 chars .. 72 bytes), bcrypt custo 12 e DummyCompare (anti timing attack);
  - JWT (HS256): geração e validação estrita (WithValidMethods, iss, aud, exp, jti, leeway);
  - Context: transporte tipado do utilizador autenticado (Principal) no context.Context;
  - ResetCarros: restauração transacional somente da tabela lista_carros (preserva users).
*/
package auth

import (
	"context"
	"crypto/rand"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"API_09/internal/models"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

//go:embed schema.sql
var schemaSQL string

const (
	BcryptCost              = 12
	MinPasswordChars        = 8
	MinBootstrapPasswordLen = 12
	MaxPasswordBytes        = 72
	minJWTSecretBytes       = 32
	jwtLeeway               = 30 * time.Second
	defaultJWTIssuer        = "cars-api"
	defaultJWTAudience      = "cars-api-clients"
	defaultJWTTTL           = time.Hour
	defaultAllowedOrigins   = "http://localhost:8080,http://localhost:5500"
)

var (
	ErrInvalidToken     = errors.New("token inválido ou expirado")
	ErrPasswordTooShort = fmt.Errorf("a senha deve ter pelo menos %d caracteres", MinPasswordChars)
	ErrPasswordTooLong  = fmt.Errorf("a senha não pode exceder %d bytes", MaxPasswordBytes)
)

var (
	cfgMu          sync.RWMutex
	jwtSecret      []byte
	jwtIssuer      = defaultJWTIssuer
	jwtAudience    = defaultJWTAudience
	jwtTTL         = defaultJWTTTL
	allowedOrigins = []string{"http://localhost:8080", "http://localhost:5500"}
)

func Setup(db *sql.DB, logger *slog.Logger) error {
	if db == nil {
		return errors.New("conexão com o banco (models.DB) é nil")
	}

	secret := os.Getenv("JWT_SECRET")
	if len(strings.TrimSpace(secret)) < minJWTSecretBytes {
		return fmt.Errorf("JWT_SECRET é obrigatória e deve ter pelo menos %d bytes", minJWTSecretBytes)
	}

	ttl := defaultJWTTTL
	if rawTTL := strings.TrimSpace(os.Getenv("JWT_TTL")); rawTTL != "" {
		parsed, err := time.ParseDuration(rawTTL)
		if err != nil || parsed <= 0 {
			return fmt.Errorf("JWT_TTL inválida (%q): informe uma duração positiva (ex.: 30m, 1h)", rawTTL)
		}
		ttl = parsed
	}

	originsRaw := strings.TrimSpace(os.Getenv("ALLOWED_ORIGINS"))
	if originsRaw == "" {
		originsRaw = defaultAllowedOrigins
	}
	origins, err := parseOrigins(originsRaw)
	if err != nil {
		return err
	}

	ConfigureJWT([]byte(secret), defaultJWTIssuer, defaultJWTAudience, ttl)
	setAllowedOrigins(origins)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := Migrate(ctx, db); err != nil {
		return err
	}

	bootstrapUser := strings.TrimSpace(os.Getenv("ADMIN_BOOTSTRAP_USERNAME"))
	if bootstrapUser == "" {
		bootstrapUser = "admin"
	}
	bootstrapPass := os.Getenv("ADMIN_BOOTSTRAP_PASSWORD")

	if err := EnsureBootstrapAdmin(ctx, db, bootstrapUser, bootstrapPass, logger); err != nil {
		return err
	}

	return nil
}

func ConfigureJWT(secret []byte, issuer, audience string, ttl time.Duration) {
	cfgMu.Lock()
	defer cfgMu.Unlock()
	jwtSecret = append([]byte(nil), secret...)
	jwtIssuer = issuer
	jwtAudience = audience
	jwtTTL = ttl
}

func setAllowedOrigins(origins []string) {
	cfgMu.Lock()
	defer cfgMu.Unlock()
	allowedOrigins = append([]string(nil), origins...)
}

func AllowedOrigins() []string {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	return append([]string(nil), allowedOrigins...)
}

func Migrate(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("iniciar transação de migração: %w", err)
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, schemaSQL); err != nil {
		return fmt.Errorf("executar schema.sql: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("confirmar migração do schema: %w", err)
	}
	return nil
}

func EnsureBootstrapAdmin(ctx context.Context, db *sql.DB, username, password string, logger *slog.Logger) error {
	var adminCount int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(1) FROM users WHERE role = ?", models.RoleAdmin).Scan(&adminCount); err != nil {
		return fmt.Errorf("verificar existência de admin: %w", err)
	}
	if adminCount > 0 {
		return nil
	}

	username = strings.TrimSpace(username)
	if username == "" {
		return errors.New("ADMIN_BOOTSTRAP_USERNAME não pode ser vazio")
	}
	if password == "" {
		return errors.New("nenhum admin encontrado: defina ADMIN_BOOTSTRAP_PASSWORD (mín. 12 caracteres) no primeiro boot")
	}
	if utf8.RuneCountInString(password) < MinBootstrapPasswordLen {
		return fmt.Errorf("ADMIN_BOOTSTRAP_PASSWORD deve ter pelo menos %d caracteres", MinBootstrapPasswordLen)
	}

	hash, err := HashPassword(password)
	if err != nil {
		return fmt.Errorf("gerar hash da senha de bootstrap: %w", err)
	}

	if _, err := db.ExecContext(ctx, `
		INSERT INTO users (username, password_hash, role, active)
		VALUES (?, ?, ?, 1)
	`, username, hash, models.RoleAdmin); err != nil {
		return fmt.Errorf("inserir admin de bootstrap (%s): %w", username, err)
	}

	if logger != nil {
		logger.Info("bootstrap_admin_created", "username", username)
	}
	return nil
}

func parseOrigins(raw string) ([]string, error) {
	parts := strings.Split(raw, ",")
	origins := make([]string, 0, len(parts))
	for _, p := range parts {
		origin := strings.TrimSpace(p)
		if origin == "" {
			continue
		}
		if origin == "*" {
			return nil, errors.New("ALLOWED_ORIGINS não permite curinga '*' em produção")
		}
		u, err := url.Parse(origin)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			return nil, fmt.Errorf("origem inválida em ALLOWED_ORIGINS (%q): use esquema + host sem barra final", origin)
		}
		origins = append(origins, origin)
	}
	if len(origins) == 0 {
		return nil, errors.New("ALLOWED_ORIGINS deve conter ao menos uma origem válida")
	}
	return origins, nil
}

var (
	dummyHashOnce sync.Once
	dummyHash     []byte
)

func getDummyHash() []byte {
	dummyHashOnce.Do(func() {
		h, err := bcrypt.GenerateFromPassword([]byte("dummy-timing-guard-password"), BcryptCost)
		if err == nil {
			dummyHash = h
		}
	})
	return dummyHash
}

func ValidatePassword(password string) error {
	if utf8.RuneCountInString(password) < MinPasswordChars {
		return ErrPasswordTooShort
	}
	if len(password) > MaxPasswordBytes {
		return ErrPasswordTooLong
	}
	return nil
}

func HashPassword(password string) (string, error) {
	if err := ValidatePassword(password); err != nil {
		return "", err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), BcryptCost)
	if err != nil {
		return "", fmt.Errorf("gerar hash bcrypt: %w", err)
	}
	return string(hash), nil
}

func CheckPassword(hash, password string) bool {
	if hash == "" || password == "" || len(password) > MaxPasswordBytes {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

func DummyCompare(password string) {
	h := getDummyHash()
	if len(h) == 0 {
		return
	}
	candidate := password
	if len(candidate) > MaxPasswordBytes {
		candidate = candidate[:MaxPasswordBytes]
	}
	_ = bcrypt.CompareHashAndPassword(h, []byte(candidate))
}

type Principal struct {
	UserID   int64
	Username string
	Role     string
}

type CustomClaims struct {
	Username string `json:"username"`
	Role     string `json:"role"`
	jwt.RegisteredClaims
}

func GenerateToken(p Principal) (string, time.Time, error) {
	cfgMu.RLock()
	secret := append([]byte(nil), jwtSecret...)
	issuer := jwtIssuer
	audience := jwtAudience
	ttl := jwtTTL
	cfgMu.RUnlock()

	if len(secret) < minJWTSecretBytes {
		return "", time.Time{}, errors.New("JWT_SECRET não configurada")
	}
	if p.UserID <= 0 || strings.TrimSpace(p.Username) == "" || strings.TrimSpace(p.Role) == "" {
		return "", time.Time{}, errors.New("dados do principal incompletos para emissão do JWT")
	}

	jtiBytes := make([]byte, 16)
	if _, err := rand.Read(jtiBytes); err != nil {
		return "", time.Time{}, fmt.Errorf("gerar jti do JWT: %w", err)
	}

	now := time.Now().UTC()
	expiresAt := now.Add(ttl)

	claims := CustomClaims{
		Username: p.Username,
		Role:     p.Role,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    issuer,
			Audience:  jwt.ClaimStrings{audience},
			Subject:   strconv.FormatInt(p.UserID, 10),
			ID:        hex.EncodeToString(jtiBytes),
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
		},
	}

	signed, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(secret)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("assinar JWT: %w", err)
	}
	return signed, expiresAt, nil
}

func ParseToken(tokenString string) (Principal, error) {
	raw := strings.TrimSpace(tokenString)
	if raw == "" {
		return Principal{}, ErrInvalidToken
	}

	cfgMu.RLock()
	secret := append([]byte(nil), jwtSecret...)
	issuer := jwtIssuer
	audience := jwtAudience
	cfgMu.RUnlock()

	if len(secret) < minJWTSecretBytes {
		return Principal{}, ErrInvalidToken
	}

	var claims CustomClaims
	parsed, err := jwt.ParseWithClaims(
		raw,
		&claims,
		func(t *jwt.Token) (any, error) {
			return secret, nil
		},
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithIssuer(issuer),
		jwt.WithAudience(audience),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(jwtLeeway),
	)
	if err != nil || !parsed.Valid {
		return Principal{}, ErrInvalidToken
	}

	userID, err := strconv.ParseInt(claims.Subject, 10, 64)
	if err != nil || userID <= 0 || strings.TrimSpace(claims.Username) == "" || strings.TrimSpace(claims.Role) == "" {
		return Principal{}, ErrInvalidToken
	}

	return Principal{
		UserID:   userID,
		Username: claims.Username,
		Role:     claims.Role,
	}, nil
}

type principalContextKey struct{}

func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalContextKey{}, p)
}

func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalContextKey{}).(Principal)
	return p, ok
}

type carroBackupRow struct {
	ID     int
	Marca  string
	Modelo string
	Ano    sql.NullInt64
}

func ResetCarros(ctx context.Context, db *sql.DB, bkpPath string) error {
	if db == nil {
		return errors.New("conexão com o banco principal é nil")
	}
	if _, err := os.Stat(bkpPath); err != nil {
		return fmt.Errorf("verificar arquivo de backup (%s): %w", bkpPath, err)
	}

	params := url.Values{}
	params.Set("mode", "ro")
	params.Add("_pragma", "query_only(1)")
	params.Add("_pragma", "busy_timeout(5000)")
	bkpDSN := (&url.URL{
		Scheme:   "file",
		Opaque:   filepath.ToSlash(filepath.Clean(bkpPath)),
		RawQuery: params.Encode(),
	}).String()

	bkpDB, err := sql.Open("sqlite", bkpDSN)
	if err != nil {
		return fmt.Errorf("abrir backup sqlite: %w", err)
	}
	defer bkpDB.Close()

	rows, err := bkpDB.QueryContext(ctx, "SELECT ID, Marca, Modelo, Ano FROM lista_carros ORDER BY ID")
	if err != nil {
		return fmt.Errorf("consultar backup: %w", err)
	}
	defer rows.Close()

	var carros []carroBackupRow
	for rows.Next() {
		var c carroBackupRow
		if err := rows.Scan(&c.ID, &c.Marca, &c.Modelo, &c.Ano); err != nil {
			return fmt.Errorf("ler registro do backup: %w", err)
		}
		carros = append(carros, c)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterar registros do backup: %w", err)
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("iniciar transação de reset: %w", err)
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, "DELETE FROM lista_carros"); err != nil {
		return fmt.Errorf("limpar tabela lista_carros: %w", err)
	}

	stmt, err := tx.PrepareContext(ctx, "INSERT INTO lista_carros (ID, Marca, Modelo, Ano) VALUES (?, ?, ?, ?)")
	if err != nil {
		return fmt.Errorf("preparar insert de restauração: %w", err)
	}
	defer stmt.Close()

	for _, c := range carros {
		if _, err := stmt.ExecContext(ctx, c.ID, c.Marca, c.Modelo, c.Ano); err != nil {
			return fmt.Errorf("reinserir carro id=%d: %w", c.ID, err)
		}
	}

	return tx.Commit()
}
