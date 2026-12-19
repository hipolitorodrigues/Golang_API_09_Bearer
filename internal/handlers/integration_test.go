/*
👤 Testes de integração ponta a ponta (httptest + SQLite temporário) da API:
  - Autenticação (/auth/login, /auth/me) e rate limiting por IP;
  - Administração de utilizadores (/admin/users/*) e proteção do último admin ativo (409);
  - Matriz RBAC em /carros e /reset (401, 403, 400, 201, 200);
  - Revogação imediata ao desativar utilizador (PATCH /admin/users/{id}/status);
  - POST /reset restaurando somente lista_carros a partir do backup e preservando users.
*/
package handlers_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"API_09/internal/auth"
	"API_09/internal/handlers"
	"API_09/internal/middleware"
	"API_09/internal/models"

	_ "modernc.org/sqlite"
)

const (
	testJWTSecret = "segredo-de-integracao-com-mais-de-32-bytes-ok!"
	testAdminUser = "admin"
	testAdminPass = "AdminSenhaForte123!"
)

func setupTestAPI(t *testing.T) http.Handler {
	t.Helper()

	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatalf("criar pasta data temporária: %v", err)
	}
	mainDBPath := filepath.Join(dataDir, "database_estudo_ii.db")
	bkpDBPath := filepath.Join(dir, filepath.FromSlash(models.DBBKPPath))

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("obter diretório atual: %v", err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("mudar para diretório temporário: %v", err)
	}

	bkpDB, err := sql.Open("sqlite", "file:"+filepath.ToSlash(bkpDBPath))
	if err != nil {
		_ = os.Chdir(origWD)
		t.Fatalf("abrir bkp db: %v", err)
	}
	_, err = bkpDB.Exec(`
		CREATE TABLE lista_carros (
			ID INTEGER PRIMARY KEY,
			Marca TEXT NOT NULL,
			Modelo TEXT NOT NULL,
			Ano INTEGER
		);
		INSERT INTO lista_carros (ID, Marca, Modelo, Ano) VALUES
			(1, 'Honda', 'Civic', 2026),
			(2, 'Renault', 'Clio', 2014);
	`)
	if err != nil {
		_ = bkpDB.Close()
		_ = os.Chdir(origWD)
		t.Fatalf("popular bkp db: %v", err)
	}
	if err := bkpDB.Close(); err != nil {
		_ = os.Chdir(origWD)
		t.Fatalf("fechar bkp db: %v", err)
	}

	dsn := "file:" + filepath.ToSlash(mainDBPath) +
		"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		_ = os.Chdir(origWD)
		t.Fatalf("abrir main db: %v", err)
	}
	db.SetMaxOpenConns(1)

	origDB := models.DB
	models.DB = db

	t.Cleanup(func() {
		models.DB = origDB
		_ = db.Close()
		if err := os.Chdir(origWD); err != nil {
			_ = os.Chdir(os.TempDir())
		}
	})

	auth.ConfigureJWT([]byte(testJWTSecret), "cars-api", "cars-api-clients", time.Hour)

	ctx := context.Background()
	if err := auth.Migrate(ctx, db); err != nil {
		t.Fatalf("migrar schema: %v", err)
	}
	if err := auth.EnsureBootstrapAdmin(ctx, db, testAdminUser, testAdminPass, nil); err != nil {
		t.Fatalf("bootstrap admin: %v", err)
	}
	if err := auth.ResetCarros(ctx, db, bkpDBPath); err != nil {
		t.Fatalf("carregar carros iniciais do backup: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", handlers.Home)
	mux.HandleFunc("GET /carros", handlers.Listar)
	mux.HandleFunc("GET /carros/{id}", handlers.Buscar)
	mux.HandleFunc("POST /carros", middleware.RequireRole(
		middleware.LimitBody(handlers.Adicionar), models.RoleEditor, models.RoleAdmin,
	))
	mux.HandleFunc("DELETE /carros/{id}", middleware.RequireRole(
		handlers.Deletar, models.RoleEditor, models.RoleAdmin,
	))
	mux.HandleFunc("PUT /carros/{id}", middleware.RequireRole(
		middleware.LimitBody(handlers.Atualizar), models.RoleEditor, models.RoleAdmin,
	))
	mux.HandleFunc("PATCH /carros/{id}", middleware.RequireRole(
		middleware.LimitBody(handlers.AtualizarParcial), models.RoleEditor, models.RoleAdmin,
	))
	mux.HandleFunc("POST /reset", middleware.RequireRole(handlers.Reset, models.RoleAdmin))

	mux.HandleFunc("POST /auth/login", middleware.RateLimitLogin(middleware.LimitBody(handlers.Login)))
	mux.HandleFunc("GET /auth/me", middleware.RequireAuth(handlers.Me))
	mux.HandleFunc("POST /auth/change-password", middleware.RequireAuth(
		middleware.LimitBody(handlers.ChangePassword),
	))
	mux.HandleFunc("GET /admin/users", middleware.RequireRole(handlers.ListUsers, models.RoleAdmin))
	mux.HandleFunc("POST /admin/users", middleware.RequireRole(
		middleware.LimitBody(handlers.CreateUser), models.RoleAdmin,
	))
	mux.HandleFunc("PATCH /admin/users/{id}/role", middleware.RequireRole(
		middleware.LimitBody(handlers.UpdateUserRole), models.RoleAdmin,
	))
	mux.HandleFunc("PATCH /admin/users/{id}/status", middleware.RequireRole(
		middleware.LimitBody(handlers.UpdateUserStatus), models.RoleAdmin,
	))
	mux.HandleFunc("POST /admin/users/{id}/reset-password", middleware.RequireRole(
		middleware.LimitBody(handlers.ResetUserPassword), models.RoleAdmin,
	))

	return middleware.CORS(mux)
}

func doJSON(t *testing.T, h http.Handler, method, target, token, remoteIP string, payload any) *httptest.ResponseRecorder {
	t.Helper()

	var body bytes.Buffer
	if payload != nil {
		if err := json.NewEncoder(&body).Encode(payload); err != nil {
			t.Fatalf("codificar payload JSON: %v", err)
		}
	}

	req := httptest.NewRequest(method, target, &body)
	req.RemoteAddr = remoteIP + ":12345"
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func decodeBody[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var out T
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decodificar resposta JSON (%s): %v", rec.Body.String(), err)
	}
	return out
}

func TestAuthRBACRevocationAndResetFlow(t *testing.T) {
	api := setupTestAPI(t)

	rec := doJSON(t, api, http.MethodPost, "/auth/login", "", "10.0.1.1", models.LoginRequest{
		Username: testAdminUser,
		Password: "SenhaErrada123!",
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("login com senha errada: esperado 401, obtido %d (%s)", rec.Code, rec.Body.String())
	}

	rec = doJSON(t, api, http.MethodPost, "/auth/login", "", "10.0.1.2", models.LoginRequest{
		Username: testAdminUser,
		Password: testAdminPass,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("login admin: esperado 200, obtido %d (%s)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control esperado no-store, obtido %q", got)
	}
	adminLogin := decodeBody[models.LoginResponse](t, rec)
	if adminLogin.AccessToken == "" || adminLogin.TokenType != "Bearer" || adminLogin.User.Role != models.RoleAdmin {
		t.Fatalf("LoginResponse inesperado: %+v", adminLogin)
	}
	adminToken := adminLogin.AccessToken
	adminID := adminLogin.User.ID

	rec = doJSON(t, api, http.MethodGet, "/auth/me", adminToken, "10.0.1.2", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /auth/me: esperado 200, obtido %d (%s)", rec.Code, rec.Body.String())
	}
	me := decodeBody[models.User](t, rec)
	if me.ID != adminID || me.Username != testAdminUser || me.Role != models.RoleAdmin {
		t.Fatalf("GET /auth/me inesperado: %+v", me)
	}

	rec = doJSON(t, api, http.MethodPatch, fmt.Sprintf("/admin/users/%d/role", adminID), adminToken, "10.0.1.2", models.UpdateUserRoleRequest{
		Role: models.RoleEditor,
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("rebaixar último admin: esperado 409, obtido %d (%s)", rec.Code, rec.Body.String())
	}

	falseVal := false
	rec = doJSON(t, api, http.MethodPatch, fmt.Sprintf("/admin/users/%d/status", adminID), adminToken, "10.0.1.2", models.UpdateUserStatusRequest{
		Active: &falseVal,
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("desativar último admin: esperado 409, obtido %d (%s)", rec.Code, rec.Body.String())
	}

	rec = doJSON(t, api, http.MethodPost, "/admin/users", adminToken, "10.0.1.2", models.CreateUserRequest{
		Username: "viewer1",
		Password: "ViewerSenha123!",
		Role:     models.RoleViewer,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("criar viewer1: esperado 201, obtido %d (%s)", rec.Code, rec.Body.String())
	}

	rec = doJSON(t, api, http.MethodPost, "/admin/users", adminToken, "10.0.1.2", models.CreateUserRequest{
		Username: "editor1",
		Password: "EditorSenha123!",
		Role:     models.RoleEditor,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("criar editor1: esperado 201, obtido %d (%s)", rec.Code, rec.Body.String())
	}
	editorUser := decodeBody[models.User](t, rec)

	rec = doJSON(t, api, http.MethodPost, "/auth/login", "", "10.0.1.3", models.LoginRequest{
		Username: "viewer1",
		Password: "ViewerSenha123!",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("login viewer1: esperado 200, obtido %d", rec.Code)
	}
	viewerToken := decodeBody[models.LoginResponse](t, rec).AccessToken

	rec = doJSON(t, api, http.MethodPost, "/auth/login", "", "10.0.1.4", models.LoginRequest{
		Username: "editor1",
		Password: "EditorSenha123!",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("login editor1: esperado 200, obtido %d", rec.Code)
	}
	editorToken := decodeBody[models.LoginResponse](t, rec).AccessToken

	rec = doJSON(t, api, http.MethodGet, "/carros", "", "10.0.1.5", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /carros público: esperado 200, obtido %d", rec.Code)
	}
	if carros := decodeBody[[]models.Carro](t, rec); len(carros) != 2 {
		t.Fatalf("esperados 2 carros iniciais, obtidos %d", len(carros))
	}

	rec = doJSON(t, api, http.MethodPost, "/carros", "", "10.0.1.5", models.Carro{Marca: "Fiat", Modelo: "Argo", Ano: 2022})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("POST /carros sem token: esperado 401, obtido %d", rec.Code)
	}
	if rec.Header().Get("WWW-Authenticate") != "Bearer" {
		t.Errorf("WWW-Authenticate esperado 'Bearer', obtido %q", rec.Header().Get("WWW-Authenticate"))
	}

	rec = doJSON(t, api, http.MethodPost, "/carros", viewerToken, "10.0.1.3", models.Carro{Marca: "Fiat", Modelo: "Argo", Ano: 2022})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST /carros como viewer: esperado 403, obtido %d", rec.Code)
	}

	rec = doJSON(t, api, http.MethodPost, "/carros", editorToken, "10.0.1.4", models.Carro{Marca: " ", Modelo: "Argo", Ano: 0})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /carros inválido: esperado 400, obtido %d", rec.Code)
	}

	rec = doJSON(t, api, http.MethodPost, "/carros", editorToken, "10.0.1.4", models.Carro{Marca: "Fiat", Modelo: "Argo", Ano: 2022})
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /carros como editor: esperado 201, obtido %d (%s)", rec.Code, rec.Body.String())
	}
	criado := decodeBody[models.Carro](t, rec)
	if criado.ID <= 0 || criado.Marca != "Fiat" {
		t.Fatalf("carro criado inesperado: %+v", criado)
	}

	rec = doJSON(t, api, http.MethodPost, "/reset", editorToken, "10.0.1.4", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST /reset como editor: esperado 403, obtido %d", rec.Code)
	}

	rec = doJSON(t, api, http.MethodPost, fmt.Sprintf("/admin/users/%d/reset-password", editorUser.ID), adminToken, "10.0.1.2", models.ResetPasswordRequest{
		NewPassword: "EditorNovaSenha999!",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("reset-password: esperado 200, obtido %d (%s)", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, api, http.MethodPost, "/auth/login", "", "10.0.1.6", models.LoginRequest{
		Username: "editor1",
		Password: "EditorSenha123!",
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("login com senha antiga após reset: esperado 401, obtido %d", rec.Code)
	}
	rec = doJSON(t, api, http.MethodPost, "/auth/login", "", "10.0.1.7", models.LoginRequest{
		Username: "editor1",
		Password: "EditorNovaSenha999!",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("login com nova senha: esperado 200, obtido %d", rec.Code)
	}
	editorToken = decodeBody[models.LoginResponse](t, rec).AccessToken

	rec = doJSON(t, api, http.MethodPatch, fmt.Sprintf("/admin/users/%d/status", editorUser.ID), adminToken, "10.0.1.2", models.UpdateUserStatusRequest{
		Active: &falseVal,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("desativar editor1: esperado 200, obtido %d (%s)", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, api, http.MethodPost, "/carros", editorToken, "10.0.1.4", models.Carro{Marca: "Ford", Modelo: "Ka", Ano: 2020})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("JWT de utilizador desativado em POST /carros: esperado 401 imediato, obtido %d", rec.Code)
	}
	rec = doJSON(t, api, http.MethodGet, "/auth/me", editorToken, "10.0.1.4", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("JWT de utilizador desativado em GET /auth/me: esperado 401 imediato, obtido %d", rec.Code)
	}

	rec = doJSON(t, api, http.MethodPost, "/reset", adminToken, "10.0.1.2", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /reset como admin: esperado 200, obtido %d (%s)", rec.Code, rec.Body.String())
	}

	rec = doJSON(t, api, http.MethodGet, "/carros", "", "10.0.1.2", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /carros após reset: esperado 200, obtido %d", rec.Code)
	}
	if carros := decodeBody[[]models.Carro](t, rec); len(carros) != 2 {
		t.Fatalf("após reset esperados 2 carros do backup, obtidos %d: %+v", len(carros), carros)
	}

	rec = doJSON(t, api, http.MethodGet, "/admin/users", adminToken, "10.0.1.2", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /admin/users após reset: esperado 200, obtido %d", rec.Code)
	}
	if users := decodeBody[[]models.User](t, rec); len(users) != 3 {
		t.Fatalf("tabela users deveria ser preservada após reset (3 utilizadores), obtidos %d", len(users))
	}
}

func TestLoginRateLimit(t *testing.T) {
	api := setupTestAPI(t)

	const rateLimitIP = "10.0.99.1"
	for i := 1; i <= 5; i++ {
		rec := doJSON(t, api, http.MethodPost, "/auth/login", "", rateLimitIP, models.LoginRequest{
			Username: "inexistente",
			Password: "SenhaQualquer123!",
		})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("tentativa %d: esperado 401, obtido %d", i, rec.Code)
		}
	}

	rec := doJSON(t, api, http.MethodPost, "/auth/login", "", rateLimitIP, models.LoginRequest{
		Username: "inexistente",
		Password: "SenhaQualquer123!",
	})
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("6ª tentativa seguida: esperado 429, obtido %d (%s)", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Errorf("esperado header Retry-After na resposta 429")
	}
}

func TestChangeOwnPassword(t *testing.T) {
	api := setupTestAPI(t)

	rec := doJSON(t, api, http.MethodPost, "/auth/login", "", "10.0.2.1", models.LoginRequest{
		Username: testAdminUser,
		Password: testAdminPass,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("login admin: esperado 200, obtido %d", rec.Code)
	}
	adminToken := decodeBody[models.LoginResponse](t, rec).AccessToken

	rec = doJSON(t, api, http.MethodPost, "/admin/users", adminToken, "10.0.2.1", models.CreateUserRequest{
		Username: "viewer_pw",
		Password: "SenhaInicial123!",
		Role:     models.RoleViewer,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("criar viewer_pw: esperado 201, obtido %d (%s)", rec.Code, rec.Body.String())
	}

	rec = doJSON(t, api, http.MethodPost, "/auth/login", "", "10.0.2.2", models.LoginRequest{
		Username: "viewer_pw",
		Password: "SenhaInicial123!",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("login viewer_pw: esperado 200, obtido %d", rec.Code)
	}
	viewerToken := decodeBody[models.LoginResponse](t, rec).AccessToken

	rec = doJSON(t, api, http.MethodPost, "/auth/change-password", viewerToken, "10.0.2.2", models.ChangePasswordRequest{
		CurrentPassword: "SenhaErrada999!",
		NewPassword:     "NovaSenhaSegura456!",
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("change-password com senha atual errada: esperado 401, obtido %d", rec.Code)
	}

	rec = doJSON(t, api, http.MethodPost, "/auth/change-password", viewerToken, "10.0.2.2", models.ChangePasswordRequest{
		CurrentPassword: "SenhaInicial123!",
		NewPassword:     "SenhaInicial123!",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("change-password igual à atual: esperado 400, obtido %d", rec.Code)
	}

	rec = doJSON(t, api, http.MethodPost, "/auth/change-password", viewerToken, "10.0.2.2", models.ChangePasswordRequest{
		CurrentPassword: "SenhaInicial123!",
		NewPassword:     "NovaSenhaSegura456!",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("change-password válido: esperado 200, obtido %d (%s)", rec.Code, rec.Body.String())
	}

	rec = doJSON(t, api, http.MethodPost, "/auth/login", "", "10.0.2.3", models.LoginRequest{
		Username: "viewer_pw",
		Password: "SenhaInicial123!",
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("login com senha antiga: esperado 401, obtido %d", rec.Code)
	}
	rec = doJSON(t, api, http.MethodPost, "/auth/login", "", "10.0.2.4", models.LoginRequest{
		Username: "viewer_pw",
		Password: "NovaSenhaSegura456!",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("login com nova senha: esperado 200, obtido %d", rec.Code)
	}
}
