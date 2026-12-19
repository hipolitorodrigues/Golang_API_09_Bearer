/*
👤 Handlers HTTP de autenticação (/auth/*) e administração de utilizadores (/admin/users/*).
Segue o mesmo padrão de funções simples do handlers.go (usando models.DB e models.ResponderJSON),
mantendo handlers.go quase 100% intocado.
*/
package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"API_09/internal/auth"
	"API_09/internal/models"
)

const sqliteTimestampLayout = "2006-01-02T15:04:05Z"

func Login(w http.ResponseWriter, r *http.Request) {
	setNoStore(w)

	var req models.LoginRequest
	if status, msg := decodeStrictJSON(r, &req); status != 0 {
		models.ResponderJSON(w, status, models.ErroJSON{Mensagem: msg})
		return
	}

	username := strings.TrimSpace(req.Username)
	if username == "" || req.Password == "" {
		models.ResponderJSON(w, http.StatusBadRequest, models.ErroJSON{Mensagem: "Informe username e password."})
		return
	}

	var (
		user         models.User
		passwordHash string
		activeInt    int
	)
	err := models.DB.QueryRowContext(r.Context(), `
		SELECT id, username, password_hash, role, active, created_at, updated_at
		FROM users
		WHERE username = ? COLLATE NOCASE
		LIMIT 1
	`, username).Scan(&user.ID, &user.Username, &passwordHash, &user.Role, &activeInt, &user.CreatedAt, &user.UpdatedAt)

	if errors.Is(err, sql.ErrNoRows) {
		auth.DummyCompare(req.Password)
		models.ResponderJSON(w, http.StatusUnauthorized, models.ErroJSON{Mensagem: "Credenciais inválidas."})
		return
	}
	if err != nil {
		models.ResponderJSON(w, http.StatusInternalServerError, models.ErroJSON{Mensagem: "Erro ao processar autenticação."})
		return
	}

	user.Active = activeInt == 1
	if !user.Active {
		auth.DummyCompare(req.Password)
		models.ResponderJSON(w, http.StatusUnauthorized, models.ErroJSON{Mensagem: "Credenciais inválidas."})
		return
	}

	if !auth.CheckPassword(passwordHash, req.Password) {
		models.ResponderJSON(w, http.StatusUnauthorized, models.ErroJSON{Mensagem: "Credenciais inválidas."})
		return
	}

	token, exp, err := auth.GenerateToken(auth.Principal{
		UserID:   user.ID,
		Username: user.Username,
		Role:     user.Role,
	})
	if err != nil {
		models.ResponderJSON(w, http.StatusInternalServerError, models.ErroJSON{Mensagem: "Erro ao emitir token de acesso."})
		return
	}

	expiresIn := max(int64(time.Until(exp).Seconds()), 1)
	models.ResponderJSON(w, http.StatusOK, models.LoginResponse{
		AccessToken: token,
		TokenType:   "Bearer",
		ExpiresIn:   expiresIn,
		User:        user,
	})
}

func Me(w http.ResponseWriter, r *http.Request) {
	setNoStore(w)

	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		models.ResponderJSON(w, http.StatusUnauthorized, models.ErroJSON{Mensagem: "Não autorizado."})
		return
	}

	user, found, err := findUserByID(r.Context(), principal.UserID)
	if err != nil {
		models.ResponderJSON(w, http.StatusInternalServerError, models.ErroJSON{Mensagem: "Erro ao consultar utilizador."})
		return
	}
	if !found || !user.Active {
		models.ResponderJSON(w, http.StatusUnauthorized, models.ErroJSON{Mensagem: "Utilizador inválido ou inativo."})
		return
	}

	models.ResponderJSON(w, http.StatusOK, user)
}

func ChangePassword(w http.ResponseWriter, r *http.Request) {
	setNoStore(w)

	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		models.ResponderJSON(w, http.StatusUnauthorized, models.ErroJSON{Mensagem: "Não autorizado."})
		return
	}

	var req models.ChangePasswordRequest
	if status, msg := decodeStrictJSON(r, &req); status != 0 {
		models.ResponderJSON(w, status, models.ErroJSON{Mensagem: msg})
		return
	}

	if req.CurrentPassword == "" || req.NewPassword == "" {
		models.ResponderJSON(w, http.StatusBadRequest, models.ErroJSON{Mensagem: "Informe current_password e new_password."})
		return
	}
	if req.CurrentPassword == req.NewPassword {
		models.ResponderJSON(w, http.StatusBadRequest, models.ErroJSON{Mensagem: "A nova senha deve ser diferente da senha atual."})
		return
	}

	var (
		passwordHash string
		activeInt    int
	)
	err := models.DB.QueryRowContext(r.Context(), `
		SELECT password_hash, active
		FROM users
		WHERE id = ?
		LIMIT 1
	`, principal.UserID).Scan(&passwordHash, &activeInt)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && activeInt != 1) {
		models.ResponderJSON(w, http.StatusUnauthorized, models.ErroJSON{Mensagem: "Utilizador inválido ou inativo."})
		return
	}
	if err != nil {
		models.ResponderJSON(w, http.StatusInternalServerError, models.ErroJSON{Mensagem: "Erro ao consultar utilizador."})
		return
	}

	if !auth.CheckPassword(passwordHash, req.CurrentPassword) {
		models.ResponderJSON(w, http.StatusUnauthorized, models.ErroJSON{Mensagem: "Senha atual incorreta."})
		return
	}

	newHash, err := auth.HashPassword(req.NewPassword)
	if err != nil {
		if errors.Is(err, auth.ErrPasswordTooShort) || errors.Is(err, auth.ErrPasswordTooLong) {
			models.ResponderJSON(w, http.StatusBadRequest, models.ErroJSON{Mensagem: err.Error()})
			return
		}
		models.ResponderJSON(w, http.StatusInternalServerError, models.ErroJSON{Mensagem: "Erro ao processar nova senha."})
		return
	}

	nowStr := time.Now().UTC().Format(sqliteTimestampLayout)
	if _, err := models.DB.ExecContext(r.Context(), `
		UPDATE users
		SET password_hash = ?, updated_at = ?
		WHERE id = ?
	`, newHash, nowStr, principal.UserID); err != nil {
		models.ResponderJSON(w, http.StatusInternalServerError, models.ErroJSON{Mensagem: "Erro ao atualizar senha."})
		return
	}

	models.ResponderJSON(w, http.StatusOK, map[string]string{
		"mensagem": "Senha alterada com sucesso.",
	})
}

func ListUsers(w http.ResponseWriter, r *http.Request) {
	setNoStore(w)

	rows, err := models.DB.QueryContext(r.Context(), `
		SELECT id, username, role, active, created_at, updated_at
		FROM users
		ORDER BY id
	`)
	if err != nil {
		models.ResponderJSON(w, http.StatusInternalServerError, models.ErroJSON{Mensagem: "Erro ao consultar utilizadores."})
		return
	}
	defer rows.Close()

	users := []models.User{}
	for rows.Next() {
		var (
			u         models.User
			activeInt int
		)
		if err := rows.Scan(&u.ID, &u.Username, &u.Role, &activeInt, &u.CreatedAt, &u.UpdatedAt); err != nil {
			models.ResponderJSON(w, http.StatusInternalServerError, models.ErroJSON{Mensagem: "Erro ao ler utilizadores."})
			return
		}
		u.Active = activeInt == 1
		users = append(users, u)
	}
	if err := rows.Err(); err != nil {
		models.ResponderJSON(w, http.StatusInternalServerError, models.ErroJSON{Mensagem: "Erro ao ler utilizadores."})
		return
	}

	models.ResponderJSON(w, http.StatusOK, users)
}

func CreateUser(w http.ResponseWriter, r *http.Request) {
	setNoStore(w)

	var req models.CreateUserRequest
	if status, msg := decodeStrictJSON(r, &req); status != 0 {
		models.ResponderJSON(w, status, models.ErroJSON{Mensagem: msg})
		return
	}

	username := strings.TrimSpace(req.Username)
	role := strings.TrimSpace(req.Role)

	if errMsg := validateUsername(username); errMsg != "" {
		models.ResponderJSON(w, http.StatusBadRequest, models.ErroJSON{Mensagem: errMsg})
		return
	}
	if !models.IsValidRole(role) {
		models.ResponderJSON(w, http.StatusBadRequest, models.ErroJSON{Mensagem: "Role inválido. Use: viewer, editor ou admin."})
		return
	}

	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		if errors.Is(err, auth.ErrPasswordTooShort) || errors.Is(err, auth.ErrPasswordTooLong) {
			models.ResponderJSON(w, http.StatusBadRequest, models.ErroJSON{Mensagem: err.Error()})
			return
		}
		models.ResponderJSON(w, http.StatusInternalServerError, models.ErroJSON{Mensagem: "Erro ao processar senha."})
		return
	}

	result, err := models.DB.ExecContext(r.Context(), `
		INSERT INTO users (username, password_hash, role, active)
		VALUES (?, ?, ?, 1)
	`, username, hash, role)
	if err != nil {
		if isUniqueConstraintError(err) {
			models.ResponderJSON(w, http.StatusConflict, models.ErroJSON{Mensagem: "Já existe um utilizador com esse username."})
			return
		}
		models.ResponderJSON(w, http.StatusInternalServerError, models.ErroJSON{Mensagem: "Erro ao criar utilizador."})
		return
	}

	newID, _ := result.LastInsertId()
	created, found, err := findUserByID(r.Context(), newID)
	if err != nil || !found {
		models.ResponderJSON(w, http.StatusInternalServerError, models.ErroJSON{Mensagem: "Utilizador criado, mas falhou ao consultar registro."})
		return
	}

	models.ResponderJSON(w, http.StatusCreated, created)
}

func UpdateUserRole(w http.ResponseWriter, r *http.Request) {
	setNoStore(w)

	userID, ok := parsePathID(r.PathValue("id"))
	if !ok {
		models.ResponderJSON(w, http.StatusBadRequest, models.ErroJSON{Mensagem: "ID inválido! Digite um número inteiro positivo."})
		return
	}

	var req models.UpdateUserRoleRequest
	if status, msg := decodeStrictJSON(r, &req); status != 0 {
		models.ResponderJSON(w, status, models.ErroJSON{Mensagem: msg})
		return
	}

	newRole := strings.TrimSpace(req.Role)
	if !models.IsValidRole(newRole) {
		models.ResponderJSON(w, http.StatusBadRequest, models.ErroJSON{Mensagem: "Role inválido. Use: viewer, editor ou admin."})
		return
	}

	tx, err := models.DB.BeginTx(r.Context(), nil)
	if err != nil {
		models.ResponderJSON(w, http.StatusInternalServerError, models.ErroJSON{Mensagem: "Erro ao atualizar perfil."})
		return
	}
	defer tx.Rollback()

	var (
		currentRole string
		activeInt   int
	)
	err = tx.QueryRowContext(r.Context(), `SELECT role, active FROM users WHERE id = ? LIMIT 1`, userID).Scan(&currentRole, &activeInt)
	if errors.Is(err, sql.ErrNoRows) {
		models.ResponderJSON(w, http.StatusNotFound, models.ErroJSON{Mensagem: "Utilizador não encontrado."})
		return
	}
	if err != nil {
		models.ResponderJSON(w, http.StatusInternalServerError, models.ErroJSON{Mensagem: "Erro ao consultar utilizador."})
		return
	}

	if currentRole == models.RoleAdmin && activeInt == 1 && newRole != models.RoleAdmin {
		activeAdmins, err := countActiveAdmins(r.Context(), tx)
		if err != nil {
			models.ResponderJSON(w, http.StatusInternalServerError, models.ErroJSON{Mensagem: "Erro ao validar administradores."})
			return
		}
		if activeAdmins <= 1 {
			models.ResponderJSON(w, http.StatusConflict, models.ErroJSON{Mensagem: "Não é permitido rebaixar o último administrador ativo."})
			return
		}
	}

	nowStr := time.Now().UTC().Format(sqliteTimestampLayout)
	if _, err := tx.ExecContext(r.Context(), `UPDATE users SET role = ?, updated_at = ? WHERE id = ?`, newRole, nowStr, userID); err != nil {
		models.ResponderJSON(w, http.StatusInternalServerError, models.ErroJSON{Mensagem: "Erro ao atualizar perfil do utilizador."})
		return
	}
	if err := tx.Commit(); err != nil {
		models.ResponderJSON(w, http.StatusInternalServerError, models.ErroJSON{Mensagem: "Erro ao confirmar atualização de perfil."})
		return
	}

	updated, _, err := findUserByID(r.Context(), userID)
	if err != nil {
		models.ResponderJSON(w, http.StatusInternalServerError, models.ErroJSON{Mensagem: "Perfil atualizado, mas falhou ao recarregar utilizador."})
		return
	}

	models.ResponderJSON(w, http.StatusOK, updated)
}

func UpdateUserStatus(w http.ResponseWriter, r *http.Request) {
	setNoStore(w)

	userID, ok := parsePathID(r.PathValue("id"))
	if !ok {
		models.ResponderJSON(w, http.StatusBadRequest, models.ErroJSON{Mensagem: "ID inválido! Digite um número inteiro positivo."})
		return
	}

	var req models.UpdateUserStatusRequest
	if status, msg := decodeStrictJSON(r, &req); status != 0 {
		models.ResponderJSON(w, status, models.ErroJSON{Mensagem: msg})
		return
	}
	if req.Active == nil {
		models.ResponderJSON(w, http.StatusBadRequest, models.ErroJSON{Mensagem: "Informe o campo booleano active (true ou false)."})
		return
	}

	tx, err := models.DB.BeginTx(r.Context(), nil)
	if err != nil {
		models.ResponderJSON(w, http.StatusInternalServerError, models.ErroJSON{Mensagem: "Erro ao atualizar status."})
		return
	}
	defer tx.Rollback()

	var (
		currentRole   string
		currentActive int
	)
	err = tx.QueryRowContext(r.Context(), `SELECT role, active FROM users WHERE id = ? LIMIT 1`, userID).Scan(&currentRole, &currentActive)
	if errors.Is(err, sql.ErrNoRows) {
		models.ResponderJSON(w, http.StatusNotFound, models.ErroJSON{Mensagem: "Utilizador não encontrado."})
		return
	}
	if err != nil {
		models.ResponderJSON(w, http.StatusInternalServerError, models.ErroJSON{Mensagem: "Erro ao consultar utilizador."})
		return
	}

	if !*req.Active && currentRole == models.RoleAdmin && currentActive == 1 {
		activeAdmins, err := countActiveAdmins(r.Context(), tx)
		if err != nil {
			models.ResponderJSON(w, http.StatusInternalServerError, models.ErroJSON{Mensagem: "Erro ao validar administradores."})
			return
		}
		if activeAdmins <= 1 {
			models.ResponderJSON(w, http.StatusConflict, models.ErroJSON{Mensagem: "Não é permitido desativar o último administrador ativo."})
			return
		}
	}

	activeInt := 0
	if *req.Active {
		activeInt = 1
	}
	nowStr := time.Now().UTC().Format(sqliteTimestampLayout)
	if _, err := tx.ExecContext(r.Context(), `UPDATE users SET active = ?, updated_at = ? WHERE id = ?`, activeInt, nowStr, userID); err != nil {
		models.ResponderJSON(w, http.StatusInternalServerError, models.ErroJSON{Mensagem: "Erro ao atualizar status do utilizador."})
		return
	}
	if err := tx.Commit(); err != nil {
		models.ResponderJSON(w, http.StatusInternalServerError, models.ErroJSON{Mensagem: "Erro ao confirmar atualização de status."})
		return
	}

	updated, _, err := findUserByID(r.Context(), userID)
	if err != nil {
		models.ResponderJSON(w, http.StatusInternalServerError, models.ErroJSON{Mensagem: "Status atualizado, mas falhou ao recarregar utilizador."})
		return
	}

	models.ResponderJSON(w, http.StatusOK, updated)
}

func ResetUserPassword(w http.ResponseWriter, r *http.Request) {
	setNoStore(w)

	userID, ok := parsePathID(r.PathValue("id"))
	if !ok {
		models.ResponderJSON(w, http.StatusBadRequest, models.ErroJSON{Mensagem: "ID inválido! Digite um número inteiro positivo."})
		return
	}

	var req models.ResetPasswordRequest
	if status, msg := decodeStrictJSON(r, &req); status != 0 {
		models.ResponderJSON(w, status, models.ErroJSON{Mensagem: msg})
		return
	}

	hash, err := auth.HashPassword(req.NewPassword)
	if err != nil {
		if errors.Is(err, auth.ErrPasswordTooShort) || errors.Is(err, auth.ErrPasswordTooLong) {
			models.ResponderJSON(w, http.StatusBadRequest, models.ErroJSON{Mensagem: err.Error()})
			return
		}
		models.ResponderJSON(w, http.StatusInternalServerError, models.ErroJSON{Mensagem: "Erro ao processar nova senha."})
		return
	}

	nowStr := time.Now().UTC().Format(sqliteTimestampLayout)
	res, err := models.DB.ExecContext(r.Context(), `UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?`, hash, nowStr, userID)
	if err != nil {
		models.ResponderJSON(w, http.StatusInternalServerError, models.ErroJSON{Mensagem: "Erro ao atualizar senha."})
		return
	}

	affected, _ := res.RowsAffected()
	if affected == 0 {
		models.ResponderJSON(w, http.StatusNotFound, models.ErroJSON{Mensagem: "Utilizador não encontrado."})
		return
	}

	models.ResponderJSON(w, http.StatusOK, map[string]string{
		"mensagem": "Senha redefinida com sucesso.",
	})
}

func findUserByID(ctx context.Context, userID int64) (models.User, bool, error) {
	var (
		u         models.User
		activeInt int
	)
	err := models.DB.QueryRowContext(ctx, `
		SELECT id, username, role, active, created_at, updated_at
		FROM users
		WHERE id = ?
		LIMIT 1
	`, userID).Scan(&u.ID, &u.Username, &u.Role, &activeInt, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return models.User{}, false, nil
	}
	if err != nil {
		return models.User{}, false, err
	}
	u.Active = activeInt == 1
	return u, true, nil
}

func countActiveAdmins(ctx context.Context, tx *sql.Tx) (int, error) {
	var total int
	err := tx.QueryRowContext(ctx, `SELECT COUNT(1) FROM users WHERE role = ? AND active = 1`, models.RoleAdmin).Scan(&total)
	return total, err
}

func parsePathID(raw string) (int64, bool) {
	id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	return id, err == nil && id > 0
}

func validateUsername(username string) string {
	n := utf8.RuneCountInString(username)
	if n < 3 || n > 64 {
		return "O username deve ter entre 3 e 64 caracteres."
	}
	if strings.ContainsAny(username, " \t\r\n") {
		return "O username não pode conter espaços."
	}
	return ""
}

func isUniqueConstraintError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique") || strings.Contains(msg, "constraint failed")
}

func setNoStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
}

func decodeStrictJSON(r *http.Request, dst any) (int, string) {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()

	if err := dec.Decode(dst); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			return http.StatusRequestEntityTooLarge, "Corpo da requisição excede o tamanho máximo permitido."
		}
		return http.StatusBadRequest, "Formato de JSON inválido ou contém campos não permitidos."
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return http.StatusBadRequest, "Envie apenas um único objeto JSON válido."
	}
	return 0, ""
}
