package main

import (
	"database/sql"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"os"
	"time"

	"API_09/internal/auth"
	"API_09/internal/handlers"
	"API_09/internal/middleware"
	"API_09/internal/models"

	_ "modernc.org/sqlite"
)

func main() {

	if err := os.MkdirAll("logs", 0o755); err != nil {
		log.Fatal("Erro ao criar a pasta de log: ", err)
	}

	logFile, err := os.OpenFile(middleware.RequestLogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		log.Fatal("Erro ao abrir o arquivo de log: ", err)
	}
	defer logFile.Close()

	requestLogger := slog.New(slog.NewJSONHandler(io.MultiWriter(logFile, os.Stdout), &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))

	dsn := "file:" + models.DBPath + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)"
	models.DB, err = sql.Open("sqlite", dsn)
	if err != nil {
		log.Fatal("Erro ao abrir o banco de dados: ", err)
	}

	models.DB.SetMaxOpenConns(1)

	defer func() {
		if models.DB != nil {
			_ = models.DB.Close()
		}
	}()

	if err := models.DB.Ping(); err != nil {
		log.Fatal("Erro ao conectar ao banco de dados (Ping falhou): ", err)
	}

	if err := auth.Setup(models.DB, requestLogger); err != nil {
		log.Fatal("Erro na inicialização da autenticação: ", err)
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
	mux.HandleFunc("GET /openapi.yaml", handlers.OpenAPI)
	mux.HandleFunc("GET /docs", handlers.Docs)

	mux.HandleFunc("POST /auth/login", middleware.RateLimitLogin(middleware.LimitBody(handlers.Login)))
	mux.HandleFunc("GET /auth/me", middleware.RequireAuth(handlers.Me))
	// 🚨 COMENTADO PARA DEPLOYMENT NO RENDER (EVITAR QUE TROQUEM A PASSWORD DO ADMIN)
	/* mux.HandleFunc("POST /auth/change-password", middleware.RequireAuth(
		middleware.LimitBody(handlers.ChangePassword),
	)) */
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
	// 🚨 COMENTADO PARA DEPLOYMENT NO RENDER (EVITAR QUE TROQUEM A PASSWORD DO ADMIN)
	/* mux.HandleFunc("POST /admin/users/{id}/reset-password", middleware.RequireRole(
		middleware.LimitBody(handlers.ResetUserPassword), models.RoleAdmin,
	)) */

	fmt.Println("Servidor ativo em: http://localhost:8080/")
	fmt.Println("Documentação em: http://localhost:8080/docs")
	fmt.Println("Log de requisições em:", middleware.RequestLogPath) // ⌛
	fmt.Println("Pressione CTRL + C no terminal para desligar o servidor.")

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	addr := "0.0.0.0:" + port

	srv := &http.Server{
		Addr:              addr,
		Handler:           middleware.CORS(middleware.RequestLog(requestLogger, mux)),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Fatal(srv.ListenAndServe())
}
