# Documentação Técnica — API de Carros (`API_09`)

*API REST em Go com SQLite, Login próprio + JWT (`Authorization: Bearer`), RBAC, OpenAPI/Swagger UI, logging estruturado e CORS restrito*

**Pasta do projeto:** `ESTUDOS_11-REST_API_09-Login_mais_JWT`  
**Módulo Go:** `API_09` (Go 1.27.1)

---

## 1. Visão geral

Esta aplicação expõe uma **API REST** para **consulta e gestão de carros** persistidos em **SQLite**, com **autenticação própria via JWT (`HS256`, header `Authorization: Bearer`)**, **controle de acesso por perfil (RBAC)**, contrato **OpenAPI 3.0**, página **`/docs`** com **Swagger UI**, log estruturado em JSON e middleware **CORS** baseado em lista explícita de origens (`ALLOWED_ORIGINS`).

A implementação segue a filosofia de **mínima intervenção nos arquivos `.go` originais** (`models.go` permaneceu 100% intocado; `handlers.go`, `middleware.go` e `cmd/api/main.go` receberam apenas ajustes cirúrgicos), concentrando o código de autenticação e administração em arquivos dedicados.

### 1.1 Matriz de rotas e permissões (RBAC)

| Ação | Método e rota | Acesso / Perfil |
| :--- | :--- | :--- |
| Página inicial (texto) | `GET /` | Público |
| Listar carros (filtro opcional `?marca=`) | `GET /carros` | Público |
| Buscar carro por ID | `GET /carros/{id}` | Público |
| Especificação OpenAPI | `GET /openapi.yaml` | Público |
| Swagger UI | `GET /docs` | Público |
| Login (emissão de JWT `Bearer`) | `POST /auth/login` | Público *(rate limit por IP + limite 1 MB)* |
| Dados do utilizador autenticado | `GET /auth/me` | `viewer`, `editor`, `admin` |
| Alterar a própria senha | `POST /auth/change-password` | `viewer`, `editor`, `admin` |
| Criar carro | `POST /carros` | `editor`, `admin` |
| Atualização completa de carro | `PUT /carros/{id}` | `editor`, `admin` |
| Atualização parcial de carro | `PATCH /carros/{id}` | `editor`, `admin` |
| Remover carro | `DELETE /carros/{id}` | `editor`, `admin` |
| Restaurar apenas `lista_carros` do backup | `POST /reset` | `admin` |
| Listar utilizadores | `GET /admin/users` | `admin` |
| Criar utilizador | `POST /admin/users` | `admin` |
| Alterar perfil (`role`) de utilizador | `PATCH /admin/users/{id}/role` | `admin` |
| Ativar / desativar utilizador | `PATCH /admin/users/{id}/status` | `admin` |
| Redefinir senha de utilizador | `POST /admin/users/{id}/reset-password` | `admin` |

---

## 2. Stack e dependências

| Camada | Tecnologia | Versão / Observação |
| :--- | :--- | :--- |
| Linguagem | Go | `1.27.1` (`module API_09`) |
| HTTP | `net/http` + `http.ServeMux` | Rotas Go 1.22+ (`"GET /carros"`, `{id}`) + `&http.Server` com timeouts |
| Banco | SQLite | `modernc.org/sqlite` v1.64.0 (puro Go, sem CGO) |
| JWT | `github.com/golang-jwt/jwt/v5` | v5.4.0 (`HS256` com validação estrita) |
| Senhas | `golang.org/x/crypto/bcrypt` | v0.62.0 (custo `12`, 8 chars .. 72 bytes + `DummyCompare`) |
| Rate limiting | `golang.org/x/time/rate` | v0.16.0 (`5 req/min`, burst `5` por IP em `POST /auth/login`) |
| Contrato | OpenAPI 3.0.3 | `internal/handlers/openapi.yaml` embutido via `//go:embed` |
| Docs interativas | Swagger UI 5 (CDN unpkg) | HTML servido em `handlers.Docs` com `persistAuthorization: true` |
| Logs | `log/slog` + JSON | `logs/api-carros.log` + `stdout` |

Não há framework web externo: toda a composição de handlers e middlewares é explícita na biblioteca padrão.

---

## 3. Estrutura do repositório

```text
ESTUDOS_11-REST_API_09-Login_mais_JWT/
├── cmd/api/
│   └── main.go                            # Boot: logs, SQLite PRAGMAs, auth.Setup, ServeMux, http.Server
├── internal/
│   ├── auth/
│   │   ├── schema.sql                     # DDL de lista_carros e users (embutido via //go:embed)
│   │   ├── auth.go                        # Setup (env + migrate + bootstrap), bcrypt, JWT, context e ResetCarros
│   │   └── auth_test.go                   # Testes unitários de senhas, JWT e Principal no context
│   ├── handlers/
│   │   ├── handlers.go                    # Handlers de carros, OpenAPI, Docs e Reset (quase intocado)
│   │   ├── auth_handlers.go               # Handlers /auth/* e /admin/users/* + decodeStrictJSON
│   │   ├── integration_test.go            # Testes HTTP ponta a ponta (httptest + SQLite temporário)
│   │   └── openapi.yaml                   # Contrato OpenAPI 3.0.3 com BearerAuth
│   ├── middleware/
│   │   ├── middleware.go                  # RequestLog (intocado) e CORS (ALLOWED_ORIGINS + Authorization)
│   │   └── auth.go                        # RequireAuth, RequireRole, LimitBody (1 MB) e RateLimitLogin
│   └── models/
│       ├── models.go                      # 100% intocado: DB, DBPath, DBBKPPath, Carro, ErroJSON, ResponderJSON
│       └── auth_models.go                 # Constantes RBAC, User e DTOs de Auth/Admin
├── data/
│   ├── database_estudo_ii.db              # Banco SQLite ativo (lista_carros + users)
│   └── database_estudo_ii-BKP.db          # Backup somente leitura usado em POST /reset
├── logs/
│   └── api-carros.log                     # Log estruturado JSON (criado em runtime)
├── UI_for_API_localhost/                 # UI estática local (Tailwind + HTMX + Mustache + JS vanilla)
├── README.md / README_pt.md               # Guias de execução e testes
├── go.mod / go.sum
└── DOCUMENTACAO_TECNICA_API_09.md         # Este documento
```

**Importante:** inicie a API a partir da **raiz do projeto**, onde ficam `data/` e `logs/`.

---

## 4. Arquitetura em tempo de execução

### 4.1 Diagrama de camadas

```mermaid
flowchart TB
    subgraph Clientes
        UI["UI Local (localhost:5500)"]
        BrowserDocs["Swagger UI (/docs)"]
        Postman["Postman / curl"]
    end

    subgraph ServidorGo["Processo Go (cmd/api/main.go)"]
        CORS["middleware.CORS (ALLOWED_ORIGINS)"]
        ReqLog["middleware.RequestLog (slog JSON)"]
        Mux["http.ServeMux"]
        RouteMW["RequireAuth / RequireRole / LimitBody / RateLimitLogin"]
        H["handlers.* (carros, auth, admin)"]
        A["internal/auth (JWT, bcrypt, ResetCarros)"]
        M["models.DB + ResponderJSON"]
    end

    subgraph Persistencia
        SQLite["SQLite (lista_carros + users)"]
        BKP["database_estudo_ii-BKP.db (mode=ro)"]
    end

    UI --> CORS
    BrowserDocs --> CORS
    Postman --> CORS
    CORS --> ReqLog --> Mux --> RouteMW --> H
    RouteMW --> A
    RouteMW --> M
    H --> A
    H --> M --> SQLite
    A -->|"POST /reset (transação)"| BKP
```

### 4.2 Encadeamento de middlewares

- **Globais (`cmd/api/main.go`):** `middleware.CORS(middleware.RequestLog(requestLogger, mux))`
  1. `CORS`: valida `Origin` contra `ALLOWED_ORIGINS`, libera `Content-Type, Authorization` e responde `OPTIONS` com `204 No Content`.
  2. `RequestLog`: propaga ou gera `X-Request-ID` e grava log JSON (`request_id`, `method`, `path`, `status`, `duration_ms`, `ip`).
- **Por rota:**
  - `POST /auth/login`: `RateLimitLogin → LimitBody → handlers.Login`
  - `GET /auth/me`: `RequireAuth → handlers.Me`
  - `POST /auth/change-password`: `RequireAuth → LimitBody → handlers.ChangePassword`
  - `POST/PUT/PATCH /carros*`: `RequireRole(LimitBody(handler), editor, admin)`
  - `DELETE /carros/{id}`: `RequireRole(handlers.Deletar, editor, admin)`
  - `POST /reset` e `GET /admin/users`: `RequireRole(handler, admin)`
  - `POST/PATCH /admin/users*`: `RequireRole(LimitBody(handler), admin)`

### 4.3 Sequência de inicialização (`cmd/api/main.go`)

1. Garante pasta `logs/` e configura `slog.JSONHandler` gravando em `logs/api-carros.log` + `os.Stdout`.
2. Abre `models.DB` com PRAGMAs de produção na DSN:
   `file:data/database_estudo_ii.db?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)`
3. Define `models.DB.SetMaxOpenConns(1)` (evita `SQLITE_BUSY` em escritas simultâneas no SQLite).
4. Executa `models.DB.Ping()`.
5. Executa `auth.Setup(models.DB, requestLogger)`:
   - Valida `JWT_SECRET`, `JWT_TTL` e `ALLOWED_ORIGINS` (*fail-fast*);
   - Aplica `internal/auth/schema.sql` em transação atômica;
   - Garante o primeiro utilizador `admin` via `ADMIN_BOOTSTRAP_PASSWORD` quando ainda não existe nenhum `admin`.
6. Registra todas as rotas no `http.ServeMux` e sobe `&http.Server` em `0.0.0.0:$PORT` com timeouts explícitos (`ReadHeaderTimeout: 5s`, `ReadTimeout: 10s`, `WriteTimeout: 15s`, `IdleTimeout: 60s`).

---

## 5. Banco de dados

### 5.1 Caminhos (`internal/models/models.go`)

| Constante | Caminho | Uso |
| :--- | :--- | :--- |
| `DBPath` | `data/database_estudo_ii.db` | Banco SQLite ativo (`lista_carros` e `users`) |
| `DBBKPPath` | `data/database_estudo_ii-BKP.db` | Backup lido em `mode=ro` por `POST /reset` |

### 5.2 Esquema (`internal/auth/schema.sql`, embutido via `//go:embed`)

```sql
CREATE TABLE IF NOT EXISTS lista_carros (
    ID INTEGER PRIMARY KEY,
    Marca TEXT NOT NULL,
    Modelo TEXT NOT NULL,
    Ano INTEGER
);

CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('viewer', 'editor', 'admin')),
    active        INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);
```

### 5.3 Operação `POST /reset` seletiva (`auth.ResetCarros`)

1. Abre `models.DBBKPPath` em uma conexão temporária **somente leitura** (`mode=ro`, `query_only(1)`) e lê os registros de `lista_carros`.
2. Dentro de uma transação SQL (`BeginTx`) no `models.DB` ativo, executa `DELETE FROM lista_carros`, reinsere os carros do backup e faz `Commit`.
3. **Não fecha `models.DB`** (elimina *data race* sob concorrência) e **preserva integralmente a tabela `users`**.

---

## 6. Autenticação, JWT e RBAC

### 6.1 Modelo adotado: JWT puro + checagem leve no SQLite

Como o SQLite roda embutido no mesmo processo Go:

1. `POST /auth/login` verifica `username` (case-insensitive) e `password` via `bcrypt` (custo `12`). Quando o utilizador não existe ou está inativo, executa `auth.DummyCompare` para mitigar *timing attacks* e retorna `401` genérico (`Credenciais inválidas.`).
2. Em caso de sucesso, emite um **JWT `HS256`** com `iss` (`cars-api`), `aud` (`cars-api-clients`), `sub` (`user.id`), `username`, `role`, `jti`, `iat`, `nbf` e `exp` (`JWT_TTL`, padrão `1h`), com `Cache-Control: no-store`.
3. Em toda requisição protegida, `middleware.RequireAuth` / `middleware.RequireRole`:
   - Valida o header `Authorization: Bearer <token>`;
   - Valida assinatura, algoritmo permitido (`WithValidMethods(["HS256"])`), `iss`, `aud`, `exp` (obrigatório) e leeway de `30s`;
   - Consulta `SELECT username, role, active FROM users WHERE id = ?` em `models.DB`.

**Resultado prático:** desativar um utilizador (`PATCH /admin/users/{id}/status`) ou alterar o perfil (`PATCH /admin/users/{id}/role`) tem **efeito imediato na próxima requisição**, sem necessidade de tabela `refresh_tokens`, `/auth/refresh` ou `/auth/logout` no servidor.

### 6.2 Regras de proteção implementadas

- **Senhas:** mínimo `8` caracteres (mínimo `12` na senha inicial `ADMIN_BOOTSTRAP_PASSWORD`) e máximo `72` bytes (limite real do `bcrypt`, evitando truncamento silencioso).
- **Último `admin` ativo:** `PATCH /admin/users/{id}/role` e `PATCH /admin/users/{id}/status` rodam em transação e bloqueiam com **`409 Conflict`** qualquer tentativa de rebaixar ou desativar o último administrador ativo.
- **Rate limit no login:** `5 req/min` (burst `5`) por IP em `POST /auth/login`; excedentes recebem **`429 Too Many Requests`** com header `Retry-After: 60`.
- **Limite de payload:** `http.MaxBytesReader` de **1 MB** nas rotas que recebem JSON (`413 Request Entity Too Large` se excedido).
- **Decodificação estrita em Auth/Admin:** `decodeStrictJSON` (`DisallowUnknownFields()` + recusa de múltiplos objetos JSON).
- **Cache-Control:** respostas de `/auth/*` e `/admin/users/*` retornam `Cache-Control: no-store` e `Pragma: no-cache`.
- **Validação em `POST /carros`:** `marca`, `modelo` não vazios após `TrimSpace` e `ano > 0` (`400 Bad Request`).

---

## 7. Modelos e contratos JSON

- **Carros (`internal/models/models.go`):** `Carro` (`id`, `marca`, `modelo`, `ano`), `CarroPatch` (`*string`/`*int`), `ErroJSON` (`{"erro": "..."}`).
- **Auth e Admin (`internal/models/auth_models.go`):**
  - `User`: `id`, `username`, `role`, `active`, `created_at`, `updated_at` (nunca expõe `password_hash`).
  - `LoginRequest`: `username`, `password`.
  - `LoginResponse`: `access_token`, `token_type` (`"Bearer"`), `expires_in`, `user`.
  - `ChangePasswordRequest`: `current_password`, `new_password`.
  - `CreateUserRequest`: `username`, `password`, `role`.
  - `UpdateUserRoleRequest`: `role`.
  - `UpdateUserStatusRequest`: `active` (`*bool`).
  - `ResetPasswordRequest`: `new_password`.

O contrato completo com exemplos de requisição/resposta está em [internal/handlers/openapi.yaml](internal/handlers/openapi.yaml) e disponível em tempo real em `GET /openapi.yaml` e `GET /docs`.

---

## 8. CORS e Logging

### 8.1 CORS (`internal/middleware/middleware.go` + `auth.go`)

| Header | Valor |
| :--- | :--- |
| `Access-Control-Allow-Origin` | Origem da requisição, **somente se constar em `ALLOWED_ORIGINS`** (proíbe `*`) |
| `Vary` | `Origin` (quando origem é autorizada) |
| `Access-Control-Allow-Methods` | `GET, POST, PUT, PATCH, DELETE, OPTIONS` |
| `Access-Control-Allow-Headers` | `Content-Type, Authorization` |

### 8.2 Logging (`middleware.RequestLog`)

- Arquivo `logs/api-carros.log` + `stdout`, uma linha JSON por requisição (`request_id`, `method`, `path`, `status`, `duration_ms`, `ip`), propagando o header `X-Request-ID`.

---

## 9. Variáveis de ambiente

| Variável | Obrigatória | Default | Descrição |
| :--- | :---: | :--- | :--- |
| `JWT_SECRET` | **Sim** | — | Segredo para assinar/validar JWT `HS256` (mínimo **32 bytes**) |
| `ADMIN_BOOTSTRAP_PASSWORD` | **Só no 1º boot** | — | Senha do primeiro `admin` quando não há nenhum `admin` no SQLite (12 chars .. 72 bytes) |
| `ADMIN_BOOTSTRAP_USERNAME` | Não | `admin` | Username do primeiro `admin` criado no bootstrap |
| `JWT_TTL` | Não | `1h` | Duração dos tokens JWT (formato `time.ParseDuration`, ex.: `30m`, `1h`) |
| `ALLOWED_ORIGINS` | Não | `http://localhost:8080,http://localhost:5500` | Lista de origens CORS separadas por vírgula (sem `*` e sem barra final) |
| `PORT` | Não | `8080` | Porta HTTP (`0.0.0.0:PORT`) |

---

## 10. Interface web local (`UI_for_API_localhost/`)

A pasta [UI_for_API_localhost](UI_for_API_localhost/) contém uma interface estática já adaptada para o fluxo **JWT Bearer + RBAC** (Tailwind CDN, HTMX CDN, Mustache nas tabelas e JS vanilla), mantendo o `access_token` apenas em memória (sem `localStorage`) e oferecendo login, CRUD de carros conforme perfil, alteração da própria senha (`POST /auth/change-password`) para não-admins, `POST /reset` e painel de administração de utilizadores para `admin`.

Execução local:

**Git Bash / Linux / macOS:**

```bash
cd UI_for_API_localhost
python -m http.server 5500
```

**PowerShell:**

```powershell
cd .\UI_for_API_localhost
python -m http.server 5500
```

Acesso: `http://localhost:5500` (origem já liberada no default de `ALLOWED_ORIGINS`).

---

## 11. Build, testes e execução

### 11.1 Testes automatizados e verificação estática

**Git Bash / Linux / macOS:**

```bash
go test -v ./...
go vet ./...
go build ./...
```

**PowerShell:**

```powershell
go test -v ./...
go vet ./...
go build ./...
```

- `internal/auth/auth_test.go`: testa limites de senha (8 chars .. 72 bytes), geração/validação de JWT, rejeição de tokens expirados/algoritmo `none`/`HS384`/segredo errado/`iss`/`aud` inválidos e transporte de `Principal` no `context.Context`.
- `internal/handlers/integration_test.go`: suíte ponta a ponta (`httptest` + SQLite temporário em `t.TempDir()`, sem tocar em `data/`) cobrindo login, `/auth/me`, troca da própria senha (`POST /auth/change-password`), proteção do último `admin` (`409`), gestão de utilizadores, matriz RBAC (`401`/`403`/`400`/`201`), revogação imediata ao desativar utilizador, `POST /reset` preservando `users` e rate limiting (`429`).

### 11.2 Subir a API (raiz do projeto)

**Git Bash / Linux / macOS:**

```bash
# 1º boot (cria o primeiro admin)
JWT_SECRET="coloque-aqui-um-segredo-forte-com-pelo-menos-32-bytes!" ADMIN_BOOTSTRAP_PASSWORD="MinhaSenhaAdminForte123!" go run cmd/api/main.go

# Boots seguintes
JWT_SECRET="coloque-aqui-um-segredo-forte-com-pelo-menos-32-bytes!" go run cmd/api/main.go
```

**PowerShell:**

```powershell
$env:JWT_SECRET = "coloque-aqui-um-segredo-forte-com-pelo-menos-32-bytes!"
$env:ADMIN_BOOTSTRAP_PASSWORD = "MinhaSenhaAdminForte123!" # necessário apenas no 1º boot
go run .\cmd\api\main.go
```

### 11.3 Compilar binário

**Git Bash / Linux / macOS:**

```bash
go build -tags netgo -ldflags '-s -w' -o app ./cmd/api
```

**PowerShell:**

```powershell
go build -tags netgo -ldflags "-s -w" -o .\bin\api.exe .\cmd\api
```

---

## 12. Mapa de códigos HTTP

| Código | Quando ocorre |
| :--- | :--- |
| `200` | `GET`, `PUT`, `PATCH`, `DELETE`, `POST /auth/login`, `POST /reset` e `reset-password` bem-sucedidos |
| `201` | `POST /carros` ou `POST /admin/users` criou recurso |
| `204` | Preflight CORS (`OPTIONS`) |
| `400` | ID inválido, JSON malformado/campos desconhecidos, validação de campos ou senha fora das regras |
| `401` | Credenciais inválidas, token ausente/inválido/expirado ou utilizador desativado (`WWW-Authenticate: Bearer`) |
| `403` | Utilizador autenticado sem perfil (`role`) permitido para a rota |
| `404` | Carro ou utilizador inexistente |
| `409` | Username duplicado ou tentativa de rebaixar/desativar o último `admin` ativo |
| `413` | Corpo da requisição excede `1 MB` |
| `429` | Excesso de tentativas em `POST /auth/login` (`Retry-After: 60`) |
| `500` | Erro interno de banco de dados ou processamento |

---

## 13. Referência rápida — rotas registradas em `cmd/api/main.go`

```go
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
```

---

## 14. Licença

MIT License — Copyright (c) 2026 hipolitorodrigues (`LICENSE`).
