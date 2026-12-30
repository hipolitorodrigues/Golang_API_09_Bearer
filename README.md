# Cars API (Go — `API_09`)

A REST API built with Go and SQLite to query and manage cars, featuring **First-Party Login + JWT (`Authorization: Bearer`) + RBAC** (`viewer`, `editor`, `admin`), immediate revocation via SQLite, interactive OpenAPI/Swagger UI documentation, structured JSON request logging, and explicit-origin CORS.

- **DOCS live demo:** [https://golang-api-09-bearer.onrender.com/docs](https://golang-api-09-bearer.onrender.com/docs)
- **UI live demo:** [https://hipolitorodrigues.github.io/Golang_API_09_UI_Bearer/](https://hipolitorodrigues.github.io/Golang_API_09_UI_Bearer/)

See [DOCUMENTACAO_TECNICA_API_09.md](DOCUMENTACAO_TECNICA_API_09.md) for architecture and engineering details.

![alt text](img_api.png)

---

## 1. Run locally

### Requirements
- [Go](https://go.dev/dl/) installed (module `API_09`)

### Environment variables

| Variable | Required | Default | Purpose |
| :--- | :---: | :--- | :--- |
| `JWT_SECRET` | **Yes** | — | Secret key for HS256 JWTs (minimum **32 bytes**) |
| `ADMIN_BOOTSTRAP_PASSWORD` | **1st boot only** | — | Password for the first `admin` when no admin exists yet (12 chars .. 72 bytes) |
| `ADMIN_BOOTSTRAP_USERNAME` | No | `admin` | Username for the bootstrap admin |
| `JWT_TTL` | No | `1h` | Token lifetime (Go duration, e.g. `30m`, `1h`) |
| `ALLOWED_ORIGINS` | No | `http://localhost:8080,http://localhost:5500` | Comma-separated CORS origins (wildcard `*` rejected) |
| `PORT` | No | `8080` | HTTP port (`0.0.0.0:PORT`) |

### Start from source

Run from the **project root** (`ESTUDOS_11-REST_API_09-Login_mais_JWT`, where `data/` is located):

**Git Bash / macOS / Linux:**

```bash
# 1st boot (creates the initial admin user in SQLite)
JWT_SECRET="32-bytes-key(or more)!" ADMIN_BOOTSTRAP_PASSWORD="MyStrongPassword123!" go run cmd/api/main.go

# Subsequent boots (admin is already persisted in data/database_estudo_ii.db)
JWT_SECRET="32-bytes-key(or more)!" go run cmd/api/main.go
```

**Windows (PowerShell):**

```powershell
$env:JWT_SECRET = "32-bytes-key(or more)!"
$env:ADMIN_BOOTSTRAP_PASSWORD = "MyStrongPassword123!" # needed only on 1st boot
go run .\cmd\api\main.go
```

### Run automated tests

```bash
go test -v ./...
```

---

## 2. Try it in the browser (`/docs` — Swagger UI)

1. Start the server locally (Step 1).
2. Open: [http://localhost:8080/docs](http://localhost:8080/docs)
3. Execute **`POST /auth/login`** with `admin` and your bootstrap password to obtain an `access_token`.
4. Click **Authorize**, paste the `access_token`, and try protected routes (`POST /carros`, `GET /admin/users`, `POST /reset`, etc.).

---

## 3. Try it with `curl` or Postman

Base URL: `http://localhost:8080`

```bash
# Public read
curl -s http://localhost:8080/carros

# Login (returns access_token)
curl -s -X POST http://localhost:8080/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"MyStrongPassword123!"}'

# Protected write (replace <TOKEN> with access_token)
curl -s -X POST http://localhost:8080/carros \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <TOKEN>" \
  -d '{"marca":"Fiat","modelo":"Argo","ano":2022}'
```

In Postman, select **Authorization → Bearer Token** and paste the `access_token`.

---

## 4. Local web UI (`UI_for_API_localhost`)

![alt text](img_ui.png)

The repository includes an adapted static local web UI (Tailwind CDN + HTMX CDN + Mustache + vanilla JS) in [UI_for_API_localhost](UI_for_API_localhost/) supporting JWT login (in-memory only), RBAC car management, self-service password change (`POST /auth/change-password`) for non-admin users, `POST /reset`, and user administration.

```bash
cd UI_for_API_localhost
python -m http.server 5500
```

Open in your browser: [http://localhost:5500](http://localhost:5500)

---

## Routes and RBAC summary

| Action | Route | Access / Role |
| :--- | :--- | :--- |
| Home page / OpenAPI / Swagger UI | `GET /`, `GET /openapi.yaml`, `GET /docs` | Public |
| List cars (`?marca=`) / Get car by ID | `GET /carros`, `GET /carros/{id}` | Public |
| Login (issue JWT `Bearer`) | `POST /auth/login` | Public *(rate-limited)* |
| Current authenticated user | `GET /auth/me` | `viewer`, `editor`, `admin` |
| Change own password | `POST /auth/change-password` | `viewer`, `editor`, `admin` |
| Create / update / delete car | `POST /carros`, `PUT/PATCH/DELETE /carros/{id}` | `editor`, `admin` |
| Restore only `lista_carros` from backup | `POST /reset` | `admin` |
| Manage users (list, create, role, status, reset password) | `GET/POST /admin/users`, `PATCH /admin/users/{id}/role`, `PATCH /admin/users/{id}/status`, `POST /admin/users/{id}/reset-password` | `admin` |

Stack: **Go** (`net/http` + `ServeMux`), **SQLite** (`modernc.org/sqlite`), **JWT** (`golang-jwt/jwt/v5`), **bcrypt** (`x/crypto`), **rate limiting** (`x/time/rate`), **OpenAPI 3.0 / Swagger UI**, structured logging (`log/slog`), **CORS**.
