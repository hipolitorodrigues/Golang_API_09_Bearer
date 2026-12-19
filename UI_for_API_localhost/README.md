# Local Static UI — Cars API (`API_09`)

Static **HTML + Tailwind CSS (CDN) + HTMX (CDN) + Mustache + minimal vanilla JS** front end configured to consume the local Cars API (`API_09`) with **First-Party Login + JWT (`Authorization: Bearer`) + RBAC**.

- **Target API (`js/config.js`):** [http://localhost:8080](http://localhost:8080)
- **API Docs (Swagger UI):** [http://localhost:8080/docs](http://localhost:8080/docs)

This UI is a local convenience front end and may **not** expose every method available in the API (e.g., `PATCH /carros/{id}` and `GET /auth/me` can be tested via Swagger UI or Postman).

## How to run locally

1. Start the Go API from the project root (`ESTUDOS_11-REST_API_09-Login_mais_JWT`):

**Git Bash / macOS / Linux:**

```bash
# 1st boot (creates the initial admin user in SQLite)
JWT_SECRET="32-bytes-key(or more)!" ADMIN_BOOTSTRAP_PASSWORD="MyStrongPassword123!" go run cmd/api/main.go

# Subsequent boots
JWT_SECRET="32-bytes-key(or more)!" go run cmd/api/main.go
```

**Windows (PowerShell):**

```powershell
$env:JWT_SECRET = "32-bytes-key(or more)!"
$env:ADMIN_BOOTSTRAP_PASSWORD = "MyStrongPassword123!" # needed only on 1st boot
go run .\cmd\api\main.go
```

2. Serve `index.html` using a simple static HTTP server (`file://` restricts `fetch` and CORS):

**Git Bash / macOS / Linux:**

```bash
cd UI_for_API_localhost
python -m http.server 5500
```

**Windows (PowerShell):**

```powershell
cd .\UI_for_API_localhost
python -m http.server 5500
```

3. Open in your browser: [http://localhost:5500](http://localhost:5500)

## What the UI provides

- **Public read:** list cars (`GET /carros`) and filter by brand (`?marca=`).
- **JWT Login (`POST /auth/login`):** access token is kept **only in memory** (never in `localStorage`). If the token expires or the user is deactivated, protected requests return `401` and the UI clears the session cleanly.
- **Role-based actions (RBAC):**
  - `viewer`: read-only cars + **My Account — Change password** (`POST /auth/change-password`).
  - `editor`: create (`POST /carros`), update (`PUT /carros/{id}`), delete (`DELETE /carros/{id}`) + **My Account — Change password** (`POST /auth/change-password`).
  - `admin`: car CRUD, restore `lista_carros` (`POST /reset`, preserving `users`), and manage users (`GET/POST /admin/users`, `PATCH /role`, `PATCH /status`, `POST /reset-password`).

## CORS

By default, the API allows `http://localhost:8080` and `http://localhost:5500` via `ALLOWED_ORIGINS`. If you serve this UI on another port, include that origin in `ALLOWED_ORIGINS` when starting the Go API.
