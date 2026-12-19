# UI Estática Local — API de Carros (`API_09`)

Interface estática em **HTML + Tailwind CSS (CDN) + HTMX (CDN) + Mustache + JS vanilla mínimo** configurada para consumir a API de Carros (`API_09`) rodando localmente com **Login próprio + JWT (`Authorization: Bearer`) + RBAC**.

- **API alvo (`js/config.js`):** [http://localhost:8080](http://localhost:8080)
- **Docs da API (Swagger UI):** [http://localhost:8080/docs](http://localhost:8080/docs)

Esta UI é um front-end local de conveniência e pode **não** expor todos os métodos da API (ex.: `PATCH /carros/{id}` e `GET /auth/me` podem ser testados em `/docs` ou no Postman).

## Como rodar localmente

1. Inicie a API Go a partir da raiz do projeto (`ESTUDOS_11-REST_API_09-Login_mais_JWT`):

**Git Bash / macOS / Linux:**

```bash
# 1º boot (cria o primeiro utilizador admin no SQLite)
JWT_SECRET="coloque-aqui-um-segredo-forte-com-pelo-menos-32-bytes!" ADMIN_BOOTSTRAP_PASSWORD="MinhaSenhaAdminForte123!" go run cmd/api/main.go

# Boots seguintes
JWT_SECRET="coloque-aqui-um-segredo-forte-com-pelo-menos-32-bytes!" go run cmd/api/main.go
```

**Windows (PowerShell):**

```powershell
$env:JWT_SECRET = "coloque-aqui-um-segredo-forte-com-pelo-menos-32-bytes!"
$env:ADMIN_BOOTSTRAP_PASSWORD = "MinhaSenhaAdminForte123!" # necessário apenas no 1º boot
go run .\cmd\api\main.go
```

2. Sirva o `index.html` com um servidor HTTP estático simples (abrir via `file://` restringe `fetch` e CORS):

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

3. Acesse no navegador: [http://localhost:5500](http://localhost:5500)

## O que a UI oferece

- **Leitura pública:** listar carros (`GET /carros`) e filtrar por marca (`?marca=`).
- **Login JWT (`POST /auth/login`):** o `access_token` fica **apenas em memória** (nunca em `localStorage`). Se o token expirar ou o utilizador for desativado, a API retorna `401` e a UI encerra a sessão local automaticamente.
- **Permissões por perfil (RBAC):**
  - `viewer`: somente leitura de carros + seção **Minha conta — Alterar senha** (`POST /auth/change-password`).
  - `editor`: criar (`POST /carros`), editar (`PUT /carros/{id}`), excluir (`DELETE /carros/{id}`) + seção **Minha conta — Alterar senha** (`POST /auth/change-password`).
  - `admin`: CRUD de carros, restaurar apenas `lista_carros` (`POST /reset`, preservando `users`) e administrar utilizadores (`GET/POST /admin/users`, `PATCH /role`, `PATCH /status`, `POST /reset-password`).

## CORS

Por padrão, a API libera `http://localhost:8080` e `http://localhost:5500` em `ALLOWED_ORIGINS`. Se servir a UI em outra porta, informe a origem em `ALLOWED_ORIGINS` ao subir a API Go.
