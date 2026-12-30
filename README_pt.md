# API de Carros (Go — `API_09`)

API REST em Go com SQLite para consultar e gerenciar carros, com **Login próprio + JWT (`Authorization: Bearer`) + RBAC** (`viewer`, `editor`, `admin`), revogação imediata via SQLite, documentação interativa OpenAPI/Swagger UI, log estruturado em JSON e CORS restrito por origem.

- **DOCS live demo:** [https://golang-api-09-bearer.onrender.com/docs](https://golang-api-09-bearer.onrender.com/docs)
- **UI live demo:** [https://hipolitorodrigues.github.io/Golang_API_09_UI_Bearer/](https://hipolitorodrigues.github.io/Golang_API_09_UI_Bearer/)

Veja [DOCUMENTACAO_TECNICA_API_09.md](DOCUMENTACAO_TECNICA_API_09.md) para os detalhes arquiteturais e de segurança.

![alt text](img_api.png)

---

## 1. Rodar localmente

### Pré-requisitos
- [Go](https://go.dev/dl/) instalado (módulo `API_09`)

### Variáveis de ambiente

| Variável | Obrigatória | Default | Finalidade |
| :--- | :---: | :--- | :--- |
| `JWT_SECRET` | **Sim** | — | Segredo para assinar/validar JWT `HS256` (mínimo **32 bytes**) |
| `ADMIN_BOOTSTRAP_PASSWORD` | **Só no 1º boot** | — | Senha do primeiro `admin` quando não há nenhum admin no banco (12 chars .. 72 bytes) |
| `ADMIN_BOOTSTRAP_USERNAME` | Não | `admin` | Username do admin criado no bootstrap |
| `JWT_TTL` | Não | `1h` | Validade do JWT (duração Go, ex.: `30m`, `1h`) |
| `ALLOWED_ORIGINS` | Não | `http://localhost:8080,http://localhost:5500` | Origens CORS permitidas separadas por vírgula (proíbe `*`) |
| `PORT` | Não | `8080` | Porta HTTP (`0.0.0.0:PORT`) |

### Iniciar pelo código-fonte

Execute a partir da **raiz do projeto** (`ESTUDOS_11-REST_API_09-Login_mais_JWT`, onde está a pasta `data/`):

**Git Bash / macOS / Linux:**

```bash
# 1º boot (cria o primeiro utilizador admin no SQLite)
JWT_SECRET="coloque-aqui-um-segredo-forte-com-pelo-menos-32-bytes!" ADMIN_BOOTSTRAP_PASSWORD="MinhaSenhaAdminForte123!" go run cmd/api/main.go

# Boots seguintes (o admin já está gravado em data/database_estudo_ii.db)
JWT_SECRET="coloque-aqui-um-segredo-forte-com-pelo-menos-32-bytes!" go run cmd/api/main.go
```

**Windows (PowerShell):**

```powershell
$env:JWT_SECRET = "coloque-aqui-um-segredo-forte-com-pelo-menos-32-bytes!"
$env:ADMIN_BOOTSTRAP_PASSWORD = "MinhaSenhaAdminForte123!" # necessário apenas no 1º boot
go run .\cmd\api\main.go
```

### Rodar os testes automatizados

```bash
go test -v ./...
```

---

## 2. Testar no navegador (`/docs` — Swagger UI)

1. Inicie o servidor localmente (Passo 1).
2. Abra: [http://localhost:8080/docs](http://localhost:8080/docs)
3. Execute **`POST /auth/login`** com `admin` e a senha de bootstrap para receber o `access_token`.
4. Clique em **Authorize**, cole o `access_token` e teste as rotas protegidas (`POST /carros`, `GET /admin/users`, `POST /reset`, etc.).

---

## 3. Testar com `curl` ou Postman

URL base: `http://localhost:8080`

```bash
# Leitura pública
curl -s http://localhost:8080/carros

# Login (retorna access_token)
curl -s -X POST http://localhost:8080/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"MinhaSenhaAdminForte123!"}'

# Escrita protegida (substitua <TOKEN> pelo access_token)
curl -s -X POST http://localhost:8080/carros \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <TOKEN>" \
  -d '{"marca":"Fiat","modelo":"Argo","ano":2022}'
```

No Postman, use a aba **Authorization → Bearer Token** e cole o `access_token`.

---

## 4. Interface web local (`UI_for_API_localhost`)

![alt text](img_ui.png)

O repositório inclui uma interface web estática local já adaptada (Tailwind CDN + HTMX CDN + Mustache + JS vanilla) em [UI_for_API_localhost](UI_for_API_localhost/) com login JWT (apenas em memória), CRUD de carros por perfil RBAC, alteração da própria senha (`POST /auth/change-password`) para não-admins, `POST /reset` e administração de utilizadores.

```bash
cd UI_for_API_localhost
python -m http.server 5500
```

Abra no navegador: [http://localhost:5500](http://localhost:5500)

---

## Resumo de rotas e permissões (RBAC)

| Ação | Rota | Acesso / Perfil |
| :--- | :--- | :--- |
| Home / OpenAPI / Swagger UI | `GET /`, `GET /openapi.yaml`, `GET /docs` | Público |
| Listar carros (`?marca=`) / Buscar por ID | `GET /carros`, `GET /carros/{id}` | Público |
| Login (emissão de JWT `Bearer`) | `POST /auth/login` | Público *(com rate limit)* |
| Dados do utilizador autenticado | `GET /auth/me` | `viewer`, `editor`, `admin` |
| Alterar a própria senha | `POST /auth/change-password` | `viewer`, `editor`, `admin` |
| Criar / atualizar / apagar carro | `POST /carros`, `PUT/PATCH/DELETE /carros/{id}` | `editor`, `admin` |
| Restaurar apenas `lista_carros` do backup | `POST /reset` | `admin` |
| Gerenciar utilizadores (listar, criar, role, status, resetar senha) | `GET/POST /admin/users`, `PATCH /admin/users/{id}/role`, `PATCH /admin/users/{id}/status`, `POST /admin/users/{id}/reset-password` | `admin` |

Stack: **Go** (`net/http` + `ServeMux`), **SQLite** (`modernc.org/sqlite`), **JWT** (`golang-jwt/jwt/v5`), **bcrypt** (`x/crypto`), **rate limiting** (`x/time/rate`), **OpenAPI 3.0 / Swagger UI**, logging estruturado (`log/slog`), **CORS**.
