# Deploy mock IdP on the co-review dev server

Public URL: `http://co-review.zen8labs.io/mock-idp`

Use this instead of Viettel SSO. Tokens are in-memory; a container restart invalidates outstanding codes.

## 1. Start the IdP with Docker Compose

On the server, from this project directory, create `.env` from the template (it is gitignored, so do this once per machine):

```bash
cp .env.example .env
```

Edit `.env` for dev:

```ini
IDP_ISSUER=http://co-review.zen8labs.io/mock-idp
CONTEXT_PATH=/mock-idp
BIND_ADDR=127.0.0.1
HOST_PORT=9014
```

Then start:

```bash
docker compose up --build -d
```

The same `docker-compose.yml` is used locally; there, keep the `.env.example` defaults (`IDP_ISSUER=http://localhost:9014`, empty `CONTEXT_PATH`, `BIND_ADDR=0.0.0.0`), so routes are `http://localhost:9014/authorize` etc.. Docker Compose reads `.env` automatically. Check the resolved config with `docker compose config`.

| Env (`.env` key)                           | Dev value                               | Why                                                                       |
| ------------------------------------------ | --------------------------------------- | ------------------------------------------------------------------------- |
| `IDP_ISSUER`                               | `http://co-review.zen8labs.io/mock-idp` | JWT `iss` claim                                                           |
| `CONTEXT_PATH` → `SERVER_SERVLET_CONTEXT_PATH` | `/mock-idp`                         | Routes match the nginx path (`/mock-idp/authorize`, `/mock-idp/token`, …) |
| `BIND_ADDR`                                | `127.0.0.1`                             | Port 9014 reachable only by nginx on the same host                        |
| `HOST_PORT`                                | `9014`                                  | Host port nginx proxies to (container always listens on 9014)             |

After editing `.env`, re-run `docker compose up --build -d` to apply.

Stop:

```bash
docker compose down
```

## 2. Nginx

Edit `/etc/nginx/sites-available/co-review.zen8labs.io`. Put this **before** `location /`.

```conf
    # Mock IdP (boot-idp-auth-server on 9014).
    # Public URL: http://co-review.zen8labs.io/mock-idp
    # App uses server.servlet.context-path=/mock-idp, so nginx must keep the prefix.
    location = /mock-idp {
        return 301 /mock-idp/;
    }

    location /mock-idp/ {
        proxy_pass http://127.0.0.1:9014;

        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
```

Do **not** write `proxy_pass http://127.0.0.1:9014/;` (trailing slash). That strips `/mock-idp` and the app 404s.

```bash
sudo nginx -t && sudo systemctl reload nginx
```

Smoke test: `http://co-review.zen8labs.io/mock-idp/` should return JSON (`name`, endpoints, default user).

## 3. co-review (dashboard)

```ini
SSO_BASE_URL=http://co-review.zen8labs.io/mock-idp
SSO_CLIENT_ID=litellm-test
# Scheme + host only. Dev nginx listens on :80, not :443.
# https:// here makes the SSO callback HTTPS → browser "refused to connect".
DASHBOARD_PUBLIC_BASE_URL=http://co-review.zen8labs.io
NEXT_PUBLIC_BASE_PATH=/co-review
```

Restart the dashboard after changing env.

co-review builds `redirect_uri` as:

`{DASHBOARD_PUBLIC_BASE_URL}{NEXT_PUBLIC_BASE_PATH}/auth/sso/callback`

→ `http://co-review.zen8labs.io/co-review/auth/sso/callback`

The IdP allowlists that URI **exactly** (scheme + host + path) under `idp.clients` for `litellm-test` in `application.yaml`. After changing redirect URIs, rebuild the IdP image (`docker compose up --build -d`).

## 4. Try the flow

1. Open `http://co-review.zen8labs.io/co-review/en-US/login`
2. Continue with SSO → `http://co-review.zen8labs.io/mock-idp/authorize?...`
3. Sign in (default: `test@example.com` / `test123`)
4. Browser returns to `/co-review/auth/sso/callback?code=...&state=...` and the dashboard session is created

## 5. If it breaks

| Symptom                                                                  | Cause                                                                                                   |
| ------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------- |
| Immediate bounce to `/co-review/auth/sso/callback?error=invalid_request` | `redirect_uri` not on the IdP allowlist, or scheme mismatch (`https` vs `http`)                         |
| Browser: “refused to connect” on `https://co-review.zen8labs.io/...`     | `DASHBOARD_PUBLIC_BASE_URL` (or the callback) is HTTPS; this host has no TLS on 443                     |
| 404 on `/mock-idp/authorize`                                             | nginx `proxy_pass` has a trailing slash, or IdP started with wrong/missing `CONTEXT_PATH` in `.env` |

IdP logs: `docker logs boot-idp-auth-server` (`[GET /authorize] validation failed ...`).

Canonical nginx file in notes: `codev-notes/nginx-dev.conf`.
