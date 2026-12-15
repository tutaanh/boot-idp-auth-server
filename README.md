# boot-idp-auth-server

Local OIDC-style identity provider for testing [co-review](https://dev.azure.com/zen8labs/VTNET-CoDev2/_git/co-review) SSO when the Viettel IdP is unavailable.

(`co-review` is my project at Zen8Labs, think of it as a consumer of this IdP)

This project implements the three endpoints that co-review calls directly — it **does not** include Viettel's CAS wrapper or login flow. Everything between `/authorize` and your app's callback is handled here with a simple login page.

## Endpoints

| Endpoint                 | Method | Purpose                                                      |
| ------------------------ | ------ | ------------------------------------------------------------ |
| `/authorize`             | GET    | Start OAuth flow; shows login page                           |
| `/login`                 | POST   | Authenticate user; redirects to client with `code` + `state` |
| `/token`                 | POST   | Exchange authorization code for tokens (PKCE S256)           |
| `/userinfo`              | GET    | Return user claims (`sub`, `email`, `name`)                  |
| `/.well-known/jwks.json` | GET    | Public keys for verifying RS256 `id_token`                   |
| `/`                      | GET    | Service info and default credentials                         |

Note:

- The endpoint `/authorize` will return a HTML page, so we cannot test it in Postman.
- To test full flow using Postman, use endpoints: `/login` -> `/token` -> `/userinfo`.

## Postman collection

Import [`postman/boot-idp-auth-server.postman_collection.json`](postman/boot-idp-auth-server.postman_collection.json) into Postman, then run **SSO Flow → 2. Login → 3. Token Exchange → 4. JWKS → 5. Userinfo** in order.

The collection includes:

- Pre-filled PKCE verifier/challenge (RFC 7636 example pair)
- Collection variables for `baseUrl`, `clientId`, credentials, `code`, and `accessToken`
- Test scripts that auto-save `code` and `accessToken` between requests
- Redirects disabled on Login so Postman reads the `code` from the `Location` header instead of calling `localhost:3000`

Start the IdP first:

```bash
./mvnw spring-boot:run
```

Or with Docker (currently for dev server only):

```bash
docker compose up --build
```

The service is then available at `http://localhost:9014`.

### Token exchange

`POST /token` expects `application/x-www-form-urlencoded` body:

```
grant_type=authorization_code
code=<authorization_code>
redirect_uri=http://localhost:3000/auth/sso/callback
client_id=litellm-test
code_verifier=<pkce_verifier>
```

Response:

```json
{
  "access_token": "...",
  "token_type": "Bearer",
  "expires_in": 3600,
  "id_token": "eyJ...",
  "scope": "openid profile email offline_access",
  "refresh_token": "..."
}
```

### Userinfo

`GET /userinfo` with header `Authorization: Bearer <access_token>` returns:

```json
{
  "sub": "test",
  "email": "test@example.com",
  "name": "Local Test User",
  "displayName": "Local Test User",
  "preferred_username": "test",
  "roles": [],
  "fullname": "Local Test User",
  "username": "test",
  "departments_name": "",
  "departments_fullname": "Local Dev Department",
  "departments_id": null,
  "staff_code": "100001",
  "company_title": "Software Engineer",
  "phone": "0900000001"
}
```

co-review requires **`sub`** and **`email`**; `name` / `displayName` are optional.

### `id_token` (RS256 + JWKS)

`POST /token` returns an `id_token` signed with **RS256**. Clients verify it using the public key from:

```
GET /.well-known/jwks.json
```

If `idp.signing-private-key-pem` is not set, a new RSA key pair is generated on each startup (fine for local dev; set PEM keys in prod for stable `kid`/JWKS).

co-review still only checks `nonce` today; signature verification can use the JWKS endpoint above.

## Wire up co-review

In co-review `.env`:

```ini
SSO_BASE_URL=http://localhost:9014
SSO_CLIENT_ID=litellm-test
SSO_AUTH_DISABLED=false
SSO_SESSION_SECRET=<generate with: openssl rand -base64 48>
```

Then:

1. Start this IdP (`./mvnw spring-boot:run`)
2. Start co-review dashboard on `http://localhost:3000`
3. Click **Continue with SSO**
4. Sign in on the local login page
5. co-review completes token exchange and creates the session

## Design notes

This is intentionally a **lightweight dev stub**, not a production IdP:

- **No Spring Security / Authorization Server** — co-review only needs three HTTP endpoints with PKCE. Custom controllers and in-memory storage keep the project small and easy to debug when SSO fails during manual UI testing.
- **No CAS** — Viettel's CAS login and ticket validation happen inside their wrapper; co-review never sees the `ticket`. This IdP skips that layer entirely.
- **In-memory tokens** — authorization codes and access tokens are stored in memory and expire automatically. Restarting the server invalidates all outstanding codes/tokens.

For a hardened or long-lived IdP, consider migrating to `spring-security-oauth2-authorization-server`.

# Why don't we use Spring Security?

Short answer: this was built as a **local test stub**, not a real IdP. Spring Security would add a lot of machinery for something you only need while Viettel is down.

## Why I skipped it

**1. Spring Security OAuth2 is the wrong weight class here**

To do this “the Spring way” you’d typically add:

- `spring-boot-starter-security`
- `spring-security-oauth2-authorization-server`

That brings registered clients, JWK/key management, filter chains, token formats, OIDC discovery, etc. Useful for production; heavy for “Viettel is down, let me log in locally.”

**2. Easier to debug during manual UI testing**

When SSO fails in co-review, you want to see plainly:

- Was PKCE rejected?
- Did `redirect_uri` mismatch?
- Did `/userinfo` miss `sub` or `email`?

Custom code makes that obvious. Spring Security’s OAuth stack hides a lot behind filters and defaults.

**3. Intentionally minimal scope**

Your request was a sample IdP to unblock local testing. Plain Web + Thymeleaf keeps the project small and easy to delete or replace when Viettel is back.

## What you’re _not_ getting without Spring Security

That’s the real tradeoff:

| Concern                             | Current stub                   | With Spring Security                       |
| ----------------------------------- | ------------------------------ | ------------------------------------------ |
| Login form CSRF protection          | None                           | Built-in                                   |
| Password hashing                    | Plain text in config           | `PasswordEncoder`                          |
| Token format                        | Opaque in-memory strings       | JWT / standardized tokens                  |
| OIDC compliance                     | Partial (enough for co-review) | Full (`/.well-known/openid-configuration`) |
| Security headers, session hardening | None                           | Filter chain defaults                      |

For **local dev against `localhost:3000`**, that’s usually acceptable. For anything exposed beyond your machine, it’s not.
