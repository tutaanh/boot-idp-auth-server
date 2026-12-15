# IdP Knowledge Base

By: Cursor Composer 2.5, Grok 4.5.

# What happens if we use this IdP in production?

**Short answer:** This is a dev stub. Replacing Viettel means hardening the IdP, and tightening a few things on the co-review side too.

## Big picture

What you have today covers the **happy path** co-review needs:

- `/authorize` with PKCE
- `/token` code exchange
- `/userinfo` with `sub` + `email`

What it does **not** have is everything expected of a real identity provider: durable users, secure credential storage, token lifecycle, abuse protection, and operability at scale.

```mermaid
flowchart LR
  subgraph today [Current stub]
    YAML[YAML users + plaintext passwords]
    MEM[In-memory codes/tokens]
    LOGIN[Custom login form]
  end

  subgraph prod [Production IdP needs]
    IDM[User store / LDAP / SSO upstream]
    AUTHZ[Spring Authorization Server or equivalent]
    STORE[(Redis/DB for codes/tokens)]
    TLS[HTTPS + WAF + rate limits]
  end

  today --> prod
```

## Critical concerns (must fix before production)

### 1. Authentication & user storage

Today users live in `application.yaml` with **plaintext passwords**.

For production you need:

- A real user directory (DB, LDAP, Active Directory, or upstream HR/identity system)
- Password hashing (`BCryptPasswordEncoder` or better: no passwords at all — MFA/passkey/OIDC federation)
- Account lifecycle: lockout, disable, password reset, audit trail

### 2. No real security layer on the login form

`POST /login` has:

- **No CSRF protection**
- **No rate limiting / CAPTCHA** → brute-force risk
- **No Spring Security filter chain** → no security headers (HSTS, CSP, X-Frame-Options, etc.)

The login page even ships with prefilled credentials in HTML — fine for local dev, dangerous in prod.

### 3. In-memory tokens don’t survive production

```java
// AuthorizationService.java
private final Map<String, AuthorizationCodeRecord> authorizationCodes = new ConcurrentHashMap<>();
private final Map<String, AccessTokenRecord> accessTokens = new ConcurrentHashMap<>();
```

Problems:

- Restart = all sessions/codes invalidated
- **Cannot scale horizontally** (two pods = two separate token stores)
- No persistence, backup, or revocation

Production needs Redis or a DB-backed token store, or signed JWTs with proper key rotation.

### 4. Refresh tokens are fake

`/token` returns a `refresh_token`, but nothing stores or validates it:

```java
// TokenController.java
response.put("refresh_token", TokenGenerator.refreshToken());
```

co-review doesn’t use refresh tokens today, but issuing invalid ones is misleading and risky if another client starts relying on them.

### 5. Public info leak

`GET /` exposes default credentials (get from `application.yaml`). Remove this entirely in production, or protect/disable the endpoint.

### 6. HTTPS is mandatory

OAuth redirect URIs, authorization codes, and tokens must only travel over TLS. Production config needs:

- `https://your-app.example.com/auth/sso/callback` in allowed redirect URIs
- IdP served at `https://idp.example.com` (not `http://localhost:9014`)
- HSTS on both IdP and co-review

## Important gaps (should fix)

| Area                  | Current behavior            | Production need                                                                              |
| --------------------- | --------------------------- | -------------------------------------------------------------------------------------------- |
| **Client auth**       | Only `client_id`; no secret | OK for public PKCE SPA clients; add `client_secret` or mTLS if you have confidential clients |
| **Scope enforcement** | Accepted but ignored        | Validate requested scopes against client registration                                        |
| **Nonce**             | Stored, never checked       | If you issue `id_token`, validate nonce inside it                                            |
| **`id_token`**        | Not issued                  | co-review doesn’t require it now; other clients may                                          |
| **OIDC discovery**    | Missing                     | Add `/.well-known/openid-configuration` if you want standards compliance                     |
| **Logout**            | Not implemented             | co-review logout only clears local cookies today — OK for now                                |
| **Observability**     | Minimal logging             | Structured audit logs: login success/fail, token issued, client_id, IP                       |
| **Secrets in config** | Passwords in YAML           | Use env vars / vault; never commit prod secrets                                              |

# What is the purpose of keyId (kid)?

It links the signed token to the right public key in JWKS.

## Where it's used

**1. Inside the `id_token` header** (`IdTokenService`):

```java
// src/main/java/com/hello/idp_auth_server/service/IdTokenService.java
String header = BASE64_URL_ENCODER.encodeToString(
        ("{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"" + escapeJson(signingKeyStore.getKeyId()) + "\"}")
                .getBytes(StandardCharsets.UTF_8));
```

Decoded, that looks like:

```json
{ "alg": "RS256", "typ": "JWT", "kid": "boot-idp-signing-key" }
```

**2. In the JWKS document** (`SigningKeyStore`):

```java
// src/main/java/com/hello/idp_auth_server/crypto/SigningKeyStore.java
jwk.put("kid", keyId);
```

So `GET /.well-known/jwks.json` returns the public key with the same `kid`.

## Why it exists

When co-review verifies the `id_token` later, the flow is:

1. Decode JWT header → read `kid`
2. Fetch JWKS from `/.well-known/jwks.json`
3. Find the key where `keys[].kid === header.kid`
4. Use that public key to verify the RS256 signature

Without `kid`, if the IdP ever has **multiple keys** (e.g. during key rotation), the client wouldn't know which public key to use.

## In our stub today

We only have **one** key, so **`kid` feels redundant** — you could guess the only key in JWKS. It's still standard OIDC practice and matches what real IdPs (including Viettel) do.

Configured via `idp.signing-key-id` in `application.yaml` (default: `boot-idp-signing-key`).

# Is this an IdP only, or IdP and Auth Server?

It's **both**, bundled into one app — which is the normal OIDC shape.

| Role                          | Job                                            | In this app                                                   |
| ----------------------------- | ---------------------------------------------- | ------------------------------------------------------------- |
| **Identity Provider (IdP)**   | Authenticate users and provide identity claims | Login page, `UserDirectory`, `/userinfo`, `id_token` claims   |
| **Authorization Server (AS)** | OAuth flows, client checks, token issuance     | `/authorize`, `/token`, PKCE, client registry, `access_token` |
| **OpenID Provider (OP)**      | OIDC term for AS + IdP together                | What you effectively built                                    |

So the precise OIDC label is **OpenID Provider**. Colloquially people say "IdP" for the whole thing.

## What your app actually does

```mermaid
flowchart TB
  subgraph idp [IdP responsibilities]
    LOGIN[Login UI + password auth]
    USERINFO[/userinfo]
    IDTOKEN[id_token claims]
  end

  subgraph as [Authorization Server responsibilities]
    AUTHZ[/authorize]
    TOKEN[/token]
    PKCE[PKCE + client/redirect validation]
    ACCESS[access_token]
  end

  LOGIN --> AUTHZ
  AUTHZ --> TOKEN
  TOKEN --> ACCESS
  TOKEN --> IDTOKEN
  ACCESS --> USERINFO
```

**IdP-only** would mean: "I authenticate users, but something else issues OAuth tokens." (e.g. CAS alone)

**Auth Server-only** would mean: "I issue tokens, but login happens elsewhere." (e.g. Viettel's wrapper before CAS login)

Your app does **login + token issuance** in one service — so it's **IdP + Authorization Server**.

## The access token _does_ have roles — just not inside the string

`AccessTokenRecord` stores the full `UserProfile`, including `roles`. When `/userinfo` is called:

```java
// src/main/java/com/hello/idp_auth_server/web/UserInfoController.java
Optional<AccessTokenRecord> tokenRecord = authorizationService.findAccessToken(accessToken);

// roles are returned in the /userinfo response
Map<String, Object> response = new LinkedHashMap<>(tokenRecord.get().user().toUserInfoClaims());
```

## How authorization usually works in OAuth

```mermaid
sequenceDiagram
    participant Client as co-review
    participant AS as Auth Server (your IdP)
    participant RS as Resource Server (co-review API)

    Client->>AS: POST /token → access_token
  Note over Client: Login-time only
    Client->>AS: GET /userinfo (Bearer access_token)
    AS-->>Client: sub, email, roles, ...
  Note over Client: Creates own session cookie
    Client->>RS: API request (session cookie)
    RS-->>Client: allowed/denied based on local RBAC
```

| Question                              | Answer                                    |
| ------------------------------------- | ----------------------------------------- |
| Does `issueAccessToken` attach roles? | Yes — via linked `UserProfile` in memory  |
| Are roles inside the token string?    | No — opaque reference token               |
| Does this AS authorize API calls?     | No — only validates token for `/userinfo` |
| Who authorizes co-review users?       | co-review's own session + DB roles        |

## What a traditional auth server usually manages

Short answer: **traditional auth servers handle identity and coarse-grained access (scopes/clients), not full app permissions.** For co-review going to production, you probably **should not** make this app the system of record for roles/permissions.

| Responsibility                                              | Typical auth server (Keycloak, Okta, Azure AD) | Your `boot-idp-auth-server` today  |
| ----------------------------------------------------------- | ---------------------------------------------- | ---------------------------------- |
| User authentication                                         | Yes                                            | Yes (YAML users + login)           |
| Client registration (`client_id`, redirect URIs)            | Yes                                            | Yes (`idp.clients`)                |
| OAuth scopes (`openid profile email`)                       | Yes                                            | Partially (accepted, not enforced) |
| Token issuance (`access_token`, `id_token`)                 | Yes                                            | Yes                                |
| **Application RBAC** (admin vs user on co-review pages)     | Usually **no**                                 | No                                 |
| **Fine-grained permissions** (can edit user X, view repo Y) | **No**                                         | No                                 |

Auth servers answer: **“Who is this user?”** and sometimes **“What broad scopes does this client grant?”**

They generally do **not** answer: **“Can this user access the co-review Users page?”**

## Roles vs permissions vs scopes

```mermaid
flowchart LR
  subgraph idp [IdP / Auth Server]
    AUTH[Login]
    CLAIMS[Identity claims: sub, email, department]
    SCOPES[OAuth scopes: openid, profile]
  end

  subgraph app [co-review]
    SESSION[Session cookie]
    RBAC[dashboard_users.role]
    PERMS[Page/API permissions]
  end

  idp -->|"SSO once at login"| app
  RBAC --> PERMS
```

- **Scopes** — OAuth-level, client-facing (`profile`, `email`). Standard on auth servers.
- **Roles in IdP** — org-wide identity attributes (`admin`, `engineer`). Viettel returns these in `/userinfo`; your YAML has `roles: ["admin"]`.
- **App permissions** — product-specific (`can_manage_users`, `can_view_grafana`). Belong in the **application** (`co-review` DB + RBAC), not the IdP.

## Should you manage roles in this app for production?

**For co-review specifically: probably not as the source of truth.**

co-review already does the right split:

1. IdP proves identity (`sub`, `email`) at login
2. co-review upserts `dashboard_users` and sets **`role` locally**
3. RBAC runs from the session cookie + DB, not from IdP tokens on every request

So even though your IdP returns `roles` in `/userinfo`, co-review **does not use them for authorization today**. Adding full role/permission management to `boot-idp-auth-server` would duplicate what co-review already owns.

### When IdP roles _do_ make sense

Put roles in the IdP if:

- Many apps share the **same** org roles (SSO for 5+ internal tools)
- HR/IT owns identity centrally (LDAP/AD is source of truth)
- You want `"roles": ["admin"]` in `/userinfo` to **map** into app roles at login

Even then, the IdP usually stores **identity roles**, not per-feature permissions.

### When to keep roles only in co-review

Keep RBAC in co-review if:

- Only co-review uses this login (your case)
- Product admins manage who is dashboard admin vs user
- Permissions are app-specific (bootstrap admin, feature flags, etc.)

That matches your current architecture.

## Practical recommendation

```text
Production split (recommended for co-review):

  boot-idp-auth-server     →  authenticate users, issue tokens, return identity claims
  co-review                →  map identity to local user, manage roles, enforce permissions
```

**Don't** turn `boot-idp-auth-server` into a full roles/permissions management system unless you're building a company-wide IdP for many apps.

**Do** consider:

- Syncing IdP `roles` → co-review `dashboard_users.role` at login (optional mapping)
- Or ignoring IdP roles and keeping co-review as sole RBAC owner (simpler, what you have now)

## Bottom line

| Question                                              | Answer                                                            |
| ----------------------------------------------------- | ----------------------------------------------------------------- |
| Do traditional auth servers manage app permissions?   | **No** — scopes/clients yes; app RBAC no                          |
| Should this app manage co-review permissions in prod? | **No** — co-review should                                         |
| Should this app manage IdP-level roles?               | **Only if** you need org-wide identity roles shared across apps   |
| Is YAML `roles` enough for prod?                      | **No** — fine for dev; prod needs LDAP/DB + proper user lifecycle |

Your `application.yaml` roles are useful to **simulate Viettel's userinfo** for testing. They are not a production permission management strategy — and for co-review, that's okay.

# The purpose of scopes

Good framing. A typical auth server is mainly about **authentication + token issuance + scopes**, not your product’s full RBAC.

## What an auth server usually manages

| Auth server owns                               | App usually owns                                  |
| ---------------------------------------------- | ------------------------------------------------- |
| Users / login                                  | Business roles (`admin`, `billing_manager`)       |
| Clients (`client_id`, redirect URIs)           | Permissions (`delete_invoice`, `view_report`)     |
| **Scopes** (`read:users`, `openid`, `profile`) | RBAC rules (“role X can do Y”)                    |
| Tokens (`access_token`, `id_token`)            | Resource-level checks (“can edit _this_ record?”) |

So yes: **auth server manages scopes (and identity), not app RBAC** — with one nuance below.

## What is a scope?

A **scope** is a string that means: _“this token is allowed to access this class of resource/API.”_

Examples:

- OAuth/OIDC standard: `openid`, `profile`, `email`
- API-style: `users:read`, `orders:write`, `billing:admin`

At login/authorize time, the client asks for scopes:

```http
GET /authorize?
  scope=openid profile users:read
```

The auth server may:

1. Show consent (“App wants to read your profile and users”)
2. Issue a token **limited to those scopes**

The token response often echoes them:

```json
{
  "access_token": "...",
  "scope": "openid profile users:read"
}
```

## How a typical client uses scopes

Depends on client type:

### 1. Frontend / SPA (public client)

- User logs in via redirect + PKCE
- Client gets `access_token`
- Client calls APIs with:

```http
Authorization: Bearer <access_token>
```

The **client does not enforce scopes itself** in a trustworthy way (browser code can be tampered with).  
The **resource server (API)** enforces them.

### 2. Backend client (confidential client)

- Server exchanges code for token
- Server calls downstream APIs with that token
- Again, **API validates token + scopes**

### 3. Client-side usage pattern

```mermaid
sequenceDiagram
    participant User
    participant Client as Client app
    participant AS as Auth server
    participant API as Resource server

    User->>Client: Use app
    Client->>AS: /authorize?scope=users:read orders:write
    AS-->>Client: access_token (scoped)
    Client->>API: GET /users (Bearer token)
    API->>API: Validate token + check scope users:read
    API-->>Client: 200 or 403
```

So scopes are consumed by the **API/resource server**, not mainly by the UI.

## Scopes vs roles vs permissions

Think in layers:

| Concept        | Question it answers                       | Example                                         |
| -------------- | ----------------------------------------- | ----------------------------------------------- |
| **Permission** | Can user do this specific action?         | `invoice:delete`                                |
| **Role**       | Named bundle of permissions               | `accountant` → `invoice:read`, `invoice:create` |
| **Scope**      | What is this **token** allowed to access? | `invoices:read`                                 |

Relationship:

```text
User has roles
  → roles map to permissions
    → auth server may put some of that into token scopes/claims
      → API checks scope/claims on each request
```

### Important distinction

- **Role** = property of the **user** (“Alice is admin”)
- **Scope** = property of the **token** (“this token can only read users”)

One user can have multiple roles, but a given token might only carry a subset of scopes (principle of least privilege).

Example:

- Alice has roles: `admin`, `auditor`
- She logs into a reporting app that requests `reports:read` only
- Token scopes: `reports:read` (not full admin powers)

## How scopes relate to roles in practice

There are 3 common patterns:

### Pattern A — Scopes are independent of roles (most common for APIs)

- Auth server defines scopes per API/resource
- User consent + policy decides which scopes token gets
- API checks scope directly

```text
Token scope: orders:read
API rule: GET /orders requires orders:read
```

Roles may never appear in the token.

### Pattern B — Roles mapped to scopes at token issuance

Auth server policy:

```text
role admin      -> scopes: users:read users:write users:delete
role support    -> scopes: users:read
```

Token contains scopes (or roles), API checks either.

### Pattern C — Roles in token, app maps roles → permissions

Token claims:

```json
{
  "sub": "alice",
  "roles": ["admin"]
}
```

Resource server / app does:

```text
admin -> [users:write, billing:read, ...]
```

This is closer to **app RBAC**, but identity roles often still originate from IdP.

## Who checks what (typical production)

| Check                                          | Where                                     |
| ---------------------------------------------- | ----------------------------------------- |
| Is token valid/signed/expired?                 | Resource server (or API gateway)          |
| Does token include required **scope**?         | Resource server                           |
| Does user have required **role**?              | App/service (sometimes from token claims) |
| Does user have **permission** for this action? | App/service                               |
| Can user access **this specific row**?         | App/service (ABAC/resource-level)         |

Auth server’s job ends at issuing a trustworthy token with the right claims/scopes.  
**Authorization decisions happen at the resource server / application.**

## OIDC scopes vs API scopes

OIDC scopes are mostly about **identity**:

| Scope            | Meaning           |
| ---------------- | ----------------- |
| `openid`         | Return `id_token` |
| `profile`        | Name, etc.        |
| `email`          | Email claim       |
| `offline_access` | Refresh token     |

These are **not app RBAC**. They don’t mean “admin of dashboard.”

Custom API scopes are where API authorization lives:

- `files:read`
- `projects:admin`
- `reports:export`

## Bottom line

| Question                      | Typical answer                                                                                                      |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| Auth server manages app RBAC? | **No** (it manages identity + scopes/clients)                                                                       |
| Auth server manages scopes?   | **Yes**                                                                                                             |
| How does client use scopes?   | Sends token to API; **API enforces scopes**                                                                         |
| Scopes vs roles?              | **Roles** describe user; **scopes** describe token access                                                           |
| Scopes vs permissions?        | **Permissions** are fine-grained actions; **scopes** are coarse token privileges, often aligned with API boundaries |

A useful rule:

> **Scopes travel with the token. Roles/permissions decide what the user is allowed to do. In good designs, token scopes are a limited, API-friendly projection of that — not a full permission matrix.**

# Compare `state` vs `nonce`

| Feature         | `state` Parameter                              | `nonce` Claim                                               |
| --------------- | ---------------------------------------------- | ----------------------------------------------------------- |
| Primary Purpose | Prevents Cross-Site Request Forgery (CSRF).    | Prevents Token Replay Attacks.                              |
| Protocol Layer  | Standard OAuth 2.0 core feature.               | OpenID Connect (OIDC) identity extension.                   |
| Where it lives  | Passed in URL query parameters.                | Embedded inside the JWT ID Token payload.                   |
| What it binds   | Binds the auth request to the browser session. | Binds the token response to the client application session. |
| Validated by    | Client app before exchanging the code.         | Client app after decoding the ID token.                     |

## Deep Dive: How They Work in Your Flow

### 1. The `state` Parameter (The Outer Shield)

It protects the authorization request phase. It ensures that the authorization code coming back to your redirect URI actually belongs to a request initiated by your user, not a malicious actor.

- The Threat: An attacker intercepts an authorization code from their own session and tricks a victim's browser into sending that code to your client application. Your app would then bind the victim's local session to the attacker's account.
- The Fix:
  1.  Your client generates a random string (`state`) and saves it in browser storage (e.g., HTTP-only cookie or sessionStorage).
  2.  You send it to the Authorization Server in the initial login URL.
  3.  The server sends it back untouched alongside the code.
  4.  Your client compares the incoming state with the stored one. If they match, you proceed to exchange the code for tokens.

### 2. The `nonce` Claim (The Inner Shield)

It protects the ID token itself. It is only relevant if you are using OpenID Connect (OIDC) to get an ID Token (JWT) representing user identity.

- The Threat: An attacker intercepts a legitimate ID token from a previous session (or a different client) and injects it into your application's token processing endpoint to log in as that user.
- The Fix:
  1.  Your client generates a random string (`nonce`) and saves it in session storage.
  2.  You pass it in the initial authorization URL.
  3.  The Identity Provider embeds this string directly inside the immutable, cryptographically signed JWT under the "nonce" claim.
  4.  When your app receives the JWT, it decrypts/verifies it and checks if the internal "nonce" claim matches the one you generated.

## Do you need both when using PKCE?

Yes. PKCE (`code_verifier` and `code_challenge`) protects the Authorization Code Exchange phase from being intercepted on the back-end or via custom URI schemes. It does not completely replace the need for state (to prevent CSRF before the code exchange) or nonce (to bind the identity token to the session).

To ensure complete coverage:

- Use PKCE to protect your authorization code.
- Use state to prevent CSRF injection.
- Use nonce if you are processing an ID Token (OIDC).

Ref: Google AI
