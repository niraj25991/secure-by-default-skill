# Authentication and authorization

Rules for proving who a caller is, keeping that proof safe in sessions and tokens, and
deciding what the caller may do. Load this file when the change touches login, sessions,
tokens, roles, permission checks, or any lookup of a record by an ID the caller supplies.

The rule format is described in [INPUT-AND-INJECTION.md](INPUT-AND-INJECTION.md#how-rules-are-written).

Split with other files:

- **Password hashing, token randomness and secret storage** are in SECRETS-AND-CRYPTO.md.
- **Cookie attributes and CSRF** are in API-AND-WEB.md.
- **Logging of authentication and authorization events** is in LOGGING-AND-ERRORS.md.

## Definitions

- **Subject:** the end user or service on whose behalf a request runs.
- **Protected resource:** any function or record that is not deliberately public.
- **Trusted layer:** server-side code the caller cannot modify. Client code, request
  headers the caller sets, and claims in unsigned or unverified tokens are not trusted.

---

### AUTH-001 Require authentication on every non-public entry point

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 6.3.4, 8.3.1 | CWE-306, CWE-287 | yes | `authn`, `web_framework` |

**Invariant**
- **Source:** any request to a route, RPC method, message handler or job trigger.
- **Sink:** a protected resource.
- **Control:**
  - Authentication is enforced by default (deny-by-default middleware, guard or filter).
    Public routes are opted out explicitly, in one reviewable place.
  - Every pathway to the same resource enforces the same authentication: API, admin,
    internal, webhooks, GraphQL resolvers, websockets, batch endpoints.
  - Webhooks and machine callers authenticate with a verified signature, mTLS or token.

**Applies when** the change adds or edits a route, handler, resolver, message consumer
or other entry point, or edits authentication middleware or route registration.

**Compliant**
```text
app.use(requireAuthentication)                 // default for all routes
app.public("GET /health", healthHandler)       // explicit, reviewable opt-out
webhook("/billing", verifySignature(BILLING_SECRET), handler)
```

**Non-compliant**
```text
app.get("/admin/export", exportHandler)        // relies on "nobody knows the URL"
if request.header("X-Internal") == "1": skipAuth()
```

**Not sufficient:** obscure URLs; network location alone ("it's internal"); checking
authentication in the client; authenticating the main API but not its batch or GraphQL
twin.

**Evidence:** the `file:line` of the route registration and the middleware or guard
that authenticates it.

---

### AUTH-002 Enforce function-level authorization in a trusted layer

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 8.2.1, 8.3.1 | CWE-862, CWE-285, CWE-284, CWE-602 | yes | `authz`, `web_framework` |

**Invariant**
- **Source:** an authenticated subject.
- **Sink:** a privileged function: admin actions, state changes, exports, role
  management, feature-flagged operations.
- **Control:**
  - Each function checks that the subject has an explicit permission for it, on the
    server, before doing any work.
  - Permissions come from server-side state (the session, or a verified token's claims
    as mapped by the server), never from request parameters or client state.
  - Default is deny: a missing permission or a failed lookup means no access.

**Applies when** the change adds or edits a privileged function, a role or permission,
or the authorization middleware.

**Compliant**
```text
route("POST /invoices/{id}/refund", requirePermission("invoice:refund"), refundHandler)
```

**Non-compliant**
```text
if request.body.isAdmin: deleteUser(id)
// hiding the button in the UI is the only control
if user.role != "guest": allow()            // allow-unless, not deny-unless
```

**Not sufficient:** hiding UI elements; checking roles in the client; checking
authentication but not permission.

**Evidence:** the `file:line` of each permission check that guards a changed function.

---

### AUTH-003 Enforce object-level and tenant authorization

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 8.2.2, 8.4.1 | CWE-639, CWE-863, CWE-284, CWE-566 | yes | `authz`, `data_access` |

**Invariant**
- **Source:** a record identifier supplied by the caller: path, query, body or header.
- **Sink:** reading, changing or deleting that record.
- **Control:**
  - The data access is scoped to records the subject may access, preferably in the query
    itself (owner, tenant or ACL condition), not by a check after loading.
  - In multi-tenant systems, every query carries the tenant from the session, never from
    the request.
  - Not-found and not-allowed return the same response, so IDs can't be probed.

**Applies when** the change reads or writes a record identified by caller input, or adds
a new query on tenant-scoped data.

**Compliant**
```text
order = orders.findOne(where: { id: request.params.id, tenantId: session.tenantId, ownerId: session.userId })
if order is null: return 404
```

**Non-compliant**
```text
order = orders.findById(request.params.id)          // any user's order
orders.find(where: { tenantId: request.query.tenant })
```

**Not sufficient:** unguessable IDs (UUIDs) as the only control; checking ownership in
the UI; checking only on read but not on update or delete.

**Evidence:** the `file:line` of each query that loads a caller-identified record,
showing the scope condition.

---

### AUTH-004 Enforce field-level authorization

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 8.2.3 | CWE-213, CWE-863 | yes | `authz`, `validation` |

**Invariant**
- **Source:** an authenticated subject reading or writing an object.
- **Sink:** fields with their own access rules: role, price, status, owner, internal
  notes, other users' personal data.
- **Control:** reads return only fields the subject may see; writes accept only fields
  the subject may change, checked against the object's current state where rules depend
  on it.

**Applies when** the change exposes or updates an object that has fields with different
access rules.

**Compliant**
```text
writable = (user.isAdmin) ? ADMIN_FIELDS : USER_FIELDS
update = pick(validatedInput, writable)
return serialize(order, view: viewFor(user))
```

**Non-compliant**
```text
users.update(id, request.body)          // caller can set role
return order                            // returns internal margin field
```

**Not sufficient:** hiding fields in the UI; filtering fields in the client.

**Evidence:** the `file:line` of the field allow-list or view used for reads and writes.

---

### AUTH-005 Apply the password policy

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 6.2.1, 6.2.2, 6.2.3, 6.2.4, 6.2.5, 6.2.6, 6.2.7, 6.2.8, 6.2.9, 6.2.10, 6.2.11, 6.2.12, 6.4.2 | CWE-521, CWE-620, CWE-640, CWE-549 | yes | `authn` |

**Invariant**
- **Source:** a password set or changed by a user.
- **Sink:** credential storage.
- **Control:**
  - Minimum 8 characters (15 recommended), at least 64 allowed.
  - Any characters allowed; no composition rules; no periodic forced rotation.
  - Checked against common and breached passwords, and against context-specific words
    (product and org names), at registration and change. Breached-password checks run
    against a local list or a k-anonymity range API approved by the org policy.
  - Password fields are masked (`type=password`); paste and password managers work.
  - Password change requires the current password.
  - The password is verified exactly as entered: no truncation, no case folding.
  - No password hints or knowledge-based questions.

**Applies when** the change implements registration, password change, password reset or
password verification.

**Compliant**
```text
if length(pw) < 8 or length(pw) > 128: reject
if isCommonOrBreached(pw): reject
verify(currentPassword) before setPassword(newPassword)
```

**Non-compliant**
```text
if not hasUpperLowerDigitSymbol(pw): reject
storeHash(pw.lower()[0:16])
```

**Not sufficient:** composition rules; maximum lengths under 64.

**Evidence:** the `file:line` of the password checks.

---

### AUTH-006 Limit authentication attempts

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 6.3.1, 6.6.3 | CWE-307, CWE-799 | yes | `authn`, `web_framework` |

**Invariant**
- **Source:** login, MFA code, password-reset and OTP endpoints.
- **Sink:** credential verification.
- **Control:** attempts are rate-limited per account and per source, with back-off or
  step-up (such as CAPTCHA) that does not let an attacker lock out a real user
  indefinitely.

**Applies when** the change adds or edits an endpoint that verifies a password, code or
token supplied by the caller.

**Compliant**
```text
limiter.check(key: ["login", account], max: 5, window: 15m, onExceed: requireStepUp)
limiter.check(key: ["login-ip", clientIp], max: 50, window: 15m)
```

**Non-compliant**
```text
verifyPassword(user, pw)           // unlimited attempts
lockAccountForever(after: 3)       // attacker-triggered lockout
```

**Not sufficient:** rate limiting only by IP; limits held in client state.

**Evidence:** the `file:line` of the limiter applied to each verification endpoint.

---

### AUTH-007 Create, rotate and validate session tokens safely

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 7.2.1, 7.2.2, 7.2.3, 7.2.4 | CWE-384, CWE-330, CWE-331 | yes | `authn` |

**Invariant**
- **Source:** a successful authentication or re-authentication.
- **Sink:** the session token issued to the client.
- **Control:**
  - Use the framework's session mechanism or a vetted token library.
  - Reference tokens come from a CSPRNG with at least 128 bits of entropy.
  - Issue a new token at login and re-authentication and invalidate the old one.
  - Tokens are verified by a trusted backend, never only by the client.
  - Static API keys are not used as user sessions.

**Applies when** the change creates sessions, logs users in, elevates privileges, or
edits session configuration.

**Compliant**
```text
onLogin(user): session.regenerate(); session.userId = user.id
```

**Non-compliant**
```text
session.userId = user.id                  // keeps the pre-login session ID (fixation)
token = base64(user.id + ":" + now())     // guessable
```

**Not sufficient:** encoding or hashing a predictable value; regenerating only on logout.

**Evidence:** the `file:line` where the session is created or regenerated.

---

### AUTH-008 Expire and terminate sessions

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 7.3.1, 7.3.2, 7.4.1, 7.4.2, 7.4.3, 7.4.4, 7.4.5, 7.6.1, 7.6.2 | CWE-613 | yes | `authn` |

**Invariant**
- **Source:** an existing session.
- **Sink:** continued access.
- **Control:**
  - Sessions have an inactivity timeout and an absolute lifetime.
  - Logout invalidates the session on the server. Self-contained tokens have a
    revocation or short-expiry mechanism.
  - Disabling or deleting an account terminates its sessions.
  - After a password or MFA change, the user can end all other sessions.
  - Logout is reachable from every authenticated page; administrators can end a user's
    sessions.
  - With federated login, local session lifetime and termination follow the identity
    provider's as documented, and sessions are never created silently without user
    action.

**Applies when** the change implements logout, account disablement, credential changes,
or session configuration.

**Compliant**
```text
logout(): sessionStore.destroy(session.id); clearCookie("session")
disableUser(id): sessionStore.destroyAllFor(id)
```

**Non-compliant**
```text
logout(): clearCookie("session")          // server session stays valid
jwt.sign(claims, expiresIn: "365d")       // no revocation
```

**Not sufficient:** deleting the cookie only; relying on browser close.

**Evidence:** the `file:line` of the server-side invalidation and the timeout settings.

---

### AUTH-009 Re-authenticate before sensitive account changes

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 7.5.1, 7.5.2, 6.2.3 | CWE-620, CWE-306 | yes | `authn` |

**Invariant**
- **Source:** a request to change email, phone, password, MFA settings or recovery
  details, or to manage sessions.
- **Sink:** the account's authentication attributes.
- **Control:** the request requires fresh, full re-authentication (or the current
  password for a password change) within the same flow.

**Applies when** the change implements any of those account changes.

**Compliant**
```text
changeEmail(newEmail): requireRecentAuth(maxAge: 5m); ...
```

**Non-compliant**
```text
changeEmail(newEmail): user.email = newEmail       // session alone is enough
```

**Not sufficient:** a confirmation email sent only to the new address.

**Evidence:** the `file:line` of the re-authentication check.

---

### AUTH-010 Validate self-contained tokens completely

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 9.1.1, 9.1.2, 9.1.3, 9.2.1, 9.2.2, 9.2.3, 9.2.4 | CWE-347, CWE-345, CWE-613, CWE-287 | yes | `authn` |

**Invariant**
- **Source:** a self-contained token (JWT, PASETO, SAML assertion) from a client or
  another service.
- **Sink:** any use of the token's claims.
- **Control:** before reading any claim, verify:
  - the signature or MAC, with an allow-list of algorithms (`none` never allowed, no
    mixing of symmetric and asymmetric for the same key);
  - that the key comes from pre-configured issuer configuration, not from token headers
    such as `jku`, `x5u` or `jwk` unless they are allow-listed;
  - expiry and not-before;
  - the audience is this service, and the token type is the one expected here (access
    token, not ID token).

  When the change *issues* tokens with a key shared across audiences, each token names
  exactly one intended audience.

**Applies when** the change parses, verifies or issues self-contained tokens.

**Compliant**
```text
claims = jwt.verify(token, key: ISSUER_KEYS, algorithms: ["RS256"], audience: "orders-api", issuer: ISSUER)
```

**Non-compliant**
```text
claims = jwt.decode(token)                          // no verification
jwt.verify(token, key, algorithms: token.header.alg)
```

**Not sufficient:** decoding and checking `exp` without a signature check; verifying the
signature but not the audience.

**Evidence:** the `file:line` of the verification call with its options.

---

### AUTH-011 Implement OAuth and OIDC clients and resource servers safely

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 10.1.1, 10.1.2, 10.2.1, 10.2.2, 10.3.1, 10.3.2, 10.3.3, 10.3.4, 10.5.1, 10.5.2, 10.5.3, 10.5.4, 10.5.5, 6.8.1, 6.8.2, 6.8.3, 6.8.4 | CWE-346, CWE-352, CWE-287, CWE-601 | yes | `authn` |

**Invariant**
- **Source:** responses from an authorization server or identity provider, and access
  tokens presented to a resource server.
- **Sink:** user identity and authorization decisions.
- **Control:**
  - Clients use the authorization code flow with PKCE and `state`, and check `nonce`
    and `iss`.
  - ID tokens are verified (AUTH-010) with `aud` equal to the client ID.
  - Users are identified by issuer plus subject, never by email alone.
  - Resource servers accept only tokens meant for them and enforce scopes.
  - Tokens stay in the backend where possible (backend-for-frontend).
  - Where a minimum authentication strength is required, check it from `acr`, `amr` or
    `auth_time`.
  - Back-channel logout tokens are checked for type, event claim and absence of `nonce`.

**Applies when** the change implements login with an external identity provider, or
accepts OAuth access tokens. Authorization servers are AUTH-015.

**Compliant**
```text
authorizeUrl(state: random(), codeChallenge: pkce.challenge, nonce: random())
user = findBy(issuer: idToken.iss, subject: idToken.sub)
```

**Non-compliant**
```text
user = findBy(email: idToken.email)         // account takeover across IdPs
response_type = "token"                     // implicit flow
```

**Not sufficient:** checking `state` but not `nonce`; prefix-matching redirect URIs.

**Evidence:** the `file:line` of the flow setup and the token checks.

---

### AUTH-012 Make account recovery as strong as login

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 6.4.1, 6.4.3, 6.4.4 | CWE-640, CWE-287 | yes | `authn` |

**Invariant**
- **Source:** a password-reset or account-recovery request.
- **Sink:** the account's credentials.
- **Control:**
  - Reset tokens and initial codes are random (CSPRNG), single-use, short-lived and
    bound to the account.
  - Recovery does not bypass MFA that the account has enabled.
  - The response does not reveal whether the account exists.

**Applies when** the change implements password reset, account recovery or initial
credential issuance.

**Compliant**
```text
token = csprng(32 bytes); store(hash(token), user, expires: 15m, used: false)
```

**Non-compliant**
```text
resetLink = "/reset?user=" + userId           // no secret
reset(): setPassword(); login()               // skips enabled MFA
```

**Not sufficient:** tokens that expire but are reusable; emailing a new password.

**Evidence:** the `file:line` of token generation, verification and MFA handling.

---

### AUTH-013 Handle MFA codes and out-of-band factors safely

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 6.3.3, 6.5.1, 6.5.2, 6.5.3, 6.5.4, 6.5.5, 6.6.1, 6.6.2 | CWE-287, CWE-294, CWE-330, CWE-308 | yes | `authn` |

**Invariant**
- **Source:** an MFA code, recovery code or out-of-band token.
- **Sink:** authentication.
- **Control:**
  - Access requires MFA (or an equivalent combination of factors) as ASVS Level 2
    expects; do not add new single-factor login paths.
  - Codes are generated by a CSPRNG and accepted only once.
  - Out-of-band codes expire within 10 minutes; TOTP codes within 30 seconds.
  - Codes are bound to the request that issued them.
  - Recovery codes are stored hashed.
  - SMS or phone codes are offered only with stronger alternatives.

**Applies when** the change implements MFA enrolment, verification or recovery codes.

**Compliant**
```text
if usedCodes.contains(user, code) or not totp.verify(code, window: 1): reject
usedCodes.add(user, code)
```

**Non-compliant**
```text
code = random.int(0, 999999)               // non-cryptographic random
store(recoveryCode)                        // plaintext
```

**Not sufficient:** expiry without single-use; rate limiting as the only control.

**Evidence:** the `file:line` of code generation and verification.

---

### AUTH-014 Remove default and shared accounts

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 6.3.2, 13.2.3 | CWE-1392, CWE-798, CWE-1188 | yes | `authn`, `iac` |

**Invariant**
- **Source:** seed data, migrations, setup scripts, container images and IaC.
- **Sink:** accounts that can authenticate in a deployed environment.
- **Control:** no default accounts (`admin`, `root`, `sa`) with known or default
  passwords; initial administrator credentials are generated per deployment and must be
  changed on first use; service credentials are never vendor defaults.

**Applies when** the change adds seed data, setup scripts, fixtures loaded outside tests,
or service configuration with credentials.

**Compliant**
```text
bootstrapAdmin(password: generateOneTimeSecret(), mustChangeOnFirstLogin: true)
```

**Non-compliant**
```text
insert users (name, password) values ('admin', hash('admin'))
DB_USER=sa  DB_PASSWORD=sa
```

**Not sufficient:** documenting that the default should be changed.

**Evidence:** the `file:line` of account provisioning.

---

### AUTH-015 Implement authorization servers and OpenID providers safely

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 10.4.1, 10.4.2, 10.4.3, 10.4.4, 10.4.5, 10.4.6, 10.4.7, 10.4.8, 10.4.9, 10.4.10, 10.4.11, 10.6.1, 10.6.2, 10.7.1, 10.7.2, 10.7.3 | CWE-601, CWE-287, CWE-294, CWE-613, CWE-285 | yes | `authn` |

**Invariant**
- **Source:** authorization requests, token requests and client registrations.
- **Sink:** issued codes and tokens.
- **Control:**
  - Redirect URIs are matched exactly against a per-client allow-list.
  - Authorization codes are single-use (reuse revokes tokens issued from them) and live
    at most 10 minutes.
  - PKCE is required for the code grant, and the `plain` method is rejected.
  - The implicit and password grants are off; each client gets only the grants and
    scopes it needs.
  - Public-client refresh tokens are sender-constrained or rotated with reuse detection,
    and every refresh token has an absolute expiry.
  - Confidential clients authenticate on token, PAR and revocation requests.
  - Users can see and revoke consents and refresh tokens; consent prompts name the
    client, scopes and lifetime.
  - Logout requests are confirmed or validated with `id_token_hint`.

**Applies when** the change implements or configures an OAuth authorization server or
OpenID provider. Most applications use a hosted provider; then this rule is
`not-applicable`.

**Compliant**
```text
if redirectUri not in client.registeredRedirectUris: reject      // exact match
if code.used: revokeTokensFrom(code); reject
```

**Non-compliant**
```text
if redirectUri.startsWith(client.baseUrl): allow()
grants: ["authorization_code", "implicit", "password"]
```

**Not sufficient:** prefix or wildcard redirect matching; long-lived refresh tokens
without rotation.

**Evidence:** the `file:line` of each check listed in the control.
