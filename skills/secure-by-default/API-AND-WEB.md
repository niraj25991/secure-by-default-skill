# API and web

Rules for HTTP handlers and web services: request forgery, binding, outbound requests,
redirects, CORS, headers, cookies, uploads, resource limits and business-logic integrity.
Load this file when the change adds or edits HTTP handlers, GraphQL resolvers, websocket
handlers, uploads, outbound HTTP calls, or web server configuration.

The rule format is described in [INPUT-AND-INJECTION.md](INPUT-AND-INJECTION.md#how-rules-are-written).

---

### API-001 Protect state-changing requests from cross-site forgery

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 3.5.1, 3.5.2, 3.5.3, 3.3.2 | CWE-352 | yes | `web_framework`, `authn` |

**Invariant**
- **Source:** a cross-origin request that the browser sends with the user's cookies.
- **Sink:** any state-changing operation authenticated by cookies.
- **Control:**
  - State changes use non-safe methods (POST, PUT, PATCH, DELETE); GET never changes
    state.
  - Cookie-authenticated state changes require an anti-CSRF token (framework built-in),
    or a custom header that forces a CORS preflight, or strict `Sec-Fetch-Site`
    validation.
  - Session cookies have an appropriate `SameSite` attribute (defence in depth).

**Applies when** the change adds a state-changing endpoint, or edits CSRF or cookie
configuration. Endpoints authenticated only by a bearer token in a header are not
exposed to CSRF; record them as `not-applicable` with that reason.

**Compliant**
```text
app.use(csrfProtection)                     // framework built-in
route("POST /account/email", changeEmail)
```

**Non-compliant**
```text
route("GET /account/delete", deleteAccount)
app.disableCsrf()                            // "the frontend broke"
```

**Not sufficient:** checking `Referer` only; relying on `SameSite` alone; a CSRF token
that isn't checked on the server.

**Evidence:** the `file:line` of the CSRF middleware or the per-route check.

---

### API-002 Bind only allow-listed fields from requests

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 15.3.3, 8.2.3 | CWE-915 | yes | `web_framework`, `data_access`, `validation` |

**Invariant**
- **Source:** request bodies and parameters.
- **Sink:** model or entity creation and update.
- **Control:** each endpoint binds an explicit set of fields (a DTO, schema or
  allow-list). Request data is never passed whole to a model constructor or update.

**Applies when** the change creates or updates records from request data.

**Compliant**
```text
input = UpdateProfileSchema.parseStrict(request.body)    // displayName, bio only
users.update(session.userId, input)
```

**Non-compliant**
```text
users.update(id, request.body)
new User(request.params)
```

**Not sufficient:** a deny-list of forbidden fields; hiding fields in the form.

**Evidence:** the `file:line` of the binding schema or allow-list.

---

### API-003 Restrict server-side requests to allowed destinations

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 1.3.6, 13.2.4, 13.2.5, 15.3.2 | CWE-918 | yes | `http_client` |

**Invariant**
- **Source:** a URL, hostname, IP or path that the caller influences: webhook targets,
  image or document fetchers, import-from-URL, link previews, PDF renderers.
- **Sink:** outbound requests from the server.
- **Control:**
  - Validate the destination against an allow-list of schemes, hosts and ports.
  - When arbitrary hosts are a feature, resolve the name and reject private, loopback,
    link-local and metadata addresses, and connect to the address that was checked.
  - Do not follow redirects, or re-validate every hop.
  - Send outbound traffic through an egress proxy where the platform has one.

**Applies when** the change makes an outbound request whose destination comes from input
or stored user data.

**Compliant**
```text
url = parseUrl(input)
if url.scheme != "https" or url.host not in ALLOWED_HOSTS: reject
http.get(url, followRedirects: false)
```

**Non-compliant**
```text
http.get(request.query.url)
http.get("http://" + request.body.host + "/status")
```

**Not sufficient:** string checks such as `startsWith("https://good.com")`; deny-lists
of `localhost`; validating the hostname but connecting after a fresh DNS lookup.

**Evidence:** the `file:line` of the destination check and the request call.

---

### API-004 Redirect only to allowed destinations

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 3.7.2 | CWE-601 | yes | `web_framework` |

**Invariant**
- **Source:** a redirect target that the caller influences (`next`, `returnTo`,
  `redirect_uri`).
- **Sink:** HTTP redirects and client-side navigation.
- **Control:** redirect only to relative paths on the same site, or to hosts on an
  allow-list. Reject scheme-relative URLs (`//evil.com`) and backslash tricks.

**Applies when** the change redirects to a URL taken from input.

**Compliant**
```text
target = request.query.next
if not isSafeRelativePath(target): target = "/"
redirect(target)
```

**Non-compliant**
```text
redirect(request.query.next)
```

**Not sufficient:** checking that the URL contains your domain.

**Evidence:** the `file:line` of the redirect validation.

---

### API-005 Configure CORS with an allow-list

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 3.4.2 | CWE-942, CWE-346 | yes | `web_framework` |

**Invariant**
- **Source:** the `Origin` header of a cross-origin request.
- **Sink:** `Access-Control-Allow-Origin` and `Access-Control-Allow-Credentials`.
- **Control:** allowed origins are a fixed list compared exactly. Never reflect the
  request's origin. Never combine `*` with credentials or sensitive data.

**Applies when** the change adds or edits CORS configuration.

**Compliant**
```text
cors(origins: ["https://app.example.com"], credentials: true)
```

**Non-compliant**
```text
response.header("Access-Control-Allow-Origin", request.header("Origin"))
cors(origin: "*", credentials: true)
if origin.endsWith("example.com"): allow()        // evilexample.com
```

**Not sufficient:** regexes without anchors; allowing `null`.

**Evidence:** the `file:line` of the CORS configuration.

---

### API-006 Send security headers

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 3.4.1, 3.4.3, 3.4.4, 3.4.5, 3.4.6, 4.1.1, 3.2.1, 3.5.4 | CWE-693, CWE-1021, CWE-79 | yes | `web_framework` |

**Invariant**
- **Source:** every HTTP response.
- **Sink:** the browser's handling of the response.
- **Control:**
  - `Strict-Transport-Security` with `max-age` of at least one year and
    `includeSubDomains`.
  - A `Content-Security-Policy` with `object-src 'none'`, `base-uri 'none'`, and nonces,
    hashes or an allow-list for scripts.
  - CSP `frame-ancestors` to control framing.
  - `X-Content-Type-Options: nosniff`.
  - A `Referrer-Policy`.
  - A correct `Content-Type` with a charset on every response with a body.
  - Uploaded or API content that must not render is served with
    `Content-Disposition: attachment` or a sandboxing CSP.
  - Separate applications are served from separate hostnames, so they don't share an
    origin.

**Applies when** the change sets up a web server or framework, adds middleware, or
serves new content types. Prefer setting headers once, centrally.

**Compliant**
```text
app.use(securityHeaders({ hsts: { maxAge: 31536000, includeSubDomains: true }, csp: CSP_WITH_NONCES }))
```

**Non-compliant**
```text
csp = "default-src * 'unsafe-inline' 'unsafe-eval'"
```

**Not sufficient:** `X-Frame-Options` alone; a CSP that allows `unsafe-inline` scripts.

**Evidence:** the `file:line` of the header middleware or configuration.

---

### API-007 Set secure cookie attributes

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 3.3.1, 3.3.2, 3.3.3, 3.3.4 | CWE-614, CWE-1004, CWE-1275 | yes | `web_framework`, `authn` |

**Invariant**
- **Source:** cookies set by the application.
- **Sink:** the browser cookie store.
- **Control:**
  - `Secure` on every cookie.
  - `HttpOnly` on session and other cookies scripts don't need.
  - A deliberate `SameSite` value (`Lax` or `Strict` for sessions).
  - The `__Host-` prefix unless the cookie must be shared with other hosts.

**Applies when** the change sets cookies or edits session cookie configuration.

**Compliant**
```text
setCookie("__Host-session", id, secure: true, httpOnly: true, sameSite: "Lax", path: "/")
```

**Non-compliant**
```text
setCookie("session", id)
setCookie("session", id, sameSite: "None")    // without a reason and Secure
```

**Not sufficient:** setting `Secure` only in production configs that the code does not
enforce.

**Evidence:** the `file:line` of the cookie or session configuration.

---

### API-008 Handle file uploads safely

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 5.2.1, 5.2.2, 5.2.3, 5.3.1, 5.4.1, 5.4.2, 5.4.3 | CWE-434, CWE-409, CWE-400 | yes | `web_framework` |

**Invariant**
- **Source:** uploaded files.
- **Sink:** storage, processing and serving.
- **Control:**
  - Limit size before reading the whole body. Check archives against uncompressed size
    and file count before extracting.
  - Allow-list extensions and check the content matches (magic bytes, or re-encoding
    images).
  - Store outside the web root or in object storage, under a generated name, never
    executable.
  - Serve with a safe `Content-Type` and `Content-Disposition: attachment`, ideally
    from a separate origin.
  - Scan with the org's malware scanner before serving, where one exists.
  - Paths are confined as in INJ-004.

**Applies when** the change accepts, stores, processes or serves uploaded files.

**Compliant**
```text
upload(maxBytes: 10MB, allowedTypes: ["image/png", "image/jpeg"])
if sniffType(bytes) not in allowedTypes: reject
objectStore.put(key: randomId(), bytes, contentType: sniffed)
```

**Non-compliant**
```text
save(WEB_ROOT + "/uploads/" + file.name, file.bytes)
if file.name.endsWith(".png"): accept()
```

**Not sufficient:** checking only the client-supplied `Content-Type`; checking only the
extension.

**Evidence:** the `file:line` of the size limit, type check and storage call.

---

### API-009 Limit resource use and automation

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 2.4.1, 15.2.2, 4.3.1, 5.2.1 | CWE-770, CWE-400, CWE-799 | yes | `web_framework` |

**Invariant**
- **Source:** any caller, authenticated or not.
- **Sink:** expensive operations: search, export, report generation, email or SMS
  sending, LLM calls, GraphQL queries, bulk endpoints.
- **Control:**
  - Rate-limit per user and per source.
  - Bound sizes: request body, page size, batch size, query depth and cost.
  - Set timeouts on work and on outbound calls.

**Applies when** the change adds an endpoint that is expensive, sends messages, or
accepts a caller-controlled amount of work.

**Compliant**
```text
pageSize = min(request.query.limit or 50, 100)
limiter.check(["export", user.id], max: 3, window: 1h)
```

**Non-compliant**
```text
results = search(request.query.q, limit: request.query.limit)     // limit=10000000
sendSms(request.body.phone, code)                                // unlimited
```

**Not sufficient:** limits enforced only in the client; limits on authenticated users
only.

**Evidence:** the `file:line` of each limit.

---

### API-010 Trust forwarded headers only from known proxies, and frame requests consistently

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 4.1.3, 15.3.4, 4.2.1, 4.1.2 | CWE-348, CWE-290, CWE-444 | yes | `web_framework`, `iac` |

**Invariant**
- **Source:** `X-Forwarded-For`, `X-Real-IP`, `Forwarded`, `X-Forwarded-Host` and
  similar headers; request framing between proxies and servers.
- **Sink:** client IP used for rate limits, audit logs and access decisions; host used
  for links; request boundaries.
- **Control:**
  - The framework's trusted-proxy setting names the actual proxies, so these headers are
    only honoured from them.
  - Absolute URLs (password reset links) use a configured base URL, not the `Host`
    header.
  - Proxies and servers agree on message boundaries: requests with both
    `Content-Length` and `Transfer-Encoding`, or malformed framing, are rejected
    (request smuggling).
  - Only user-facing endpoints redirect HTTP to HTTPS; service APIs refuse plain HTTP
    instead of redirecting.

**Applies when** the change reads the client IP or host, or edits proxy, load balancer
or listener settings.

**Compliant**
```text
app.trustProxy(["10.0.0.0/8"])           // the load balancer range
resetLink = CONFIG.publicBaseUrl + "/reset/" + token
```

**Non-compliant**
```text
ip = request.header("X-Forwarded-For")
resetLink = "https://" + request.header("Host") + "/reset/" + token
```

**Not sufficient:** taking the first entry of `X-Forwarded-For`.

**Evidence:** the `file:line` of the proxy setting or the IP and host source.

---

### API-011 Lock down GraphQL

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 4.3.1, 4.3.2 | CWE-770, CWE-200 | yes | `web_framework` |

**Invariant**
- **Source:** GraphQL queries.
- **Sink:** the GraphQL executor.
- **Control:** depth, cost or amount limits (or persisted-query allow-lists) are on;
  introspection is off in production unless the API is public; every resolver applies
  AUTH-002 and AUTH-003.

**Applies when** the change adds or edits a GraphQL schema, resolver or server
configuration.

**Compliant**
```text
graphql(schema, validationRules: [depthLimit(8), costLimit(1000)], introspection: env != "production")
```

**Non-compliant**
```text
graphql(schema)                            // unbounded nesting, introspection on
```

**Not sufficient:** limiting only HTTP body size.

**Evidence:** the `file:line` of the server configuration and resolver checks.

---

### API-012 Secure websocket connections

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 4.4.1, 4.4.2, 4.4.3, 4.4.4 | CWE-1385, CWE-319 | yes | `web_framework`, `authn` |

**Invariant**
- **Source:** websocket handshakes and messages.
- **Sink:** the websocket server.
- **Control:** use `wss://`; check `Origin` against an allow-list during the handshake;
  authenticate the connection from the existing HTTPS session or a dedicated short-lived
  token; authorize each message type as AUTH-002 does for routes.

**Applies when** the change adds or edits websocket endpoints.

**Compliant**
```text
ws.onUpgrade(req): if req.origin not in ALLOWED_ORIGINS or not sessionValid(req): reject
```

**Non-compliant**
```text
ws.onUpgrade(req): accept()
```

**Not sufficient:** authenticating only the first message.

**Evidence:** the `file:line` of the handshake checks.

---

### API-013 Parse input unambiguously

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 15.3.5, 15.3.6, 15.3.7 | CWE-1321, CWE-843, CWE-235 | yes | `languages`, `web_framework` |

**Invariant**
- **Source:** request parameters and JSON bodies.
- **Sink:** comparisons, object merges, and code that assumes one value per parameter.
- **Control:**
  - Use strict comparisons and explicit type checks (no loose equality on input).
  - Never merge or assign untrusted objects into existing objects with keys like
    `__proto__`, `constructor` or `prototype`; use maps or null-prototype objects, or
    schema-parsed input.
  - Decide how duplicate parameters are handled and reject unexpected arrays.

**Applies when** the change compares input values, merges input into objects, or reads
parameters that could repeat.

**Compliant**
```text
if typeof(input.pin) != "string" or input.pin !== stored: reject
settings = Map.from(validated.entries())
```

**Non-compliant**
```text
if input.pin == stored: allow()           // "0" == 0, [] == ""
deepMerge(config, request.body)           // {"__proto__": {"isAdmin": true}}
```

**Not sufficient:** stripping `__proto__` but not `constructor.prototype`.

**Evidence:** the `file:line` of the comparison or merge.

---

### API-014 Keep business operations atomic and in order

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 2.3.1, 2.3.2, 2.3.3, 2.3.4, 2.2.3 | CWE-362, CWE-367, CWE-841 | yes | `data_access` |

**Invariant**
- **Source:** concurrent or out-of-order requests.
- **Sink:** balances, stock, coupons, quotas, multi-step workflows.
- **Control:**
  - A check and the action that depends on it run in one transaction or under a lock,
    or as one atomic conditional update.
  - Multi-step flows verify on the server that earlier steps completed.
  - Business limits are enforced on the server.

**Applies when** the change implements a check-then-act on shared state, a limited
resource, or a multi-step flow.

**Compliant**
```text
updated = db.execute("UPDATE accounts SET balance = balance - ? WHERE id = ? AND balance >= ?", [amt, id, amt])
if updated == 0: reject
```

**Non-compliant**
```text
if account.balance >= amt: account.balance -= amt; save(account)    // race
```

**Not sufficient:** client-side step tracking; disabling the submit button.

**Evidence:** the `file:line` of the transaction, lock or conditional update.

---

### API-015 Ship no debug or development features to production

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 13.4.1, 13.4.2, 13.4.3, 13.4.4, 13.4.5, 15.2.3 | CWE-489, CWE-215, CWE-548 | yes | `web_framework`, `iac` |

**Invariant**
- **Source:** debug modes, test routes, admin consoles, API docs, metrics and health
  detail endpoints, directory listing, the TRACE method, source-control metadata.
- **Sink:** a production deployment.
- **Control:** debug is off in production by default; development-only routes are not
  registered in production builds; documentation and monitoring endpoints are not
  public unless intended; directory listing and TRACE are off.

**Applies when** the change adds debug features, test or seed routes, docs or
monitoring endpoints, or edits server configuration.

**Compliant**
```text
if CONFIG.env == "development": app.mount("/__debug", debugRoutes)
app.debug = CONFIG.debug              // defaults to false
```

**Non-compliant**
```text
app.debug = true
app.get("/test/reset-db", resetDatabase)
```

**Not sufficient:** hiding endpoints behind undocumented paths.

**Evidence:** the `file:line` of the configuration or conditional registration.
