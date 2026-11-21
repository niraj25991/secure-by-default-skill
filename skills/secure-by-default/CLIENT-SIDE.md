# Client side

Rules for code that runs in the browser (and webviews): DOM output, navigation, cross-
window messaging, browser storage, tokens in the client, and third-party scripts. Load
this file when the change edits browser code, frontend components or templates
rendered on the client.

The rule format is described in [INPUT-AND-INJECTION.md](INPUT-AND-INJECTION.md#how-rules-are-written).

Server-rendered output encoding is INJ-009. Security headers are API-006.

**Untrusted** here includes everything in INPUT-AND-INJECTION.md, plus URL fragments
and query strings, `postMessage` data, `window.name`, `document.referrer`, and data
from APIs that was originally written by users.

---

### CS-001 Write untrusted data to the DOM only through safe sinks

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 3.2.2, 1.3.1, 1.2.3 | CWE-79, CWE-116 | yes | `web_framework`, `languages` |

**Invariant**
- **Source:** untrusted data in the browser.
- **Sink:** HTML-parsing DOM APIs (`innerHTML`, `outerHTML`, `insertAdjacentHTML`,
  `document.write`), framework raw-HTML escape hatches, and attributes that run code
  (`on*` handlers, `style` with expressions).
- **Control:**
  - Render text with text APIs or the framework's default escaping.
  - When HTML is truly needed, pass it through an established HTML sanitizer with an
    allow-list, immediately before the sink.
  - Prefer Trusted Types where the stack supports them.

**Applies when** the change writes data into the DOM, or uses a raw-HTML API or escape
hatch.

**Compliant**
```text
element.textContent = comment.body
<p>{comment.body}</p>                                   // framework escapes
element.innerHTML = sanitizer.sanitize(html, ALLOWED)
```

**Non-compliant**
```text
element.innerHTML = comment.body
<div rawHtml={comment.body} />
element.setAttribute("onclick", userValue)
```

**Not sufficient:** sanitizing on the server and then concatenating more data on the
client; regex-based tag stripping; escaping only `<` and `>`.

**Evidence:** the `file:line` of each sink, with the safe API or sanitizer used.

---

### CS-002 Validate URLs before navigation and resource loading

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 1.2.2, 3.7.2 | CWE-79, CWE-601 | yes | `web_framework` |

**Invariant**
- **Source:** untrusted URLs.
- **Sink:** `location`, `window.open`, `href`, `src`, `action`, `formaction`, iframes,
  dynamic imports.
- **Control:** parse the URL and allow only `https:` (plus `http:` and `mailto:` where
  needed) and, for redirects or loads, only allowed hosts. `javascript:`, `data:` and
  `vbscript:` are rejected.

**Applies when** the change navigates to, links to, or loads a URL that comes from
untrusted data.

**Compliant**
```text
u = new URL(input, location.origin)
if u.protocol not in ["https:"] or u.host not in ALLOWED: reject
location.assign(u)
```

**Non-compliant**
```text
location.href = params.get("next")
<a href={user.website}>                 // javascript:alert(1)
```

**Not sufficient:** checking `startsWith("http")` without checking the host; deny-listing
`javascript:` with a case-sensitive check (`JavaScript:` and leading whitespace get
through).

**Evidence:** the `file:line` of the URL check and the sink.

---

### CS-003 Check origins on cross-window messages

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 3.5.5 | CWE-346, CWE-345 | yes | `web_framework` |

**Invariant**
- **Source:** `message` events from other windows, iframes and workers.
- **Sink:** any handling of `event.data`.
- **Control:** handlers check `event.origin` against an exact allow-list and validate
  the message shape before using it. Senders pass an explicit target origin, never `*`
  for sensitive data.

**Applies when** the change sends or receives `postMessage` messages.

**Compliant**
```text
onMessage(e): if e.origin != "https://pay.example.com": return; msg = schema.parse(e.data)
frame.postMessage(data, "https://pay.example.com")
```

**Non-compliant**
```text
onMessage(e): applySettings(e.data)
parent.postMessage({ token }, "*")
```

**Not sufficient:** `e.origin.includes("example.com")`.

**Evidence:** the `file:line` of the origin check and target origin.

---

### CS-004 Keep sensitive data out of browser storage

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 14.3.1, 14.3.3 | CWE-922, CWE-312 | yes | `web_framework` |

**Invariant**
- **Source:** sensitive data and tokens.
- **Sink:** `localStorage`, `sessionStorage`, IndexedDB, non-HttpOnly cookies, service
  worker caches.
- **Control:** sensitive data is not stored in the browser. Session tokens live in
  HttpOnly cookies where possible. Authenticated data is cleared from storage and the DOM
  on logout.

**Applies when** the change writes to browser storage, or implements logout.

**Compliant**
```text
// session in an HttpOnly cookie set by the server
onLogout(): storage.clear(); caches.deleteAll()
```

**Non-compliant**
```text
localStorage.setItem("accessToken", token)
localStorage.setItem("profile", JSON.stringify({ ssn, dob }))
```

**Not sufficient:** encoding or encrypting with a key that is also in the client.

**Evidence:** the `file:line` of each storage write and the logout clean-up.

---

### CS-005 Keep tokens and security decisions on the server

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 10.1.1, 8.3.1, 2.2.2, 13.3.1 | CWE-602, CWE-522, CWE-798 | yes | `authn`, `secrets_source` |

**Invariant**
- **Source:** credentials, API keys, access tokens and security decisions.
- **Sink:** client bundles, browser memory, client-side checks.
- **Control:**
  - No secrets in client code or build-time environment variables that are inlined into
    bundles.
  - Calls that need a secret go through a backend.
  - Client-side validation and authorization are for usability only; the server
    enforces them again (INJ-008, AUTH-002).

**Applies when** the change adds configuration or environment variables to the client
build, calls third-party APIs from the browser, or adds client-side checks.

**Compliant**
```text
fetch("/api/maps/geocode?q=" + encodeURIComponent(q))     // backend holds the key
```

**Non-compliant**
```text
const STRIPE_SECRET = import.meta.env.PUBLIC_STRIPE_SECRET
if (user.role === "admin") showDeleteButton()             // with no server check
```

**Not sufficient:** obfuscating the bundle.

**Evidence:** the `file:line` of the backend call or server-side check.

---

### CS-006 Never evaluate strings as code in the browser

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 1.3.2 | CWE-95, CWE-94 | yes | `languages` |

**Invariant**
- **Source:** untrusted strings.
- **Sink:** `eval`, `new Function`, string arguments to `setTimeout` or `setInterval`,
  dynamic `import()` of a computed URL, framework template compilation at runtime.
- **Control:** never pass untrusted data to these sinks. Use data-driven dispatch.

**Applies when** the change uses any of those sinks.

**Compliant**
```text
setTimeout(() => refresh(id), 1000)
handler = HANDLERS[msg.type]
```

**Non-compliant**
```text
setTimeout("refresh(" + id + ")", 1000)
new Function("return " + userFormula)()
```

**Not sufficient:** JSON-looking input checks before `eval`.

**Evidence:** the `file:line` of the dispatch or call.

---

### CS-007 Pin and verify third-party scripts

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 3.6.1 (L3), 3.7.1 | CWE-829, CWE-494 | yes | `web_framework` |

**Invariant**
- **Source:** scripts and styles loaded from other origins.
- **Sink:** the page.
- **Control:** prefer bundling dependencies. When loading from a CDN, pin an exact
  version and use Subresource Integrity. Use only supported client technologies.

**Applies when** the change adds a `<script>` or `<link>` from another origin, or a tag
manager or analytics snippet.

**Compliant**
```text
<script src="https://cdn.example/lib@4.2.1/lib.min.js" integrity="sha384-..." crossorigin="anonymous">
```

**Non-compliant**
```text
<script src="https://cdn.example/lib@latest/lib.js">
```

**Not sufficient:** pinning a major version only.

**Evidence:** the `file:line` of the tag.
