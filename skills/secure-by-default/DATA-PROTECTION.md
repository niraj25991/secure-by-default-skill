# Data protection

Rules for sensitive data at rest, in responses, in caches, and when shared with third
parties. Load this file when the change stores, returns, caches, exports or shares
personal or otherwise sensitive data.

The rule format is described in [INPUT-AND-INJECTION.md](INPUT-AND-INJECTION.md#how-rules-are-written).

Split with other files:

- **Secrets** are in SECRETS-AND-CRYPTO.md.
- **Sensitive data in browser storage** is in CLIENT-SIDE.md.
- **Sensitive data in logs** is in LOGGING-AND-ERRORS.md.
- **Sending data to model providers** is in AI-AND-LLM.md.

## Definitions

**Sensitive data** is data the org classifies as needing protection: personal data,
financial data, health data, credentials, internal business data. If the org policy or
the repo has a classification, use it. Otherwise treat personal data, payment data,
health data, government IDs and precise location as sensitive.

---

### DATA-001 Identify the sensitive data a change touches

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 14.1.1, 14.2.4 | CWE-200, CWE-359 | yes | `data_access` |

**Invariant**
- **Source:** new or changed fields, tables, events, payloads or exports.
- **Sink:** any of the sinks in DATA-002 to DATA-006.
- **Control:** before writing the code, list which fields are sensitive and their
  protection level (from the org classification if there is one). Apply the protection
  that level requires: encryption, access control, retention, logging limits.

**Applies when** the change adds or changes a data model, schema, event, API payload or
export.

**Compliant**
```text
// change record rationale: "users.date_of_birth: personal data, level confidential;
// encrypted column, excluded from default serializer and logs"
```

**Non-compliant**
```text
addColumn("users", "ssn", type: string)       // no classification, no protection
```

**Not sufficient:** assuming a field is harmless because it is "only internal".

**Evidence:** the `file:line` of the model or schema change, and the rationale naming
each sensitive field and its protection.

---

### DATA-002 Keep sensitive data out of URLs

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 14.2.1 | CWE-598, CWE-200 | yes | `web_framework`, `http_client` |

**Invariant**
- **Source:** sensitive data or tokens.
- **Sink:** URL paths and query strings, which end up in logs, history, referrers and
  proxies.
- **Control:** send sensitive values in the request body or headers.

**Applies when** the change builds URLs, links, redirects or API routes that carry data.

**Compliant**
```text
POST /search  { "ssn": "..." }
```

**Non-compliant**
```text
GET /search?ssn=123-45-6789
redirect("/welcome?token=" + sessionToken)
```

**Not sufficient:** encoding the value in the URL.

**Evidence:** the `file:line` of the route or request construction.

---

### DATA-003 Return only the fields the caller needs

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 15.3.1, 14.2.6 (L3) | CWE-200, CWE-213, CWE-359 | yes | `web_framework`, `data_access` |

**Invariant**
- **Source:** data objects loaded from storage.
- **Sink:** API responses, rendered pages, exports, events.
- **Control:** responses are built from an explicit allow-list of fields (a DTO, view or
  serializer). Full database entities are never serialized directly.

**Applies when** the change returns, renders, exports or publishes data objects.

**Compliant**
```text
return { id: user.id, displayName: user.displayName }
return UserPublicView.from(user)
```

**Non-compliant**
```text
return user                       // includes passwordHash, email, internal flags
return orders.findAll()           // every column, every row
```

**Not sufficient:** removing fields in the client; deny-lists of fields to strip.

**Evidence:** the `file:line` of the serializer or view.

---

### DATA-004 Prevent caching of sensitive responses

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 14.2.2, 14.3.2 | CWE-524, CWE-525 | yes | `web_framework` |

**Invariant**
- **Source:** responses that contain sensitive or user-specific data.
- **Sink:** browser caches, CDNs, reverse proxies, application caches.
- **Control:**
  - Sensitive responses send `Cache-Control: no-store`.
  - Shared caches never store user-specific responses; cache keys include the user when
    per-user caching is intended.
  - Application caches holding sensitive data are purged after use or have short TTLs.

**Applies when** the change returns sensitive data or adds caching.

**Compliant**
```text
response.header("Cache-Control", "no-store")
cache.set(key: ["profile", user.id], value, ttl: 60s)
```

**Non-compliant**
```text
cdn.cache("/api/me", ttl: 1h)               // one user's data served to others
cache.set("profile", value)                 // key lacks the user
```

**Not sufficient:** `Cache-Control: private` alone for highly sensitive data.

**Evidence:** the `file:line` of the cache header or cache call.

---

### DATA-005 Do not send sensitive data to untrusted third parties

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 14.2.3 | CWE-359, CWE-201 | yes | `http_client` |

**Invariant**
- **Source:** sensitive data.
- **Sink:** analytics, trackers, error reporters, advertising SDKs, third-party APIs not
  approved for that data.
- **Control:** only send sensitive data to processors the org has approved for it, and
  only the minimum needed. Scrub it from analytics events and error reports.

**Applies when** the change adds or edits a call to an external service, analytics
event, error reporting, or third-party SDK.

**Compliant**
```text
analytics.track("checkout_completed", { orderValueBand: band(total) })
errorReporter.init(beforeSend: scrubPersonalData)
```

**Non-compliant**
```text
analytics.track("checkout", { email: user.email, address: user.address })
```

**Not sufficient:** hashing emails before sending them to an ad platform (they are
easily reversed).

**Evidence:** the `file:line` of each external call and the fields sent.

---

### DATA-006 Encrypt sensitive data at rest according to its level

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 14.2.4 | CWE-311, CWE-312 | yes | `data_access`, `iac` |

**Invariant**
- **Source:** sensitive data.
- **Sink:** databases, object storage, files, backups, message queues.
- **Control:** storage encryption is on for every store that holds sensitive data. Data
  at the highest protection levels is also encrypted at field level with keys from a key
  management service (SEC-004).

**Applies when** the change adds a store, a sensitive column, or a new place that writes
sensitive data.

**Compliant**
```text
column("tax_id", encrypted: true, keyRef: "kms://orders/pii")
bucket("exports", encryption: "kms")
```

**Non-compliant**
```text
writeFile("/tmp/export.csv", customers)       // plaintext, outside managed storage
```

**Not sufficient:** relying only on disk encryption for the highest protection levels.

**Evidence:** the `file:line` of the store configuration or encrypted field.

---

### DATA-007 Bound retention and deletion

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 14.2.4, 14.2.7 (L3) | CWE-212, CWE-359 | yes | `data_access` |

**Invariant**
- **Source:** sensitive data.
- **Sink:** long-term storage, backups, exports, temp files.
- **Control:** new stores of sensitive data have a defined retention period and deletion
  path. Temporary copies are deleted when the operation finishes.

**Applies when** the change adds a store, export or temporary copy of sensitive data.

**Compliant**
```text
export = tempFile(); try { ... } finally { secureDelete(export) }
table("audit_events", retention: 400d)
```

**Non-compliant**
```text
copyAllCustomersTo("analytics_snapshot")      // no expiry, no owner
```

**Not sufficient:** relying on manual clean-up.

**Evidence:** the `file:line` of the retention setting or deletion path.
