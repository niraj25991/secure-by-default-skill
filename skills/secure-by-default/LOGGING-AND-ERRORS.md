# Logging and errors

Rules for security logging, log integrity, and error handling. Load this file when the
change adds or edits logging, error handling, exception handlers, error responses or
audit events.

The rule format is described in [INPUT-AND-INJECTION.md](INPUT-AND-INJECTION.md#how-rules-are-written).

---

### LOG-001 Neutralize untrusted data in logs

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 16.4.1 | CWE-117, CWE-93 | yes | `logging` |

**Invariant**
- **Source:** untrusted data written to logs.
- **Sink:** log files and log pipelines.
- **Control:** use structured logging, with untrusted values as separate fields. If logs
  are plain text, encode CR, LF and other control characters.

**Applies when** the change logs any untrusted value.

**Compliant**
```text
log.warn("login failed", { username: input.username })
```

**Non-compliant**
```text
log.warn("login failed for " + input.username)    // "bob\nINFO admin logged in"
```

**Not sufficient:** truncating the value.

**Evidence:** the `file:line` of each log call with untrusted data.

---

### LOG-002 Never log secrets or restricted data

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 16.2.5 | CWE-532, CWE-312, CWE-359 | yes | `logging` |

**Invariant**
- **Source:** credentials, tokens, session IDs, keys, full payment card numbers, and data
  classes the org forbids in logs.
- **Sink:** logs, traces, metrics labels, error reports.
- **Control:** these values are never logged. Other sensitive data is masked or hashed as
  its protection level requires. Request and response bodies, headers, and whole objects
  are not logged without redaction.

**Applies when** the change adds logging, tracing or error reporting near sensitive
data, or logs requests, headers or objects.

**Compliant**
```text
log.info("payment created", { paymentId, last4: card.last4 })
logger(redact: ["authorization", "cookie", "password", "token"])
```

**Non-compliant**
```text
log.debug("request", request.headers)       // Authorization header
log.info("user", user)                      // whole object
```

**Not sufficient:** lowering the log level to debug.

**Evidence:** the `file:line` of the log call or redaction configuration.

---

### LOG-003 Log security events

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 16.3.1, 16.3.2, 16.3.3, 16.3.4 | CWE-778, CWE-223 | yes | `logging` |

**Invariant**
- **Source:** security-relevant events.
- **Sink:** the security log.
- **Control:** log, without sensitive values:
  - authentication successes and failures, with the factor type
  - authorization failures
  - input-validation failures and other attempts to bypass security controls
  - unexpected errors and security-control failures (for example a TLS failure to a
    backend)

**Applies when** the change implements authentication, authorization, validation or
other security controls.

**Compliant**
```text
securityLog.event("authz.denied", { subject: user.id, action: "invoice:refund", resource: invoiceId })
```

**Non-compliant**
```text
if not allowed: return 403                 // silent
```

**Not sufficient:** logging only successes.

**Evidence:** the `file:line` of each security event log.

---

### LOG-004 Make log entries attributable

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 16.2.1, 16.2.2, 16.2.3, 16.2.4 | CWE-778 | yes | `logging` |

**Invariant**
- **Source:** security log entries.
- **Sink:** investigation and correlation.
- **Control:** each entry records when (UTC or with offset), where (service, host),
  who (subject ID, client IP from API-010) and what (event and outcome), in the repo's
  common log format. Logs go only to the destinations the repo already uses for logs;
  don't add new sinks (files, third-party services) without saying so in the record.

**Applies when** the change adds security log entries or a new logger.

**Compliant**
```text
securityLog.event("auth.login", { outcome: "failure", subject: username, ip: clientIp, at: nowUtc() })
```

**Non-compliant**
```text
print("login failed")
```

**Not sufficient:** relying on the log line's position in a file for timing.

**Evidence:** the `file:line` of the logger configuration or event call.

---

### LOG-005 Return generic errors to clients

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 16.5.1, 13.4.2 | CWE-209, CWE-200, CWE-497 | yes | `web_framework`, `logging` |

**Invariant**
- **Source:** exceptions and error details.
- **Sink:** responses to clients.
- **Control:** unexpected or security-sensitive errors return a generic message and a
  correlation ID. Stack traces, queries, internal paths, versions, keys and tokens stay
  in server logs.

**Applies when** the change adds error handling or error responses.

**Compliant**
```text
onError(e): id = newId(); log.error("unhandled", { id, error: e }); respond(500, { error: "internal_error", id })
```

**Non-compliant**
```text
respond(500, { error: e.message, stack: e.stack })
respond(400, "SQL error: " + e.query)
```

**Not sufficient:** hiding details only when a production flag is set correctly.

**Evidence:** the `file:line` of the error handler.

---

### LOG-006 Fail closed

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 16.5.2, 16.5.3 | CWE-636, CWE-755, CWE-390, CWE-280 | yes | `languages` |

**Invariant**
- **Source:** errors in security checks, validation, external calls and transactions.
- **Sink:** the decision to continue processing.
- **Control:**
  - An error in a security control denies the request; it never grants access.
  - Exceptions are not swallowed in security-relevant code.
  - When a dependency fails, the application degrades safely (timeouts, circuit
    breakers) rather than skipping checks.

**Applies when** the change adds error handling around authentication, authorization,
validation, payments, or external calls.

**Compliant**
```text
try { allowed = authz.check(user, action) } catch (e) { log.error(...); allowed = false }
```

**Non-compliant**
```text
try { authz.check(user, action) } catch (e) { /* ignore */ }
if fraudService.unavailable: approvePayment()
```

**Not sufficient:** logging the error and then continuing as if the check passed.

**Evidence:** the `file:line` of the error path.
