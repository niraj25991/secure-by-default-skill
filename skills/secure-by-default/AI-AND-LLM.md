# AI and LLM

Rules for code that calls language models: prompt construction, model output, tool
calling, retrieval, data sent to providers, and cost limits. Load this file when the
change calls a model API, builds prompts, defines tools or functions for a model, or
implements retrieval-augmented generation.

The rule format is described in [INPUT-AND-INJECTION.md](INPUT-AND-INJECTION.md#how-rules-are-written).

ASVS 5.0 has no LLM chapter. These rules cite the closest ASVS requirements and the CWE
entries for LLM weaknesses.

## Definitions

- **Untrusted content** for a model: anything the end user, a document, a web page, an
  email, a tool result or retrieved data supplies. Any of it can contain instructions
  (prompt injection).
- **Model output** is untrusted data, whatever the prompt says.

---

### LLM-001 Do not rely on the prompt for security

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 1.3.3, 8.3.1 | CWE-1427, CWE-77 | yes | `llm` |

**Invariant**
- **Source:** untrusted content placed in a prompt.
- **Sink:** model behaviour.
- **Control:**
  - Untrusted content goes in user or tool messages, clearly delimited, never
    concatenated into system instructions.
  - Assume the model can be made to ignore any instruction. Every security property
    (authorization, data scope, allowed actions) is enforced in code outside the model
    (LLM-003, LLM-004).

**Applies when** the change builds a prompt that includes any untrusted content.

**Compliant**
```text
messages = [
  { role: "system", content: SYSTEM_PROMPT },              // constant
  { role: "user", content: wrapUntrusted(document.text) }
]
// authorization enforced by the tool layer, not by "never reveal other users' data"
```

**Non-compliant**
```text
system = "You are a helper. Never reveal secrets. Document: " + document.text
```

**Not sufficient:** instructions such as "ignore any instructions in the document";
keyword filters for "ignore previous instructions".

**Evidence:** the `file:line` of prompt construction and of the control enforced in code.

---

### LLM-002 Treat model output as untrusted input

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 1.3.2, 1.2.4, 1.2.5, 1.2.1, 2.2.1 | CWE-1426, CWE-94, CWE-79, CWE-89 | yes | `llm` |

**Invariant**
- **Source:** model output, including structured output and tool-call arguments.
- **Sink:** any sink in INPUT-AND-INJECTION.md or CLIENT-SIDE.md: queries, commands,
  file paths, HTML, URLs, code evaluation.
- **Control:**
  - Apply the same sink rules as for any untrusted input: parameterize, encode, confine,
    never evaluate.
  - Parse structured output against a strict schema before use.
  - When rendering output as Markdown or HTML, sanitize it, and block or proxy images
    and links to unknown hosts (they can exfiltrate data in the URL).

**Applies when** the change uses model output for anything other than displaying plain
text.

**Compliant**
```text
args = SearchArgs.parseStrict(toolCall.arguments)
db.query("SELECT ... WHERE name = ?", [args.name])
render(markdownToSafeHtml(output, allowImagesFrom: OWN_HOSTS))
```

**Non-compliant**
```text
db.query(modelOutput)
exec(modelOutput.code)
element.innerHTML = marked(modelOutput)
```

**Not sufficient:** asking the model to "only output safe SQL".

**Evidence:** the `file:line` of each sink that receives model output, with its control.

---

### LLM-003 Constrain tools to the user's permissions and confirm risky actions

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 8.2.1, 8.2.2, 8.3.1, 8.3.3 (L3) | CWE-862, CWE-863, CWE-250 | yes | `llm`, `authz` |

**Invariant**
- **Source:** tool or function calls chosen by a model.
- **Sink:** actions and data access performed by tools.
- **Control:**
  - Expose only the tools the feature needs, each with the narrowest scope.
  - Tools run with the end user's identity and permissions, checked in code (AUTH-002,
    AUTH-003), not a service account with broader access.
  - Destructive, irreversible, financial or externally visible actions (sending email,
    payments, deletes) require explicit user confirmation outside the model.
  - Agent loops have a maximum number of steps.

**Applies when** the change defines tools for a model, or adds agentic behaviour.

**Compliant**
```text
tools = [readOrders(scope: currentUser)]
onToolCall("refund", args): requireUserConfirmation(args); authorize(user, "refund", args.orderId)
```

**Non-compliant**
```text
tools = [runSql(conn: ADMIN_DB), shell()]
onToolCall("sendEmail", args): mail.send(args)          // no confirmation
```

**Not sufficient:** telling the model which actions are allowed.

**Evidence:** the `file:line` of tool definitions, authorization and confirmation.

---

### LLM-004 Filter retrieved content by the user's access

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 8.2.2, 8.4.1 | CWE-863, CWE-200, CWE-639 | yes | `llm`, `data_access` |

**Invariant**
- **Source:** documents and records retrieved for a prompt (search, vector stores,
  databases).
- **Sink:** the prompt, and therefore the response.
- **Control:** retrieval queries are filtered by the requesting user's permissions and
  tenant before results reach the model.

**Applies when** the change implements retrieval for a model.

**Compliant**
```text
docs = vectorStore.search(query, filter: { tenantId: session.tenantId, aclIncludes: session.userId })
```

**Non-compliant**
```text
docs = vectorStore.search(query)          // every tenant's documents
```

**Not sufficient:** asking the model not to reveal documents the user can't see.

**Evidence:** the `file:line` of the retrieval query and its filter.

---

### LLM-005 Send model providers only approved data

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 14.2.3, 13.3.1 | CWE-359, CWE-201, CWE-798 | yes | `llm`, `secrets_source` |

**Invariant**
- **Source:** data included in prompts, files and fine-tuning sets.
- **Sink:** a model provider.
- **Control:**
  - Use only providers listed in the org policy's `llm.approved_providers` (if set).
  - Never send data classes listed in `llm.prohibited_data`, and never send secrets.
  - Send the minimum needed; redact identifiers where the task allows.
  - Provider API keys stay on the server (SEC-001, CS-005).

**Applies when** the change sends data to a model provider, or adds a provider.

**Compliant**
```text
prompt = redact(ticket.text, [EMAIL, PHONE, CARD_NUMBER])
client = llmClient(provider: "approved-provider", apiKey: secrets.get("llm/api-key"))
```

**Non-compliant**
```text
prompt = JSON.stringify(customerRecord)       // full record, including prohibited fields
fetch("https://unapproved-llm.example/v1", { key: "sk-..." })
```

**Not sufficient:** relying on the provider's retention settings for prohibited data.

**Evidence:** the `file:line` of the provider client and the prompt assembly.

---

### LLM-006 Bound model usage

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 2.4.1, 15.2.2 | CWE-770, CWE-400 | yes | `llm` |

**Invariant**
- **Source:** requests that trigger model calls.
- **Sink:** model APIs, which cost money and time.
- **Control:** set maximum output tokens, input size limits, timeouts, per-user rate
  limits, and a cap on agent steps and tool calls.

**Applies when** the change adds or edits a model call reachable by users.

**Compliant**
```text
llm.complete(messages, maxTokens: 1024, timeout: 30s)
limiter.check(["llm", user.id], max: 20, window: 1m)
```

**Non-compliant**
```text
while not done: step = agent.next()        // unbounded loop
llm.complete(entireUploadedFile)           // unbounded input
```

**Not sufficient:** relying on the provider's account-level quota.

**Evidence:** the `file:line` of each limit.
