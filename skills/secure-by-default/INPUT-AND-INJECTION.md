# Input and injection

Rules for untrusted data that reaches an interpreter, parser, file system or process.
Load this file when the change reads external input or builds queries, commands, paths,
templates, markup, URLs, regular expressions or serialized data.

Split with other files:

- **DOM-side XSS** is in CLIENT-SIDE.md.
- **SSRF** and **mass assignment** are in API-AND-WEB.md.
- **Log injection** is in LOGGING-AND-ERRORS.md.
- **Prompt injection** is in AI-AND-LLM.md.

## Definitions

**Untrusted** means any value that crosses a trust boundary into this unit:

- request parts (path, query, body, headers, cookies)
- uploaded files and archive entries
- message-queue and webhook payloads
- responses from third-party APIs
- data read from storage that was originally written by users (second-order input)
- LLM output
- CLI arguments and environment, if the process can be started by a less-trusted party

Constants in the codebase and deployment configuration controlled by the operator are
trusted.

A **sink** is the API where data becomes code or structure: query text, a command line,
a file path, template source, markup, a regex, or a deserializer.

## How rules are written

This file is the template for every topic file. Each rule has:

| Field | Meaning |
|---|---|
| **ID and title** | `<PREFIX>-NNN`. The ID is stable; it is never reused or renumbered. |
| **ASVS** | ASVS 5.0 requirement IDs. Level 3 items carry the note "(L3)" and are included only where they close a CWE gap. |
| **CWE** | CWE IDs. The independent audit's findings are mapped to rules through these. |
| **Waivable by default** | Whether an org exception may waive the rule. Org policy can change this setting. |
| **Stack slots** | Which slots of the stack profile to read when mapping the rule to concrete APIs. |
| **Invariant** | Source, sink and required control. This is what must be true. |
| **Applies when** | Signals in the change that make the rule applicable. |
| **Compliant / Non-compliant** | Pseudocode patterns. Map them to the real APIs from the stack profile; never copy them literally. |
| **Not sufficient** | Fixes that look right but are not. |
| **Evidence** | What the change record must cite to claim `satisfied:*`. |

Input validation (INJ-008) and the sink controls in the other rules are **both**
required. Validation never replaces a sink control.

---

### INJ-001 Parameterize data-store queries

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 1.2.4 | CWE-89, CWE-564 | yes | `data_access` |

**Invariant**
- **Source:** any untrusted value, including second-order values read back from storage.
- **Sink:** query text executed by a SQL, HQL, JPQL, Cypher or similar engine. This
  includes an ORM's raw-query escape hatches.
- **Control:** values reach the engine only as bound parameters, or through a query
  builder or ORM call that binds them. Identifiers and keywords (table, column, sort
  direction, and `LIMIT` where it can't be bound) come from a server-side allow-list.

**Applies when** the change adds or edits query text or a query call site, uses a
raw-query API, or builds dynamic filtering, sorting or pagination.

**Compliant**
```text
db.query("SELECT * FROM orders WHERE id = ? AND owner_id = ?", [orderId, user.id])
orm.orders.find(where: { id: orderId, ownerId: user.id })
column = SORTABLE_COLUMNS[request.sort] or "created_at"    // allow-list map
db.query("SELECT ... ORDER BY " + column)                   // column is a constant
```

**Non-compliant**
```text
db.query("SELECT * FROM orders WHERE id = " + orderId)
db.query(format("... WHERE name = '%s'", name))
orm.rawUnsafe("... ORDER BY " + request.sort)
```

**Not sufficient:** escaping quotes by hand; blocklisting keywords; numeric casting as
the only control; stored procedures that build dynamic SQL internally; trusting a value
because "it came from our database".

**Evidence:** the `file:line` of each query call site touched, and the binding API used.

---

### INJ-002 Keep untrusted input out of NoSQL operators

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 1.2.4 | CWE-943 | yes | `data_access`, `validation` |

**Invariant**
- **Source:** untrusted input, especially structured input such as JSON bodies or query
  strings parsed into objects.
- **Sink:** document-store filter objects, query expressions, and server-side script
  evaluation.
- **Control:**
  - Values are checked to be the expected scalar type before they enter a filter.
  - Untrusted input never supplies keys or operators.
  - Server-side script evaluation never receives untrusted data.

**Applies when** the change builds a document-store query from request data.

**Compliant**
```text
email = validate(request.body.email, type: string, maxLength: 254)
users.findOne({ email: email })
```

**Non-compliant**
```text
users.findOne({ email: request.body.email })   // body may be {"$ne": null}
users.find(request.query)                      // client controls the whole filter
users.find({ $where: "this.name == '" + name + "'" })
```

**Not sufficient:** stripping `$` from strings, because objects still pass; relying on
the driver to reject operators.

**Evidence:** the `file:line` of each filter built from input, and the type check applied.

---

### INJ-003 Run processes without a shell and with fixed programs

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 1.2.5 | CWE-78, CWE-77, CWE-88 | yes | `languages` |

**Invariant**
- **Source:** untrusted input.
- **Sink:** process-execution APIs, above all those that go through a shell.
- **Control:**
  - Prefer a library or API to a subprocess.
  - If a subprocess is needed:
    - Start the program directly with an argument vector, not through a shell.
    - The program path is a constant.
    - Untrusted values appear only as separate arguments, after a `--` end-of-options
      marker where the program supports one.
    - Untrusted values are validated against an allow-list, which stops option
      injection.

**Applies when** the change starts a process or edits arguments passed to one.

**Compliant**
```text
run(["/usr/bin/convert", "--", inputPath, outputPath], shell: false)   // paths server-generated
```

**Non-compliant**
```text
run("convert " + filename + " out.png", shell: true)
system("ping -c 1 " + host)
run(["git", "clone", userUrl])    // userUrl = "--upload-pack=..." injects an option
```

**Not sufficient:** quoting by hand; blocklisting `; | & $`; escaping for one shell and
then running another.

**Evidence:** the `file:line` of each process call, showing the argument vector and that
no shell is used.

---

### INJ-004 Confine file paths to a base directory

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 5.3.2, 5.4.1, 5.3.3 (L3) | CWE-22, CWE-23, CWE-73 | yes | `languages`, `web_framework` |

**Invariant**
- **Source:** untrusted filenames, paths, archive entry names, and IDs used to build
  paths.
- **Sink:** file open, read, write and delete; include or require by path; archive
  extraction; static file serving; loading templates by path.
- **Control:**
  - Prefer server-generated names, such as a random ID, mapped to stored files. Keep the
    user's filename only as metadata.
  - If user input must form part of a path:
    - Reject absolute paths and path separators.
    - Canonicalize the joined path once.
    - Check that it stays under a fixed base directory.
  - Archive extraction applies the same check to every entry and rejects symbolic links.

**Applies when** the change builds a file system path from anything other than constants,
or extracts archives.

**Compliant**
```text
storedName = randomId()
base   = realpath(UPLOAD_DIR)
target = realpath(join(base, name))
if not target.startsWith(base + PATH_SEPARATOR): reject
```

**Non-compliant**
```text
open(UPLOAD_DIR + "/" + request.query.file)
include("pages/" + request.page + ".tpl")
for entry in archive: write(join(dest, entry.name), entry.data)
```

**Not sufficient:**
- Removing `../` once: `....//` survives.
- Checking a prefix without canonicalizing first.
- Validating before URL-decoding: double encoding gets through.
- `startsWith(base)` without a trailing separator: `/data/uploads-evil` passes.

**Evidence:** the `file:line` of each path construction, and the confinement check.

---

### INJ-005 Never evaluate untrusted input as code

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 1.3.2, 1.3.8 | CWE-94, CWE-95, CWE-917 | yes | `languages`, `web_framework` |

**Invariant**
- **Source:** untrusted input.
- **Sink:** any of:
  - `eval` and dynamic function construction
  - expression languages
  - dynamic import, require or class loading by name
  - reflection that calls methods by name
  - naming and directory (JNDI-style) lookups
- **Control:**
  - Untrusted input never reaches an evaluator.
  - Use data-driven dispatch instead: an allow-list map from input to a function or
    type.
  - Directory lookups use constant names, with remote code loading disabled.

**Applies when** the change uses any of the sink categories above, or dispatches by a
name supplied in input.

**Compliant**
```text
handler = HANDLERS[request.action] or reject
handler(args)
```

**Non-compliant**
```text
eval(request.formula)
loadClass(request.type).newInstance()
expressionParser.parse(request.filter).evaluate()
directory.lookup(request.resource)
```

**Not sufficient:** "safe eval" with restricted globals; blocklisting dangerous names.

If a feature genuinely needs user-written expressions, such as spreadsheet formulas, use
a purpose-built parser for a restricted grammar. Record that design decision as
`satisfied:judgment` with the rationale.

**Evidence:** the `file:line` of the dispatch, or confirmation that no evaluator receives
input.

---

### INJ-006 Keep untrusted input out of template source

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 1.3.7, 1.3.5 | CWE-1336 | yes | `templating` |

**Invariant**
- **Source:** untrusted input.
- **Sink:** template compilation, meaning template *source* text.
- **Control:**
  - Templates are fixed files or constants. Untrusted data goes in only as render
    context.
  - Templates that users may edit, such as customer email templates, use a logic-less
    or sandboxed engine with restricted features.
  - User-supplied Markdown, CSS, XSL or BBCode is rendered with scripting and
    expressions disabled.

**Applies when** the change renders a template built at runtime, or renders
user-supplied markup languages.

**Compliant**
```text
render("welcome.html", { name: user.name })
```

**Non-compliant**
```text
renderString("Hello " + user.name + "!")
compileTemplate(request.body.template)
```

**Not sufficient:** escaping or stripping template delimiters.

**Evidence:** the `file:line` of each render call, showing fixed template source.

---

### INJ-007 Escape LDAP and XPath inputs

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 1.2.6, 1.2.7 | CWE-90, CWE-643 | yes | `authn`, `data_access` |

**Invariant**
- **Source:** untrusted input.
- **Sink:** LDAP search filters and distinguished names; XPath expressions.
- **Control:**
  - LDAP: build filters with the library's filter builder, or escape values with
    filter escaping (RFC 4515). Escape DN parts with DN escaping (RFC 4514).
  - XPath: use precompiled expressions with variable binding.

**Applies when** the change builds an LDAP filter, a DN or an XPath expression.

**Compliant**
```text
ldap.search(base, filter.equals("uid", username))
xpath.compile("/users/user[@name=$name]").evaluate(doc, vars: { name: username })
```

**Non-compliant**
```text
ldap.search(base, "(uid=" + username + ")")      // username = "*)(uid=*"
xpath.evaluate("/users/user[@name='" + username + "']")
```

**Not sufficient:** escaping only `*`; using one escaping function for both filters and
DNs.

**Evidence:** the `file:line` of each filter or expression, and the escaping or binding
API used.

---

### INJ-008 Validate untrusted input at the trust boundary

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 2.2.1, 2.2.2, 1.1.1 | CWE-20, CWE-1284, CWE-602 | **no** | `validation`, `web_framework` |

**Invariant**
- **Source:** every untrusted input that enters the unit.
- **Sink:** the unit's business logic.
- **Control:** at the first server-side point that handles the input (a route handler,
  message consumer or CLI entry point):
  - Decode the input to canonical form once.
  - Validate it against a positive schema: type, length or size, range, format, and
    allowed values.
  - Reject or drop unexpected fields.
  - Use only the validated result after that point.
  - On failure, reject the input without partial processing.

  Client-side validation is a convenience, never this control.

**Applies when** the change adds or edits an entry point, adds a field to an existing
input, or reads a new external source (webhook, queue, third-party response, upload).

**Compliant**
```text
schema = {
  quantity: int(min: 1, max: 100),
  sku:      string(pattern: "^[A-Z0-9-]{4,20}$"),
  note:     string(maxLength: 500, optional)
}
input = schema.parseStrict(request.body)   // throws on failure, rejects unknown fields
placeOrder(input)
```

**Non-compliant**
```text
placeOrder(request.body)                    // unvalidated
schema.validate(request.body); placeOrder(request.body)   // validated, then the raw object is used
log(request.body.note); input = schema.parse(request.body) // used before validation
```

**Not sufficient:** type annotations without a runtime check; blocklists; validation only
in the browser; validating after the value has been logged, stored or forwarded.

**Evidence:** the `file:line` of each entry point touched, and the schema applied there.

---

### INJ-009 Encode output for its context

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 1.1.2, 1.2.1, 1.2.2, 1.2.3, 1.3.1, 1.3.4 | CWE-79, CWE-116 | yes | `templating` |

This rule covers server-rendered output and any HTML, JavaScript, JSON, URL or HTTP
header built on the server. DOM-side output is in CLIENT-SIDE.md.

**Invariant**
- **Source:** untrusted input, including second-order values.
- **Sink:** HTML body or attributes, inline script, JSON embedded in HTML, URLs, CSS,
  and HTTP response headers.
- **Control:**
  - Encode at output time, as the last step, for the exact context. Prefer template
    auto-escaping, after confirming in the stack profile that it is on.
  - URLs built from untrusted input allow only `http`, `https` and `mailto` schemes.
  - Raw-HTML escape hatches receive only the output of an established HTML sanitizer
    configured with an allow-list.
  - User-supplied SVG is sanitized, or served as an attachment from a separate origin.

**Applies when** the change renders untrusted data into any of the sinks above, adds a
raw-HTML escape hatch, or builds a URL or redirect from input.

**Compliant**
```text
render("profile.html", { bio: user.bio })              // auto-escaped
<a href="{{ safeUrl(user.website) }}">                   // scheme allow-listed, attribute quoted
<script>const cfg = {{ toJsonForScript(cfg) }}</script>  // escapes <, >, &, U+2028
render("post.html", { body: sanitizeHtml(post.body, ALLOWED_TAGS) | raw })
```

**Non-compliant**
```text
response.write("<p>Hello " + name + "</p>")
render("post.html", { body: post.body | raw })
<a href="{{ user.website }}">                            // javascript: works
<div title={{ name }}>                                   // unquoted attribute
```

**Not sufficient:**
- Encoding on input and storing the escaped value.
- Using one encoder for every context.
- Stripping HTML with a regex.
- Blocklisting `<script>`.

**Evidence:** the `file:line` of each render or output site touched, plus the engine's
auto-escape setting or the sanitizer used.

---

### INJ-010 Deserialize untrusted data only into data types

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 1.5.2 | CWE-502 | yes | `serialization` |

**Invariant**
- **Source:** untrusted bytes or text, including cookies, cache entries and queue
  messages that a less-trusted party could have written.
- **Sink:** any of:
  - native object deserializers that can build arbitrary types
  - YAML loaders in full or unsafe mode
  - JSON or XML mappers with polymorphic type handling enabled
- **Control:**
  - Parse untrusted data only with data-only formats (JSON, Protocol Buffers and
    similar) into explicit types.
  - Use safe-load modes for YAML.
  - Turn polymorphic typing off, or restrict it to an allow-list of types.
  - If native serialization can't be avoided, sign the payload and check the signature
    before deserializing, and use a type allow-list.

**Applies when** the change parses serialized data from any untrusted source, or changes
deserializer configuration.

**Compliant**
```text
order = json.parse(body, into: OrderDto)
config = yaml.safeLoad(text)
```

**Non-compliant**
```text
obj = nativeDeserialize(request.cookie("session"))
config = yaml.load(uploadedText)                  // full loader builds arbitrary types
mapper.enableDefaultTyping(); mapper.read(body)
```

**Not sufficient:** blocklisting known gadget classes; encrypting without integrity
protection.

**Evidence:** the `file:line` of each deserialization call, and the format and mode used.

---

### INJ-011 Disable external entities in XML parsers

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 1.5.1 | CWE-611, CWE-776 | yes | `serialization` |

**Invariant**
- **Source:** untrusted XML, including SOAP, SAML, SVG, RSS, XSLT and office documents.
- **Sink:** an XML parser or transformer.
- **Control:**
  - Disable DTD processing entirely (preferred). If that isn't possible, disable
    external general entities, external parameter entities and external DTD loading.
  - Limit entity expansion.
  - Configure this explicitly at parser construction; never rely on library defaults.

**Applies when** the change parses or transforms XML, or accepts any format that
contains XML.

**Compliant**
```text
parser = xmlParser(disallowDoctype: true, externalEntities: false, loadExternalDtd: false)
```

**Non-compliant**
```text
parser = xmlParser()                     // defaults vary by library and version
parser = xmlParser(externalGeneralEntities: false)   // parameter entities still on
```

**Not sufficient:** assuming the library's defaults are safe; disabling only general
entities.

**Evidence:** the `file:line` of the parser construction, and the flags set.

---

### INJ-012 Escape untrusted text in regular expressions and bound matching cost

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 1.2.9, 1.3.12 (L3) | CWE-1333 | yes | `languages` |

**Invariant**
- **Source:** untrusted input.
- **Sink:** regex construction, or regex matching against untrusted input.
- **Control:**
  - Escape untrusted text inserted into a pattern with the library's regex-escape
    function.
  - Patterns applied to untrusted input avoid nested or overlapping quantifiers.
    Alternatively, use a linear-time engine or a match timeout.
  - Bound input length before matching.

**Applies when** the change builds a regex at runtime, or adds or edits a pattern that
runs on untrusted input.

**Compliant**
```text
pattern = regex("^" + regexEscape(prefix) + "-[0-9]{1,6}$")
if length(input) > 256: reject
```

**Non-compliant**
```text
pattern = regex(request.query.search)
regex("^(a+)+$").match(input)            // exponential backtracking
```

**Not sufficient:** escaping only `.` and `*`.

**Evidence:** the `file:line` of each pattern, showing the escaping or the bounded form.

---

### INJ-013 Neutralize input for other interpreters

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 1.2.1 (headers), 1.2.8, 1.3.3, 1.3.9, 1.3.10, 1.3.11, 1.2.10 (L3) | CWE-74, CWE-93, CWE-113, CWE-134, CWE-1236 | yes | `languages`, `web_framework` |

**Invariant**
- **Source:** untrusted input.
- **Sink:** any of:
  - email headers and SMTP or IMAP commands
  - HTTP response headers
  - format strings
  - cache-protocol keys and values
  - LaTeX processors
  - spreadsheet and CSV exports
  - any other interpreter not covered by INJ-001 to INJ-012
- **Control:**
  - Use the interpreter's structured API. Pass mail headers and HTTP headers through
    the library's header setters, which reject CR and LF.
  - Format strings are always constants; untrusted values are only arguments.
  - LaTeX runs with shell escape disabled.
  - CSV and spreadsheet cells that start with `=`, `+`, `-`, `@`, a tab or a null are
    prefixed with a single quote.
  - For anything else, allow-list characters and length.

**Applies when** the change writes untrusted input to any of the sinks above.

**Compliant**
```text
mail.setHeader("Subject", subject)               // library rejects CR/LF
log.info("user %s logged in", name)              // constant format string
```

**Non-compliant**
```text
smtp.send("Subject: " + subject + "\r\n" + body)
printf(userMessage)
response.rawHeader("Location: " + next)
```

**Not sufficient:** stripping only `\n`.

**Evidence:** the `file:line` of each sink, and the API used.

---

### INJ-014 Handle input with bounded, memory-safe operations

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 1.4.1, 1.4.2, 1.4.3 | CWE-787, CWE-125, CWE-119, CWE-120, CWE-121, CWE-122, CWE-416, CWE-190, CWE-476 | yes | `languages` |

**Applies when** the unit's language is memory-unsafe (C, C++, assembly), or the change
uses unsafe features in a memory-safe language: unsafe blocks, FFI, native buffers,
pointer arithmetic.

**Invariant**
- **Source:** untrusted lengths, offsets, counts and content.
- **Sink:** memory copies, indexing, allocation, and pointer use.
- **Control:**
  - Copies are bounded by the *destination* size.
  - Size arithmetic is checked for overflow before allocating or indexing.
  - Lengths and offsets read from input are checked against the actual buffer.
  - Every allocation has exactly one owner and is freed exactly once. No pointer is
    used after it is freed.
  - Pointers are checked for null before dereferencing.
  - Prefer sized containers and views to raw buffers.

**Compliant**
```text
if n > dest.capacity: reject
copy(dest, src, n)
if count > MAX / elemSize: reject
buf = allocate(count * elemSize)
```

**Non-compliant**
```text
copy(dest, src, src.length)              // bounded by source, not destination
buf = allocate(count * elemSize)         // unchecked overflow
free(p); ... use(p)
```

**Not sufficient:** asserts that are compiled out of release builds; checking the
signedness of a length but not its range.

**Evidence:** the `file:line` of each bounded copy and overflow check.
