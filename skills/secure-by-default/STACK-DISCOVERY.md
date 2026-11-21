# Stack discovery

Build a profile of the repo so each rule's invariant can be mapped to concrete APIs. The
profile records the ecosystems, frameworks and libraries the repo uses, and the secure
idioms it already has. It is cached in `.secure-by-default/stack.json`.

## Ground rules

- **Read-only and offline.** Do not install packages, run builds, run project code or
  query package registries. Read files only.
- **Never read or record secret values.** Do not open `.env`, `*.pem`, `*.key`,
  credential files or secret stores. Record only *where* secrets come from, such as
  "env var via `process.env`" or "Vault client".
- **Don't guess.** Mark a slot you couldn't determine as `unknown`. Mark something you
  searched for and found not to be in use as `absent`. Both are valid results.
- **Skip generated and vendored code:** `node_modules/`, `vendor/`, `.venv/`, `venv/`,
  `dist/`, `build/`, `target/`, `bin/`, `obj/`, `.git/`, `.secure-by-default/`.

## 0. Check the cache

```
node <skill-dir>/validate-stack.cjs .secure-by-default/stack.json --root .
```

This validates the cached profile and compares its `fingerprint` with the repo's current
one: a SHA-256 over the sorted paths and contents of every file in
[Fingerprint inputs](#fingerprint-inputs).

- **Exit 0 (fresh):** reuse the profile and stop here, unless a changed file lies
  outside every profiled unit; then profile that unit and add it.
- **Exit 2 (stale)** or a missing file: rebuild the whole profile.
- **Exit 1 (invalid):** rebuild the whole profile.

To print the current fingerprint for a new profile:

```
node <skill-dir>/validate-stack.cjs --fingerprint .
```

## 1. Find units

A **unit** is a directory with its own manifest. A monorepo has many units. Profile only
the units that contain files this change touches, plus any unit they import from in the
same repo.

| Ecosystem key | Manifests | Lockfiles |
|---|---|---|
| `npm` | `package.json` | `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lockb` |
| `maven` | `pom.xml` | (none; versions are in the pom) |
| `gradle` | `build.gradle`, `build.gradle.kts` | `gradle.lockfile` |
| `pypi` | `pyproject.toml`, `requirements*.txt`, `setup.py`, `setup.cfg`, `Pipfile` | `poetry.lock`, `Pipfile.lock`, `uv.lock` |
| `nuget` | `*.csproj`, `*.fsproj`, `Directory.Packages.props` | `packages.lock.json` |
| `go` | `go.mod` | `go.sum` |
| `cargo` | `Cargo.toml` | `Cargo.lock` |
| `rubygems` | `Gemfile` | `Gemfile.lock` |
| `composer` | `composer.json` | `composer.lock` |
| `iac` | `*.tf`, `Dockerfile*`, `docker-compose*.yml`, `Chart.yaml`, k8s manifests, `serverless.yml`, CloudFormation/SAM templates | `.terraform.lock.hcl` |

The ecosystem key is also the key into `policy/org-policy.yaml`. For an ecosystem not in
the table, use its common package-manager name and set `"ecosystem_known": false`.

## 2. Fill the slots

For each unit, fill every slot. Use the most reliable source first: **lockfile, then
manifest, then config, then code.** Record which source you used.

| Slot | What to find | Where to look |
|---|---|---|
| `languages` | Source languages in the unit | File extensions, manifest |
| `web_framework` | HTTP or app framework and version | Lockfile; entry-point code |
| `data_access` | ORM or query builder; **also** any raw driver or string-built SQL | Lockfile; grep for raw driver calls |
| `authn` | Authentication library, session or token mechanism | Lockfile; middleware registration |
| `authz` | How permissions are enforced: guards, decorators, policy engine, inline checks | Route definitions; decorators |
| `templating` | Template engine **and whether auto-escaping is on** | Engine config; read it, never assume the default |
| `validation` | Schema or validation library and where it runs (edge, controller, model) | Lockfile; handler code |
| `http_client` | Outbound HTTP client(s) | Lockfile; grep for client construction |
| `secrets_source` | Where credentials come from | Config loading code; IaC |
| `crypto` | Crypto, hashing and password-hashing libraries | Lockfile; imports |
| `serialization` | Formats parsed from untrusted input, and **any unsafe deserializer** (native object deserialization, YAML full-load, pickle-like) | Imports; grep |
| `logging` | Logging library and any redaction or structured-logging config | Lockfile; logger setup |
| `llm` | Model SDKs, prompt construction, tool/function definitions, retrieval sources | Lockfile; imports |
| `iac` | IaC tools and cloud provider(s) | Unit files |
| `test_paths` | Globs for test code and fixtures | Test-runner config; directory layout |

Each slot is an object:

```json
{ "value": "express@4.19.2", "status": "found", "confidence": "high", "source": "package-lock.json" }
```

- `status` is `found`, `absent` or `unknown`.
  - `found`: `value` and `source` are set, and confidence is not `none`.
  - `absent`: you checked and it isn't used; `value` is `null`.
  - `unknown`: you couldn't tell; `value` is `null` and confidence is `none`.
- For slots that can hold several values (`languages`, `http_client`, `test_paths`, and
  others), `value` is an array.
- The `templating` slot also has `auto_escape`: `true` or `false` as read from the
  engine's configuration, or `null` if you couldn't determine it.

## 3. Find existing idioms

For each concern this change touches, find how the unit **already** handles it. Look at
two or three call sites, not one. For each idiom, record:

- `concern`: one of `input-validation`, `sql`, `nosql`, `command`, `path`,
  `output-encoding`, `authn`, `authz`, `secrets`, `crypto`, `http-outbound`,
  `deserialization`, `logging`, `error-handling`, `llm`
- `name`: a short description, such as "zod schema via `validate(schema)` middleware"
- `locations`: one to three `file:line` references
- `verdict`: compared with the matching invariant in the topic file:
  - `meets-invariant`: safe to reuse
  - `violates`: **do not copy**. Record it in the change record's `findings` as
    `pre-existing`.
  - `unknown`: you couldn't tell. Do not rely on it for `satisfied:*` without further
    evidence.

The repo using an idiom is not evidence that it's safe. A helper named `sanitize()`
proves nothing until you've read it.

## 4. Confidence

| Confidence | Meaning |
|---|---|
| `high` | From a lockfile or explicit configuration |
| `medium` | From a manifest only (version range, not resolved) |
| `low` | Inferred from code patterns or imports |
| `none` | Used with `status: unknown` |

If a rule depends on a slot with `low` or `none` confidence, prefer marking the rule
`unmapped` over guessing an API. This is intended.

## 5. Write the cache

Write `.secure-by-default/stack.json` with the fingerprint from step 0, then validate
it ([stack.schema.json](stack.schema.json) is the format):

```
node <skill-dir>/validate-stack.cjs .secure-by-default/stack.json --root .
```

Make sure `.secure-by-default/` is listed in `.gitignore`.

```json
{
  "schema_version": "1",
  "generated_at": "2026-11-21T19:40:00Z",
  "fingerprint": "sha256:9f2c…",
  "units": [
    {
      "path": "services/api",
      "ecosystem": "npm",
      "ecosystem_known": true,
      "slots": {
        "languages":     { "value": ["typescript"], "status": "found", "confidence": "high", "source": "tsconfig.json" },
        "web_framework": { "value": "express@4.19.2", "status": "found", "confidence": "high", "source": "package-lock.json" },
        "data_access":   { "value": ["prisma@5.14.0", "pg@8.11.5 (raw)"], "status": "found", "confidence": "high", "source": "package-lock.json" },
        "templating":    { "value": null, "status": "absent", "confidence": "high", "source": "package-lock.json", "auto_escape": null },
        "secrets_source":{ "value": "env via process.env, loaded by dotenv in dev", "status": "found", "confidence": "low", "source": "src/config.ts:4" }
      },
      "idioms": [
        {
          "concern": "sql",
          "name": "Prisma client queries",
          "locations": ["src/users/repo.ts:18", "src/orders/repo.ts:40"],
          "verdict": "meets-invariant"
        },
        {
          "concern": "sql",
          "name": "prisma.$queryRawUnsafe with template string",
          "locations": ["src/reports/export.ts:77"],
          "verdict": "violates"
        }
      ]
    }
  ]
}
```

(The example's `slots` object is shortened. A real profile has every slot from step 2.)

## Fingerprint inputs

`validate-stack.cjs` hashes these files, skipping the excluded directories listed under
ground rules and never following symbolic links:

- Every manifest and lockfile in the [units table](#1-find-units) that can be
  recognised by name. Kubernetes manifests and CloudFormation templates can't be; a
  change to one is caught by the "changed file outside every profiled unit" check in
  step 0
- Framework and security configuration that can change a rule's mapping:
  - `settings.py`, `*/settings/*.py`
  - `application*.yml`, `application*.yaml`, `application*.properties`
  - `appsettings*.json`, `web.config`
  - `next.config.*`, `nuxt.config.*`, `vite.config.*`, `angular.json`, `svelte.config.*`
  - `config/initializers/*.rb`, `config/application.rb`
  - `config/packages/security.yaml`
  - `tsconfig.json`

`.env` files and secret files are never fingerprint inputs.

## Limits

- Sample at most about 50 source files per unit for slots and idioms. Prefer entry
  points, route definitions, middleware and data-access modules.
- An uncommon stack still gets a profile, with `unknown` slots and no idioms. The
  change record will then show which rules could not be mapped. That's intended, not a
  failure.
