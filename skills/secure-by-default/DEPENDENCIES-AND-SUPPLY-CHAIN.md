# Dependencies and supply chain

Rules for adding, upgrading and building with third-party code. Load this file when the
change adds, upgrades or removes a dependency, edits a manifest or lockfile, edits build
scripts, or edits CI/CD pipelines.

The rule format is described in [INPUT-AND-INJECTION.md](INPUT-AND-INJECTION.md#how-rules-are-written).

This skill runs offline, so it cannot query vulnerability databases or registries. Use
local tools the repo already has (DEP-003), and say so in the record when none exist.

---

### DEP-001 Add dependencies only when needed and allowed

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 15.1.2, 15.2.1 | CWE-1104, CWE-1357, CWE-829 | yes | — |

**Invariant**
- **Source:** a new direct dependency.
- **Sink:** the manifest.
- **Control:**
  - Prefer the standard library, the framework, or a dependency the unit already has.
  - Check the org policy for the ecosystem: the package is not banned, and if
    `new_dependencies` is `approved-only` it is on the approved list; if it is `deny`,
    an exception is required.
  - Choose packages that are widely used and actively maintained. Say why in the
    record's rationale.
  - Type the package name exactly; watch for look-alike names.

**Applies when** the change adds a direct dependency.

**Compliant**
```text
// rationale: "needs RFC 5545 parsing; no existing dependency does it; 'icalendar-lib'
// is on the approved list for pypi"
```

**Non-compliant**
```text
add dependency "left-pad-utils"         // trivial function, unknown maintainer
add dependency "reqeusts"               // typo of a popular package
```

**Not sufficient:** download counts alone; "it's only a dev dependency" for packages
that run at build time.

**Evidence:** the `file:line` of the manifest entry, and the rationale.

---

### DEP-002 Pin and lock dependency versions

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 15.2.4 (L3), 15.1.2 | CWE-829, CWE-494, CWE-1357 | yes | — |

**Invariant**
- **Source:** dependency declarations.
- **Sink:** builds and deployments.
- **Control:**
  - The lockfile is updated in the same change and committed, with integrity hashes
    where the ecosystem supports them.
  - No floating references: no `latest`, `*`, git branches, or unpinned URLs.
  - Container base images and CI actions are pinned to a digest or commit SHA.

**Applies when** the change edits a manifest, lockfile, Dockerfile `FROM`, or CI action
reference.

**Compliant**
```text
"dependencies": { "zod": "3.23.8" }        // and package-lock.json updated
uses: actions/checkout@<40-char commit sha>
FROM python:3.12-slim@sha256:...
```

**Non-compliant**
```text
"dependencies": { "zod": "latest" }
pip install git+https://github.com/org/lib@main
uses: some/action@v1
```

**Not sufficient:** pinning direct dependencies without committing the lockfile.

**Evidence:** the `file:line` of the manifest entry and the lockfile change.

---

### DEP-003 Do not introduce known-vulnerable versions

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 15.2.1, 15.1.1 | CWE-1395, CWE-1104 | yes | — |

**Invariant**
- **Source:** a dependency version added or changed.
- **Sink:** the build.
- **Control:**
  - Run the repo's local, offline vulnerability tooling if it has any, and record it in
    `verification.checks`.
  - Without one, don't pick a version the agent knows to be vulnerable, prefer the
    latest stable release, and mark the rule `satisfied:judgment` with the rationale
    "no offline vulnerability check available".
  - Never downgrade a dependency to an older major line without saying why.

**Applies when** the change adds or changes a dependency version.

**Compliant**
```text
// verification.checks: { tool: "osv-scanner (offline DB)", result: "pass" }
```

**Non-compliant**
```text
"lodash": "4.17.4"          // known prototype-pollution fixes are in later versions
```

**Not sufficient:** assuming a version is fine because the build passes.

**Evidence:** the manifest `file:line`, plus the check entry or the rationale.

---

### DEP-004 Resolve packages only from expected registries

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 15.2.4 (L3) | CWE-427, CWE-1357 | yes | — |

**Invariant**
- **Source:** package resolution.
- **Sink:** the registries a build pulls from.
- **Control:**
  - Internal packages use a scoped namespace mapped to the internal registry, so a
    public package with the same name cannot be substituted.
  - Registry configuration matches the org policy's `registries` for the ecosystem.
  - No extra public index URLs that could shadow internal names.

**Applies when** the change adds an internal package, edits registry configuration
(`.npmrc`, `pip.conf`, `settings.xml`, `nuget.config`), or adds an index URL.

**Compliant**
```text
@acme:registry=https://npm.internal.acme.example/
```

**Non-compliant**
```text
pip install --extra-index-url https://pypi.org/simple acme-internal-utils
```

**Not sufficient:** relying on internal package names being obscure.

**Evidence:** the `file:line` of the registry configuration.

---

### DEP-005 Keep build and CI pipelines tamper-resistant

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 15.2.4 (L3), 13.3.1, 13.3.2 | CWE-494, CWE-829, CWE-250, CWE-78 | yes | `iac` |

**Invariant**
- **Source:** build scripts, CI workflows, install hooks, and data from pull requests
  (branch names, titles, bodies).
- **Sink:** build runners and the credentials they hold.
- **Control:**
  - No `curl | sh` or downloads without checksum verification.
  - CI tokens get the least permissions needed; secrets are not exposed to workflows
    triggered by untrusted forks.
  - Pull-request data is passed to scripts as environment variables, never interpolated
    into shell commands.
  - Third-party actions and images are pinned (DEP-002).

**Applies when** the change edits CI/CD workflows, build scripts, Makefiles, or package
install hooks.

**Compliant**
```text
permissions: { contents: read }
env: { TITLE: ${{ github.event.pull_request.title }} }
run: ./scripts/check-title.sh "$TITLE"
```

**Non-compliant**
```text
run: echo "${{ github.event.pull_request.title }}"      // shell injection
run: curl https://get.example.sh | bash
on: pull_request_target  // with checkout of the PR head and secrets available
```

**Not sufficient:** trusting that only maintainers open pull requests.

**Evidence:** the `file:line` of the workflow or script.
