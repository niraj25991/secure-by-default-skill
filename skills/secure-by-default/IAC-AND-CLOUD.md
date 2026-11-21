# Infrastructure as code and cloud

Rules for Terraform, CloudFormation, Pulumi, Kubernetes manifests, Helm charts,
Dockerfiles and cloud configuration. Load this file when the change edits any of these,
or IAM policies, network rules or managed-service settings.

The rule format is described in [INPUT-AND-INJECTION.md](INPUT-AND-INJECTION.md#how-rules-are-written).

Pinning images and CI actions is DEP-002. Hardcoded secrets are SEC-001, which applies
to IaC too.

---

### IAC-001 Grant least-privilege IAM

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 13.2.2, 13.3.2 | CWE-250, CWE-269, CWE-732 | yes | `iac` |

**Invariant**
- **Source:** IAM policies, roles, service accounts and Kubernetes RBAC.
- **Sink:** permissions granted to workloads and people.
- **Control:** grant specific actions on specific resources. No wildcard actions or
  resources for workloads; no administrator roles for application workloads; one
  identity per workload.

**Applies when** the change creates or edits IAM policies, roles, bindings or RBAC.

**Compliant**
```text
allow actions: ["storage:GetObject"] on resources: ["arn:...:bucket/reports/*"]
```

**Non-compliant**
```text
allow actions: ["*"] on resources: ["*"]
roleBinding: cluster-admin -> serviceAccount: app
```

**Not sufficient:** a broad policy with a comment to narrow it later.

**Evidence:** the `file:line` of the policy statement.

---

### IAC-002 Keep resources private by default

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 13.2.4, 13.4.5 | CWE-284, CWE-668, CWE-200 | yes | `iac` |

**Invariant**
- **Source:** storage buckets, databases, caches, queues, load balancers, security groups
  and firewall rules.
- **Sink:** exposure to the internet.
- **Control:**
  - Storage and data services are private, with public-access blocks on.
  - Ingress from `0.0.0.0/0` or `::/0` is allowed only on intended public ports (80,
    443) of intended public endpoints. Admin ports (SSH, RDP, database ports) are never
    open to the internet.

**Applies when** the change creates storage, data services, network rules or public
endpoints.

**Compliant**
```text
bucket("reports", publicAccessBlock: all)
ingress(port: 443, from: "0.0.0.0/0", target: publicLoadBalancer)
```

**Non-compliant**
```text
bucket("reports", acl: "public-read")
ingress(port: 22, from: "0.0.0.0/0")
database(publiclyAccessible: true)
```

**Not sufficient:** unguessable bucket names.

**Evidence:** the `file:line` of the resource and its access settings.

---

### IAC-003 Encrypt data in managed services

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 14.2.4, 12.3.1, 12.3.3 | CWE-311, CWE-319 | yes | `iac` |

**Invariant**
- **Source:** managed data stores and service endpoints.
- **Sink:** storage and network transport.
- **Control:** encryption at rest is on (customer-managed keys where the org policy
  requires them); connections require TLS; load balancers redirect or refuse plain
  HTTP for user-facing endpoints.

**Applies when** the change creates or edits a data store, queue, cache, load balancer
or listener.

**Compliant**
```text
database(storageEncrypted: true, kmsKey: key.arn, requireTls: true)
listener(port: 443, protocol: "HTTPS", tlsPolicy: "TLS1.2+")
```

**Non-compliant**
```text
cache(transitEncryption: false)
listener(port: 80, protocol: "HTTP", forwardTo: app)
```

**Not sufficient:** encrypting at rest but leaving transport in plaintext.

**Evidence:** the `file:line` of the encryption settings.

---

### IAC-004 Reference secrets; never inline them

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 13.3.1, 13.3.2 | CWE-798, CWE-312, CWE-522 | yes | `iac`, `secrets_source` |

**Invariant**
- **Source:** credentials that infrastructure needs.
- **Sink:** IaC source, variable files, plan output, state files, container environment
  definitions.
- **Control:** reference secrets from the secret manager by name or ARN. Mark variables
  sensitive. Keep IaC state in an encrypted, access-controlled backend. Never commit
  variable files with real values.

**Applies when** the change passes a credential to infrastructure or edits state
backends.

**Compliant**
```text
env: { DB_PASSWORD: secretRef("orders-db/password") }
variable "api_key" { sensitive = true }
```

**Non-compliant**
```text
env: { DB_PASSWORD: "hunter2" }
backend "local" {}                     // state with secrets on a laptop
```

**Not sufficient:** base64 in Kubernetes Secrets manifests committed to the repo.

**Evidence:** the `file:line` of the secret reference.

---

### IAC-005 Run containers with least privilege

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 15.2.5 (L3), 13.2.2 | CWE-250, CWE-269, CWE-538 | yes | `iac` |

**Invariant**
- **Source:** Dockerfiles, pod specs, task definitions.
- **Sink:** the container runtime.
- **Control:**
  - Run as a non-root user.
  - No privileged mode, host namespaces, host paths or added capabilities unless the
    workload needs them, and then documented.
  - Read-only root filesystem where possible; drop all capabilities by default.
  - No secrets or build credentials left in image layers; use multi-stage builds.

**Applies when** the change edits a Dockerfile or a workload spec.

**Compliant**
```text
USER 10001
securityContext: { runAsNonRoot: true, readOnlyRootFilesystem: true, allowPrivilegeEscalation: false, capabilities: { drop: ["ALL"] } }
```

**Non-compliant**
```text
securityContext: { privileged: true }
hostNetwork: true
COPY .npmrc . ; RUN npm ci ; (token left in the layer)
```

**Not sufficient:** deleting a secret file in a later layer.

**Evidence:** the `file:line` of the user and security context settings.

---

### IAC-006 Restrict egress and protect instance metadata

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 13.2.4, 13.2.5 | CWE-918, CWE-284 | yes | `iac` |

**Invariant**
- **Source:** workloads making outbound connections.
- **Sink:** the internet, internal networks and the cloud metadata service.
- **Control:** egress is restricted to what the workload needs (network policies,
  security groups, egress proxies). The instance metadata service requires session
  tokens (for example IMDSv2) and a hop limit that keeps it out of containers that
  don't need it.

**Applies when** the change creates compute, network policies or security groups.

**Compliant**
```text
instance(metadataOptions: { httpTokens: "required", httpPutResponseHopLimit: 1 })
networkPolicy(egress: [{ to: "payments-api", port: 443 }])
```

**Non-compliant**
```text
egress(to: "0.0.0.0/0", ports: "all")         // for a workload that calls one API
instance(metadataOptions: { httpTokens: "optional" })
```

**Not sufficient:** relying on application-level SSRF checks alone.

**Evidence:** the `file:line` of the egress and metadata settings.

---

### IAC-007 Keep audit logging on

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 16.4.2, 16.4.3 | CWE-778 | yes | `iac` |

**Invariant**
- **Source:** cloud accounts, clusters, data stores and load balancers.
- **Sink:** audit and access logs.
- **Control:** audit and access logging stays on and goes to a separate, write-protected
  destination. Changes never disable it.

**Applies when** the change creates these resources or edits their logging.

**Compliant**
```text
bucket("data", accessLogging: { target: "central-logs" })
```

**Non-compliant**
```text
cluster(auditLogging: false)
```

**Not sufficient:** logging to a bucket the workload can delete.

**Evidence:** the `file:line` of the logging configuration.
