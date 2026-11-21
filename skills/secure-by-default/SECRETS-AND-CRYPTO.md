# Secrets and cryptography

Rules for credentials, keys, randomness, hashing, encryption and transport security.
Load this file when the change handles keys, passwords, tokens, credentials, hashing,
encryption, random values or TLS settings.

The rule format is described in [INPUT-AND-INJECTION.md](INPUT-AND-INJECTION.md#how-rules-are-written).

## Definitions

- **Secret:** any value that grants access or decrypts data: passwords, API keys,
  tokens, private keys, signing keys, connection strings with credentials, webhook
  secrets.
- **Approved algorithm:** an algorithm listed for the use in the org policy, or, without
  one, a current NIST or equivalent recommendation (for example AES-GCM, ChaCha20-
  Poly1305, SHA-256 or stronger, Ed25519, RSA 3072 or stronger, ECDSA P-256 or stronger).

---

### SEC-001 Never hardcode secrets

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 13.3.1 | CWE-798, CWE-259, CWE-321 | **no** | `secrets_source` |

**Invariant**
- **Source:** any secret.
- **Sink:** source code, config committed to version control, container images, build
  artifacts, client bundles, IaC variables in plain text, test fixtures outside
  allowance paths.
- **Control:** secrets are read at runtime from the secret source in the stack profile
  (secret manager, vault, or environment variables injected by the platform). The code
  holds only the secret's *name*.

**Applies when** the change introduces or edits any credential, key, token or connection
string, or asks for one to be "put in for now".

**Compliant**
```text
dbPassword = secrets.get("orders-db/password")
apiKey = env.require("PAYMENTS_API_KEY")       // injected by the platform
```

**Non-compliant**
```text
API_KEY = "sk_live_51H..."
connect("postgres://admin:hunter2@db/orders")
if env == "dev": password = "devpass123"       // still in source
```

**Not sufficient:** base64 or "encrypting" the secret in source; a `.env` file committed
to the repo; a TODO to remove it later; restricting it to "local only".

A scoped allowance in the org policy may permit obviously fake values in test fixtures.
Record those as `satisfied:allowance`.

**Evidence:** the `file:line` where the secret is fetched by name.

---

### SEC-002 Keep secrets out of logs, URLs, errors and clients

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 13.3.2, 14.2.1 | CWE-532, CWE-598, CWE-200, CWE-522 | yes | `secrets_source`, `logging` |

**Invariant**
- **Source:** any secret or session token in memory.
- **Sink:** log statements, exception messages, URLs and query strings, analytics,
  client-side code, responses.
- **Control:**
  - Secrets are passed in headers or bodies, never URLs.
  - Logging and error paths redact secrets; objects that hold secrets are not logged
    whole.
  - Each component gets access only to the secrets it needs.

**Applies when** the change passes, logs, serializes or returns anything that holds a
secret.

**Compliant**
```text
http.get(url, headers: { Authorization: "Bearer " + token })
log.info("calling payments", { account: accountId })
```

**Non-compliant**
```text
http.get(url + "?api_key=" + key)
log.debug("config loaded", config)           // config contains passwords
throw Error("auth failed for token " + token)
```

**Not sufficient:** truncating secrets in logs to a long prefix; relying on log access
controls alone.

**Evidence:** the `file:line` of the call or log site, showing where the secret goes.

---

### SEC-003 Use vetted cryptographic libraries

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 11.2.1, 11.2.2 | CWE-327, CWE-1240 | yes | `crypto` |

**Invariant**
- **Source:** any need to encrypt, sign, hash, derive keys or compare secrets.
- **Sink:** cryptographic operations.
- **Control:**
  - Use the platform's or org-approved high-level crypto library. Never implement
    algorithms, modes or padding by hand.
  - Algorithms and keys are configurable, so they can be rotated or replaced without a
    code rewrite.

**Applies when** the change performs any cryptographic operation.

**Compliant**
```text
ciphertext = aead.encrypt(key: keyring.current(), plaintext, associatedData: recordId)
```

**Non-compliant**
```text
ciphertext = xor(plaintext, key)
cipher = myAesImplementation(key)
```

**Not sufficient:** a well-known algorithm implemented by hand; obfuscation.

**Evidence:** the `file:line` of each cryptographic call and the library used.

---

### SEC-004 Use authenticated encryption with approved algorithms

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 11.3.1, 11.3.2, 11.3.3, 11.3.4 (L3), 11.2.3 | CWE-327, CWE-326, CWE-329, CWE-323 | yes | `crypto` |

**Invariant**
- **Source:** data to encrypt.
- **Sink:** a symmetric cipher.
- **Control:**
  - Use an AEAD mode (AES-GCM, ChaCha20-Poly1305) or an approved encrypt-then-MAC
    construction.
  - Never ECB. No unauthenticated CBC or CTR. No PKCS#1 v1.5 padding for encryption.
  - Keys provide at least 128 bits of security.
  - Nonces and IVs are never reused with the same key; let the library generate them.

**Applies when** the change encrypts or decrypts data.

**Compliant**
```text
nonce = csprng(12 bytes)
ct = aesGcm.encrypt(key, nonce, plaintext, aad)
```

**Non-compliant**
```text
aes.encrypt(key, mode: ECB, plaintext)
aesCbc.encrypt(key, iv: ZERO_IV, plaintext)       // fixed IV, no integrity
```

**Not sufficient:** encryption without integrity; a constant or counter IV managed by
hand.

**Evidence:** the `file:line` of each encryption call with algorithm and mode.

---

### SEC-005 Use approved hash functions

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 11.4.1, 11.4.3 | CWE-328, CWE-327 | yes | `crypto` |

**Invariant**
- **Source:** data hashed for a security purpose: signatures, MACs, integrity checks,
  key derivation, token fingerprints.
- **Sink:** a hash function.
- **Control:** use SHA-256 or stronger (or SHA-3, BLAKE2/3). Use HMAC for keyed integrity.
  MD5 and SHA-1 are never used for security purposes.

**Applies when** the change hashes anything for a security purpose.

**Compliant**
```text
mac = hmacSha256(key, message)
```

**Non-compliant**
```text
signature = md5(secret + message)
fingerprint = sha1(token)
```

**Not sufficient:** salting MD5 or SHA-1; `hash(key + message)` instead of HMAC.

**Evidence:** the `file:line` of the hash call.

---

### SEC-006 Hash passwords with a password-hashing function

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 11.4.2, 11.4.4 | CWE-916, CWE-759, CWE-760 | yes | `crypto`, `authn` |

**Invariant**
- **Source:** a password, or a secret derived from a password.
- **Sink:** storage, or key derivation.
- **Control:** use Argon2id, scrypt, bcrypt or PBKDF2 with current recommended
  parameters, through a library that salts automatically. Parameters live in
  configuration so they can be raised.

**Applies when** the change stores, verifies or derives keys from passwords.

**Compliant**
```text
stored = argon2id.hash(password)          // library default parameters, auto salt
ok = argon2id.verify(stored, password)
```

**Non-compliant**
```text
stored = sha256(password)
stored = sha256(SALT + password)
```

**Not sufficient:** a fast hash with a salt; encryption of passwords.

**Evidence:** the `file:line` of hashing and verification.

---

### SEC-007 Use a CSPRNG for security-relevant values

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 11.5.1 | CWE-330, CWE-338, CWE-331 | yes | `crypto`, `languages` |

**Invariant**
- **Source:** any value that must be unguessable: tokens, session IDs, reset codes, API
  keys, nonces, salts, invitation links.
- **Sink:** random number generation.
- **Control:** generate with the platform CSPRNG, with at least 128 bits of entropy.

**Applies when** the change generates any value whose secrecy or unpredictability
matters.

**Compliant**
```text
token = base64url(secureRandomBytes(32))
```

**Non-compliant**
```text
token = random.nextInt()
token = uuid.v4()                 // not a security token per ASVS 11.5.1
token = sha256(now() + userId)
```

**Not sufficient:** seeding a general-purpose PRNG with time; hashing predictable input.

**Evidence:** the `file:line` of generation.

---

### SEC-008 Use approved public-key algorithms and key sizes

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 11.6.1, 11.2.3 | CWE-326, CWE-327 | yes | `crypto` |

**Invariant**
- **Source:** key generation, signatures and key exchange.
- **Sink:** public-key operations.
- **Control:** use approved algorithms and sizes: Ed25519, ECDSA P-256 or stronger,
  RSA 3072 or stronger with OAEP for encryption and PSS for signatures.

**Applies when** the change generates keys, signs, verifies or encrypts with public-key
cryptography.

**Compliant**
```text
keypair = ed25519.generate()
sig = rsaPss.sign(privateKey3072, message)
```

**Non-compliant**
```text
rsa.generate(bits: 1024)
rsa.encrypt(pub, data, padding: PKCS1_V1_5)
```

**Not sufficient:** a strong algorithm with a weak key size.

**Evidence:** the `file:line` of key generation or use.

---

### SEC-009 Encrypt and verify all connections

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 12.1.1, 12.1.2, 12.1.3, 12.2.1, 12.2.2, 12.3.1, 12.3.2, 12.3.3, 12.3.4, 4.4.1 | CWE-319, CWE-295, CWE-297, CWE-757 | yes | `http_client`, `iac` |

**Invariant**
- **Source:** any connection to another system: HTTP, databases, caches, queues, SMTP,
  websockets.
- **Sink:** the network.
- **Control:**
  - Use TLS 1.2 or 1.3 with no fallback to plaintext.
  - Certificate verification is always on. Internal CAs are trusted by explicit
    configuration, not by turning verification off.
  - Use `https://` and `wss://` URLs only.
  - External-facing services use publicly trusted certificates.
  - mTLS client certificates are validated as trusted before their identity is used.

**Applies when** the change opens a connection, configures a client, or edits TLS
settings.

**Compliant**
```text
client = httpClient(baseUrl: "https://payments.internal", caBundle: INTERNAL_CA)
db.connect(url, tls: { mode: "verify-full" })
```

**Non-compliant**
```text
httpClient(verifyCertificates: false)
db.connect(url, tls: "prefer")                 // silently falls back to plaintext
ws.connect("ws://...")
```

**Not sufficient:** disabling verification "only in dev" via a flag that can reach
production; pinning without a rotation plan.

**Evidence:** the `file:line` of the client configuration.

---

### SEC-010 Compare secrets in constant time

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 11.2.4 (L3) | CWE-208 | yes | `crypto` |

**Invariant**
- **Source:** a secret supplied by a caller: API key, webhook signature, MAC, reset
  token.
- **Sink:** comparison with the expected value.
- **Control:** compare with the library's constant-time comparison, or compare hashes of
  both values.

**Applies when** the change compares a caller-supplied secret with a stored one.

**Compliant**
```text
if not constantTimeEquals(hmac(body), request.header("X-Signature")): reject
```

**Non-compliant**
```text
if request.header("X-Signature") == expected: allow()
```

**Not sufficient:** adding random delays.

**Evidence:** the `file:line` of the comparison.

---

### SEC-011 Authenticate services without static credentials where possible

| ASVS | CWE | Waivable by default | Stack slots |
|---|---|---|---|
| 13.2.1, 13.2.2, 13.3.2 | CWE-798, CWE-250, CWE-522 | yes | `secrets_source`, `iac` |

**Invariant**
- **Source:** a service calling another service, database or cloud API.
- **Sink:** the credential it presents.
- **Control:**
  - Prefer workload identity, short-lived tokens or certificates over long-lived static
    keys.
  - Each service's credential grants only what that service needs.

**Applies when** the change adds a service-to-service call or a new credential for one.

**Compliant**
```text
token = workloadIdentity.tokenFor(audience: "orders-db")
```

**Non-compliant**
```text
cloud.client(accessKey: SHARED_ADMIN_KEY)     // one admin key for every service
```

**Not sufficient:** rotating a shared admin key.

**Evidence:** the `file:line` of credential acquisition, plus the IAM grant if in the
change.
