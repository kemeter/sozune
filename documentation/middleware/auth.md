# Basic auth

> Since 0.6

Protect a route with HTTP Basic Authentication. Sōzune validates credentials against a list of `username:password_hash` pairs configured per service.

## Label

```yaml
labels:
  - "sozune.http.<svc>.auth.basic=<user>:<hash>[,<user>:<hash>...]"
```

Multiple users are comma-separated.

## Password format

Each user's hash takes one of two forms:

- **Salted** (since 0.17, recommended): `$hmac-sha256$<hex(salt)>$<hex(mac)>`, with a 16-byte random salt and `mac = HMAC-SHA256(salt, sha256(password))`. Two users with the same password get different hashes, and a precomputed table of SHA-256 hashes cannot recover the password.
- **Unsalted** (since 0.11): the lowercase hex SHA-256 of the password.

Both forms can sit side by side in the same label.

```yaml
labels:
  # admin / secret, salted (every `$` doubled, as Compose needs)
  - "sozune.http.app.auth.basic=admin:$$hmac-sha256$$000102030405060708090a0b0c0d0e0f$$9f40caf62ad3f9368fe600b22d55ef88695f9645bee438bc337b96053f9930f3"

  # admin / secret, unsalted
  - "sozune.http.app.auth.basic=admin:2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b"

  # multiple users
  - "sozune.http.app.auth.basic=alice:5994471abb01112afcc18159f6cc74b4f511b99806da59b3caf5a9c173cacfc5,bob:7cb6efb98ba5972a9b5090dc2e517fe14d12cb04f905d4eeb2bbb5a5b1b8a2dc"
```

The hex must be lowercase. A hash in neither form (an htpasswd or bcrypt hash, for instance) never matches, so that user is always refused. `sozune validate` reports it in a label as `W007`, and Sōzune logs a warning for one in a route from the API, the config file or the HTTP provider.

## Generating the hash

`sozune hash-password` prints a salted entry for a password read on standard input, under a fresh salt each time:

```bash
printf '%s' "$PASSWORD" | sozune hash-password admin
# admin:$hmac-sha256$<salt>$<mac>
```

Docker Compose reads `$` in a label as the start of a variable: a salted hash written in a Compose file needs every `$` doubled. `--compose` prints it that way:

```bash
printf '%s' "$PASSWORD" | sozune hash-password admin --compose
# admin:$$hmac-sha256$$<salt>$$<mac>
```

The unsalted form comes from `sha256sum`:

```bash
echo -n 'secret' | sha256sum | awk '{print $1}'
# 2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b
```

The `-n` flag is essential: without it, `echo` appends a newline and the hash will not match.

## Custom realm

> Since 0.11

The `WWW-Authenticate` realm presented to the client on a `401` response defaults to a generic value. Override it with:

```yaml
labels:
  - "sozune.http.app.wwwAuthenticate=Admin Area"
```

The client will see `WWW-Authenticate: Basic realm="Admin Area"`.

## Behaviour

- Missing `Authorization` header → `401 Unauthorized`
- Scheme other than `Basic` (e.g. `Bearer`) → `401`
- Malformed base64 or `username:password` payload → `401`
- Unknown username or wrong password → `401`
- Match → request is forwarded to the backend.

## Security notes

- Comparisons are **constant-time** to mitigate timing attacks.
- Basic auth sends credentials base64-encoded but **not encrypted**. Always combine with TLS (`tls=true` + `httpsRedirect=true`).
- Treat your label source (Compose file, Swarm secret, etc.) as a credential store: anyone who can read a hash can brute-force a weak password offline. The salt only stops precomputed tables and shared hashes; it does not slow down guessing one password. Use long random passwords.
