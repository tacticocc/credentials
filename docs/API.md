# Credentials HTTP API

Status: public pre-alpha. This document describes the routes in the tree. The project has no customers and no certification.

The dev gateway opens `wrap_mode = gateway` rows. That process rejects `CREDENTIALS_ENV=production`. The caller seals `wrap_mode = e2e` rows. `POST /v1/inject` returns ciphertext and a signed grant for those rows. The process does not open them. `credentials-injector` holds the decapsulation key. Loss of every recovery recipient destroys the data. The operator cannot rebuild the key.

The machine-readable route list is [openapi.yaml](openapi.yaml). Names, scopes, and errors follow [ENCRYPTION.md](ENCRYPTION.md).

## Callers

The control plane holds the workspace credential. It creates secrets, agents, and sessions. The runner holds a short agent token and a DPoP key. Keep the workspace credential out of the model loop.

`POST /v1/workspaces` on the loopback dev listener has no authentication. Do not expose that listener beyond the local machine.

Admin routes use `Authorization: Bearer` and the workspace credential. Inject uses the agent token and a `DPoP` header. Inject rejects the workspace credential.

## Delivery

`proxy` is the delivery mode on the public listener. The gateway calls an `https` URL. The URL has no user info and no port. The method is `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, or `DELETE`. The gateway sets the policy header. It sends the optional `content_type` field as `Content-Type`. It does not follow a redirect. It does not copy the policy header into the response. It stops after 30 seconds or after 8 MiB of response. It does not return a response that contains the secret or the header value. That check skips a value shorter than 8 bytes. The public listener rejects `env` and `header`.

A policy host is a public DNS name. The gateway rejects an IP address, `localhost`, a single-label name, and the suffixes `.localhost`, `.local`, `.internal`, `.lan`, and `.home.arpa`. The upstream client refuses a name that resolves to a loopback, private, or link-local address. The upstream client ignores proxy settings from the environment. The policy header name is an HTTP token. It is not `Host`, `Content-Type`, `Content-Length`, or another framing header. The `env_name` is a POSIX variable name.

Set `CREDENTIALS_LOCAL_DIR` for a process on the same machine. The gateway creates that directory with mode `0700`. The socket `credentials.sock` has mode `0600`. The gateway accepts a peer only when the uid matches. `env` returns base64 of `{ "env_name", "value" }`. `header` returns base64 of `{ "header_name", "value" }`. Header delivery does not call the upstream host.

DPoP `htu` is `CREDENTIALS_PUBLIC_URL` plus the request path. Production requires that variable. A dev gateway without it builds `htu` from the `Host` header. The server ignores `x-dpop-htu`.

## End-to-end grant

For a `wrap_mode = e2e` row, `POST /v1/inject` returns the ciphertext fields, `dek_wrap_alg`, `kem_suite`, and signed grant fields. `grant` is base64 of a JSON object (which binds `dek_wrap_alg` and `ciphertext_sha256`). `grant_signature` is base64 of the legacy Ed25519 signature over `credentials.grant.v1\n || grant`. `grant_pq_alg` (`Ed25519+ML-DSA-65`) and `grant_pq_signature` (base64 of the 3,373-byte hybrid signature over the same domain-separated message) provide fail-closed post-quantum grant verification. `grant_kid` names the signing key. `GET /v1/keys` returns all three public keys (`EdDSA`, `Ed25519+ML-DSA-65`, and `Ed25519+SLH-DSA-SHAKE-128f`) with explicit `purpose` tags. Pin the hybrid grant key in `credentials-injector deliver --control-plane-pq-key` (or `--control-plane-key` for legacy Ed25519).

The grant states the workspace, the secret, the version, the workspace key, the agent, the secret name, and the delivery mode. It has a random `jti` and states `iat` and `exp`. The lifetime is 60 seconds. It holds the SHA-256 of the ciphertext. A proxy grant also holds the method, the URL, the host, the body hash, the content type, the header name, and the header format.

`credentials-injector deliver` verifies the signature before it reads the grant, then requires `--intent` to match before it claims replay state or opens ciphertext. The intent is customer-managed configuration; do not copy or derive it from the grant or another control-plane response. It pins `workspace_id`, the customer-generated `secret_id`, `secret_name`, the delivery mode, and the allowed egress policy. A proxy intent has this shape:

```json
{
  "v": 1,
  "workspace_id": "01900000-0000-7000-8000-000000000001",
  "secret_id": "01900000-0000-7000-8000-000000000002",
  "secret_name": "prod/openai/api_key",
  "delivery": "proxy",
  "hosts": ["api.openai.com"],
  "header_name": "Authorization",
  "header_format": "Bearer {value}"
}
```

A proxy intent may also include optional `methods` (array of allowed HTTP methods), `url` (exact bare `https` URL on an allow-listed host), and `content_type` (exact string or `null` to require none) when a workflow wants single-endpoint pinning. For `header`, replace the proxy fields with `header_name` and `header_format`. For `env`, use only `env_name`. Unknown fields are rejected. The request body remains dynamic: the caller supplies `--body`, and the injector checks its SHA-256 against the signed grant before decryption.

Pass one stable private directory as `--state-dir` to every injector process in the trust domain. After verifying the signature and customer intent, the injector rechecks freshness and atomically records the signed `jti` in `--state-dir` before it decrypts or sends, retaining the claim through expiration. It rejects any unsigned, expired, out-of-intent, or previously claimed grant. Any failure after that claim, including an ambiguous transport error, consumes the grant; request a new grant instead of retrying it. For `proxy` the injector sends the request itself and writes only the upstream response. It applies the same method list, size limit, timeouts, and secret-in-response check as the gateway. For `header` and `env` it writes `{ "header_name", "value" }` or `{ "env_name", "value" }` to a new file. Those two modes hand the plaintext to the caller.

## Routes

| Method | Path | Auth |
| --- | --- | --- |
| `POST` | `/v1/workspaces` | none on the loopback dev listener |
| `GET` | `/v1/keys` | none; public signing key only |
| `POST` | `/v1/workspaces/{id}/credential/rotate` | workspace credential |
| `POST` | `/v1/secrets` | workspace credential |
| `POST` | `/v1/e2e-secrets` | workspace credential; ciphertext only |
| `POST` | `/v1/workspace-keys` | workspace credential; encapsulation key + optional `kem_suite` (`xwing-768`, `x25519-mlkem1024`, `x25519-mlkem768-hqc192`) |
| `POST` | `/v1/workspace-keys/rotate` | workspace credential; rotate active key / upgrade `kem_suite` |
| `GET` | `/v1/workspace-keys` | workspace credential |
| `POST` | `/v1/recovery-recipients` | workspace credential; wraps only |
| `GET` | `/v1/recovery-recipients` | workspace credential |
| `POST` | `/v1/recovery-recipients/{id}/revoke` | workspace credential |
| `POST` | `/v1/secrets/{name}/versions` | workspace credential |
| `POST` | `/v1/secrets/{name}/disable` | workspace credential |
| `POST` | `/v1/agents` | workspace credential |
| `POST` | `/v1/agent-sessions` | workspace credential |
| `GET` | `/v1/agent-sessions` | workspace credential |
| `POST` | `/v1/agent-sessions/{id}/revoke` | workspace credential |
| `POST` | `/v1/inject` | agent token and DPoP |
| `GET` | `/v1/audit` | workspace credential |
| `POST` | `/v1/kek/rotate` | workspace credential |
| `POST` | `/v1/workspaces/{id}/deletion` | workspace credential |
| `POST` | `/v1/workspaces/{id}/deletion/cancel` | workspace credential |
| `GET` | `/v1/byos/seats` | workspace credential; metadata only, zero secrets |
| `POST` | `/v1/byos/seats` | workspace credential |
| `POST` | `/v1/byos/seats/{id}/update` | workspace credential |
| `POST` | `/v1/byos/seats/{id}/cooldown` | workspace credential, or scoped agent token + DPoP |
| `POST` | `/v1/byos/seats/{id}/delete` | workspace credential |
| `POST` | `/v1/byos/seats/{id}/renewal/acquire` | workspace credential; single-writer lease + fence |
| `POST` | `/v1/byos/seats/{id}/renewal/commit` | workspace credential; E2E ciphertext only + fence |
| `POST` | `/v1/byos/inject` | agent token and DPoP |

`{name}` can contain slashes. Example: `prod/openai/api_key`.

`GET /v1/audit` returns each event hash and the previous hash. It returns 500 events by default. Set `limit` up to 1000. Pass `next_after_seq` as `after_seq` to read the next page. It can return the latest checkpoint signature, including `pq_alg` (`Ed25519+SLH-DSA-SHAKE-128f`) and `pq_signature` (base64). It does not return a secret value.

`POST /v1/workspaces/{id}/credential/rotate` returns a new workspace credential. The old credential stops working.

`POST /v1/workspaces/{id}/deletion` revokes every session. The production control plane keeps the ciphertext for 7 days and then deletes it. Cancel inside that window restores the workspace. The dev gateway deletes the secret rows at once and schedules the root key for destruction.

A disabled secret fails inject before a key unwrap. The ciphertext remains until you delete the secret or the workspace.

## BYOS seat pools and single-writer OAuth renewal

BYOS seats group stacked subscriptions by `provider` and ascending `priority` (for example `Claude Max · Primary` at priority `0`, `Claude Max · Overflow` at priority `1`, plus cross-provider fallbacks such as `openai` or `google`). Each seat references an existing secret in the same workspace. In production (`wrap_mode = e2e`), the secret holds CRD2 ciphertext sealed to the customer X-Wing key; the control plane stores only metadata, failover order, cooldown timers, and renewal leases.

Local-only providers (`antigravity`, `agy`, `google-antigravity`, `acp`, `local`) are rejected by both seat registration and `POST /v1/byos/inject` so personal local sign-in stays strictly sandbox-local.

- `GET /v1/byos/seats` (optional `?provider=...`) returns metadata only: `id`, `provider`, `label`, `plan`, `account_hint`, `secret_name`, `priority`, `enabled`, `status` (`ready`, `cooldown`, `disabled`, `renewal_required`), `cooldown_until`, `cooldown_reason`, `token_expires_at`, `renewal_in_progress`, and `renewal_lease_until`. No token or secret bytes are ever returned.
- `POST /v1/byos/inject` selects the highest-priority enabled, non-cooled-down seat across `provider` and optional `fallback_providers` whose secret policy and agent scope allow the request, returning `{ seat_id, provider, secret_name, failover_depth, renewal_recommended, upstream_status, body }`. In `wrap_mode = e2e`, `body` is base64 of the signed single-use release grant + ciphertext for `credentials-injector`. In dev `wrap_mode = gateway`, an upstream `429` automatically cools down the seat and fails over to the next eligible seat.
- Single-writer OAuth renewal keeps rotating refresh tokens race-free without exposing plaintext to the control plane: a customer injector acquires an exclusive lease via `POST /v1/byos/seats/{id}/renewal/acquire` (returning a monotonic `fence`; concurrent callers receive `409 Conflict`), rotates the token locally with `credentials_injector::renew_e2e_oauth_seat` (X-Wing decapsulate, HTTPS refresh, X-Wing re-seal), and commits the new CRD2 ciphertext version via `POST /v1/byos/seats/{id}/renewal/commit` under that `fence` (stale fences receive `409 Conflict`).
