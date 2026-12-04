# maple-proxy-umbrel

The front service of the `yakitori-maple-proxy` app in
[Yakitori's App Store](https://github.com/Oni-giri/yakitoris-app-store) for umbrelOS.
It sits between Umbrel's app gateway and
[Maple Proxy](https://github.com/MaplePrivacyLabs/Maple/tree/master/proxy), and owns the
Maple API key so that Maple Proxy, which other apps on the Umbrel can reach, never holds one.

Image: `ghcr.io/oni-giri/maple-proxy-umbrel:<version>` (linux/amd64, linux/arm64), built by
`.github/workflows/build.yml` when a `vX.Y.Z` tag is pushed.

## What it does

- **`/v1/models`, `/v1/chat/completions`, `/v1/embeddings`, `/v1/systemone`** are forwarded to
  Maple Proxy, streamed without buffering. Every other `/v1` path returns 404.
- **Unauthenticated `GET /v1/models`:** callers that omit `Authorization` (or send an empty
  `Bearer` header) receive Maple's live OpenAI-compatible model list in every mode, cached in
  memory for 5 minutes. In saved/Infisical modes it queries Maple Proxy with the active key;
  in client mode (or before Infisical answers) it uses a bundled `maple-models` helper built
  on `maple-sdk` that queries Maple's attested Transport V2 `/v1/models` route anonymously.
  Requests that include an `Authorization` credential still validate it normally, and all
  inference routes always require authentication. The owner setup page also lists models in
  every mode.
- **Key sources**, chosen by the owner on the setup page:
  - *Clients provide their own key* (default): the client's `Authorization` header passes
    through. Nothing is stored.
  - *Save on this Umbrel*: the Maple key is encrypted with AES-256-GCM (fresh random nonce per
    save, versioned associated data) and written to `/data/credentials.enc`.
  - *Infisical*: a Universal Auth machine identity reads one secret. The identity's client
    secret is stored encrypted the same way, and the Maple key is held in memory only and
    refreshed every 10 minutes. Infisical can run on the same Umbrel (fixed
    `http://yakitori-infisical_backend_1:8080`, no proxy) or on another device (HTTPS only,
    system CAs plus an optional private CA, hostname always verified). Redirects are never
    followed.
- **Saved modes** require `Authorization: Bearer <agent token>` on `/v1` (the Umbrel app
  password) and replace it with the Maple key. A wrong or missing token gets 401.
- **Test and save** resolves the candidate key, lists Maple models with it, and only then
  writes and activates it. A failure keeps the current configuration. Switching modes replaces
  the single encrypted record, so the previous mode's credentials are removed; switching to
  client keys deletes it.
- **Owner-only pages.** `/`, `/api/state`, `/api/models` and the `POST /api/source*` endpoints
  answer only connections from `OWNER_SOURCE_IP`, the address Umbrel's in-process gateway
  connects from after the Umbrel login. Other containers on the shared network get 404.
  Writes also require `X-Forwarded-Proto: https`, a JSON body and a same-origin `Origin`.
  No endpoint returns a saved secret.

## Setup page

The page follows the [Omakase](https://github.com/Oni-giri/omakase-design) design system,
vendored in `ui/omakase` (version in `ui/omakase/VERSION`; update by re-running its
`skill/omakase/install.sh ui/omakase`). It has a Light / Dark / Auto theme switch remembered per
browser. The stylesheet is served at `/omakase.css` without its Google Fonts import, so the
owner's browser never contacts Google; Inter is used when installed locally, otherwise the
system font. Run `node ui/omakase/scripts/check.mjs ui` after changing the page.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `LISTEN_ADDR` | `:8080` | Listen address |
| `MAPLE_UPSTREAM` | `http://yakitori-maple-proxy_proxy_1:8080` | Maple Proxy base URL |
| `DATA_DIR` | `/data` | Where `credentials.enc` lives |
| `OWNER_SOURCE_IP` | `10.21.0.1` | Source address of Umbrel's app gateway |
| `CREDENTIAL_KEY_FILE` | `/run/secrets/credential_key` | 64 hex chars, derived from the device seed |
| `AGENT_TOKEN_FILE` | `/run/secrets/agent_token` | Token agents send on `/v1` |
| `INFISICAL_ON_UMBREL_URL` | `http://yakitori-infisical_backend_1:8080` | Infisical on the same Umbrel |
| `MAPLE_BACKEND_URL` | `https://enclave.trymaple.ai` | Maple backend URL for anonymous `/v1/models` |
| `MAPLE_PCR0_ENVIRONMENT` | `production` | PCR0 trust roots (`production` or `development`) |
| `MAPLE_MODELS_BIN` | `/maple-models` | Path to the bundled anonymous models helper |

Both secrets are read from files (Compose `secrets:`), so they are not in the container's
environment or `docker inspect`. Without a credential key, saving is disabled and client keys
still work.

## Security boundary

The encryption key is derived from the Umbrel device seed. It stops scripts that grep files,
environment variables and container metadata for API keys, and an app-data-only backup restored
onto another device cannot be decrypted. A full disk copy holding both the seed and the data, or
root on the running device, can still recover the key.

## Development

```sh
go test -race ./...
docker buildx build --platform linux/amd64,linux/arm64 .
```
