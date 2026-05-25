# ai-guard

A lightweight PII guardrail proxy for outbound LLM calls. Sits between your chat interface and an external LLM API, classifying every prompt with a local model before it leaves the cluster.

```
Open WebUI → ai-guard proxy
                  │
         ┌────────┴────────┐
         │                 │
   local model        if SAFE:
   (classify)        forward to
         │           external LLM
    if SENSITIVE:
    block + explain
```

Built to run on Kubernetes. No GPU required — the classifier uses a local CPU inference server (llama.cpp).

## How it works

1. Request arrives at `/v1/chat/completions`
2. User message content is extracted and sent to a local model (llama.cpp) with a classification prompt
3. Local model responds with `SAFE` or `SENSITIVE: <reason>`
4. If `SENSITIVE`: returns HTTP 400 with a clear explanation — nothing leaves the cluster
5. If `SAFE`: request is forwarded to the upstream API (NVIDIA NIM or any OpenAI-compatible endpoint)

The local model check adds latency (5–15s on CPU inference) but keeps all classification private — no prompt data is sent anywhere until it passes the check.

## Configuration

| Env var | Required | Description |
|---------|----------|-------------|
| `LLAMA_BASE_URL` | yes | Local llama.cpp server base URL, e.g. `http://llama-server:8080/v1` |
| `UPSTREAM_BASE_URL` | yes | External LLM API base URL, e.g. `https://integrate.api.nvidia.com/v1` |
| `UPSTREAM_API_KEY` | yes | API key for the upstream service |

## Endpoints

| Endpoint | Description |
|----------|-------------|
| `POST /v1/chat/completions` | Classify then proxy to upstream |
| `GET /v1/models` | Forward model list from upstream |
| `GET /health` | Liveness probe |

The proxy is OpenAI-compatible — configure it as an OpenAI connection in any client that supports custom base URLs.

## Kubernetes deployment

See [`k8s/`](k8s/) for ready-to-apply manifests.

Key points:
- Reads `UPSTREAM_API_KEY` from a Kubernetes Secret
- Runs as a non-root user
- No persistent storage required
- Network policy: needs egress to the local inference server and external egress to the upstream API

## Classifier behaviour

The classifier prompt instructs the local model to detect:
- Passwords, API keys, tokens, credentials
- Personal identifiable information (names, emails, phone numbers, SSNs, addresses)
- Financial data (card numbers, bank accounts)
- Private keys

The prompt caps input at 3000 characters and limits the response to 30 tokens with `temperature=0` for deterministic results.

**False negative handling**: if the classifier call fails (inference server down, timeout), the request is allowed through and the error is logged. Fail-open keeps the service usable; adjust to fail-closed if your threat model requires it.

## Image

```
ghcr.io/janos-gyorgy/ai-guard:latest
```

Built automatically on push to `main` via GitHub Actions.

## License

MIT — Janos Gyorgy
