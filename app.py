"""
ai-guard — PII guardrail proxy for outbound LLM calls.

Sits between Open WebUI and an external LLM API (e.g. NVIDIA NIM).
Classifies every prompt with a local model before forwarding.
Blocks requests that contain sensitive data.
"""

import os
import logging
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, StreamingResponse
import httpx

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
log = logging.getLogger(__name__)

app = FastAPI(title="ai-guard")

LLAMA_BASE = os.environ["LLAMA_BASE_URL"]        # local inference server
UPSTREAM_BASE = os.environ["UPSTREAM_BASE_URL"]  # NVIDIA NIM or any OpenAI-compatible API
UPSTREAM_API_KEY = os.environ["UPSTREAM_API_KEY"]

CLASSIFIER_PROMPT = """You are a data security classifier. Check if the text below contains sensitive information:
passwords, API keys, tokens, credentials, personal identifiable information (names, emails, phone numbers, SSNs, addresses), financial data (card numbers, bank accounts), or private keys.

Reply with ONLY one of:
SAFE
SENSITIVE: <one-line reason>

Text to check:
"""


async def classify(text: str) -> tuple[bool, str]:
    """
    Sends text to the local model for PII classification.
    Returns (is_sensitive, reason).
    """
    async with httpx.AsyncClient(timeout=60) as client:
        resp = await client.post(
            f"{LLAMA_BASE}/chat/completions",
            json={
                "model": "phi-3.5-mini",
                "messages": [
                    {"role": "user", "content": CLASSIFIER_PROMPT + text[:3000]},
                ],
                "max_tokens": 30,
                "temperature": 0,
                "stream": False,
            },
            headers={"Authorization": "Bearer sk-no-key"},
        )
        resp.raise_for_status()

    answer = resp.json()["choices"][0]["message"]["content"].strip()
    log.info("classifier response: %s", answer[:80])

    if answer.upper().startswith("SENSITIVE"):
        reason = answer.split(":", 1)[1].strip() if ":" in answer else "sensitive content detected"
        return True, reason
    return False, ""


def extract_user_text(messages: list[dict]) -> str:
    """Pull text content from all user-role messages."""
    parts = []
    for m in messages:
        if m.get("role") != "user":
            continue
        content = m.get("content", "")
        if isinstance(content, str):
            parts.append(content)
        elif isinstance(content, list):
            # multimodal: grab text parts only
            parts.extend(p.get("text", "") for p in content if p.get("type") == "text")
    return " ".join(parts)


@app.post("/v1/chat/completions")
async def proxy_chat(request: Request):
    body = await request.json()
    messages = body.get("messages", [])
    user_text = extract_user_text(messages)

    if user_text.strip():
        try:
            is_sensitive, reason = await classify(user_text)
        except Exception as exc:
            log.error("classifier error: %s — allowing request through", exc)
            is_sensitive = False

        if is_sensitive:
            log.warning("blocked: %s", reason)
            return JSONResponse(
                status_code=400,
                content={
                    "error": {
                        "message": (
                            f"Request blocked by ai-guard: sensitive data detected — {reason}. "
                            "Remove sensitive content before sending to external models."
                        ),
                        "type": "content_policy_violation",
                        "code": "sensitive_data_detected",
                    }
                },
            )

    headers = {
        "Authorization": f"Bearer {UPSTREAM_API_KEY}",
        "Content-Type": "application/json",
    }

    if body.get("stream", False):
        async def stream_upstream():
            async with httpx.AsyncClient(timeout=300) as client:
                async with client.stream(
                    "POST",
                    f"{UPSTREAM_BASE}/chat/completions",
                    json=body,
                    headers=headers,
                ) as r:
                    async for chunk in r.aiter_bytes():
                        yield chunk

        return StreamingResponse(stream_upstream(), media_type="text/event-stream")

    async with httpx.AsyncClient(timeout=120) as client:
        resp = await client.post(
            f"{UPSTREAM_BASE}/chat/completions",
            json=body,
            headers=headers,
        )
    return JSONResponse(content=resp.json(), status_code=resp.status_code)


@app.get("/v1/models")
async def proxy_models():
    """Forward model list from upstream so Open WebUI can populate the picker."""
    async with httpx.AsyncClient(timeout=30) as client:
        resp = await client.get(
            f"{UPSTREAM_BASE}/models",
            headers={"Authorization": f"Bearer {UPSTREAM_API_KEY}"},
        )
    return JSONResponse(content=resp.json(), status_code=resp.status_code)


@app.get("/health")
async def health():
    return {"status": "ok"}
