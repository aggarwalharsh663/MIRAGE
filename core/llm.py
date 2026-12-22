"""One small LLM call. Works with any OpenAI-compatible chat API."""
import json
import urllib.parse
import urllib.request

import config


def _validate_base_url(url):
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme == "https" and parsed.netloc:
        return
    if parsed.scheme == "http" and parsed.hostname in ("localhost", "127.0.0.1", "::1"):
        return
    raise ValueError(f"Unsafe LLM_BASE_URL: {url!r} (must use https:// or localhost)")


def available():
    return bool(config.LLM_API_KEY and config.LLM_MODEL)


def ask(system, user):
    _validate_base_url(config.LLM_BASE_URL)
    body = {"model": config.LLM_MODEL, "temperature": 0,
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}]}
    request = urllib.request.Request(
        config.LLM_BASE_URL.rstrip("/") + "/chat/completions",
        data=json.dumps(body).encode(),
        headers={"Authorization": f"Bearer {config.LLM_API_KEY}",
                 "Content-Type": "application/json", "User-Agent": "mirage"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)["choices"][0]["message"]["content"]
