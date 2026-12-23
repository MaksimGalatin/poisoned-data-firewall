# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Сервис фаервола на Vercel: Telegram-вебхук, публичный HTTP API, удалённый MCP и описание OpenAPI.
    GET  /api/check?mint=…   — вердикт JSON (как check_token)
    GET  /api/memo?mint=…    — записка due-diligence (markdown), каждое число со ссылкой на источник
    POST /mcp                — MCP JSON-RPC по HTTP: агент подключается адресом, без установки
    GET  /api/status         — время ответа источников данных, вживую
    GET  /openapi.json       — описание API
    POST /api/telegram       — вебхук бота (секрет в заголовке)
Не больше 20 тяжёлых запросов в минуту с одного адреса. Токен бота и секрет — только из окружения."""
import hmac
import json
import os
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler

from pdfw.sources import decode_json_strict, safe_urlopen

os.environ.setdefault("PDFW_CACHE", "/tmp/pdfw")
os.environ.setdefault("PDFW_FAST", "1")

BASE = "https://pdfw-telegram-bot.vercel.app"
_HITS: dict = {}


def allow(ip: str, per_min: int = 20) -> bool:
    now = time.monotonic()
    q = [t for t in _HITS.get(ip, []) if now - t < 60]
    if len(q) >= per_min:
        _HITS[ip] = q
        return False
    q.append(now); _HITS[ip] = q
    return True


def handle_update(body: bytes, secret_header: str, send=None) -> int:
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    secret = os.environ.get("TELEGRAM_WEBHOOK_SECRET", "").strip()
    if not token or not secret:
        return 503
    if not hmac.compare_digest((secret_header or "").encode(), secret.encode()):
        return 401
    try:
        upd = decode_json_strict(body or b"{}")
    except ValueError:
        return 200
    msg = upd.get("message") or {}
    chat = (msg.get("chat") or {}).get("id")
    if chat is None:
        return 200
    from pdfw.telegram_bot import answer_for
    lang = ((msg.get("from") or {}).get("language_code") or "en")
    payload = json.dumps({"chat_id": chat, "text": answer_for(msg.get("text") or "", lang=lang), "disable_web_page_preview": True}).encode()
    if send is not None:
        send(payload)
        return 200
    try:
        safe_urlopen(urllib.request.Request(f"https://api.telegram.org/bot{token}/sendMessage", data=payload,
                                            headers={"Content-Type": "application/json"}), timeout=20).read()
    except Exception:
        pass
    return 200


def openapi() -> dict:
    mint = {"name": "mint", "in": "query", "required": True, "schema": {"type": "string"}, "description": "Solana token mint address"}
    return {"openapi": "3.1.0", "info": {"title": "Poisoned-Data Firewall API", "version": "1.0",
            "description": "Check a Solana token before an AI agent reads or trades it. Data provided by CoinGecko · On-chain data provided by GeckoTerminal."},
            "servers": [{"url": BASE}],
            "paths": {"/api/check": {"get": {"operationId": "checkToken", "summary": "Verdict ALLOW/HOLD/BLOCK with reasons, sourced facts and a signed receipt", "parameters": [mint],
                                              "responses": {"200": {"description": "verdict JSON"}}}},
                      "/api/memo": {"get": {"operationId": "tokenMemo", "summary": "Due-diligence memo (markdown), every figure linked to its source", "parameters": [mint],
                                             "responses": {"200": {"description": "markdown"}}}},
                      "/mcp": {"post": {"operationId": "mcp", "summary": "MCP JSON-RPC 2.0 over HTTP (initialize, tools/list, tools/call)",
                                         "responses": {"200": {"description": "JSON-RPC response"}}}},
                      "/api/status": {"get": {"operationId": "status", "summary": "Live response time of each data source", "responses": {"200": {"description": "status JSON"}}}}}}


def status() -> dict:
    checks = {"coingecko": "https://api.coingecko.com/api/v3/ping", "geckoterminal": "https://api.geckoterminal.com/api/v2/networks?page=1",
              "jupiter": "https://lite-api.jup.ag/swap/v1/program-id-to-label"}
    out = {}
    for name, url in checks.items():
        t0 = time.perf_counter()
        try:
            with safe_urlopen(urllib.request.Request(url, headers={"User-Agent": "pdfw-status"}), timeout=10) as r:
                code = r.status
        except Exception as e:
            code = getattr(e, "code", None) or str(e)[:60]
        out[name] = {"http": code, "ms": round((time.perf_counter() - t0) * 1000)}
    t0 = time.perf_counter()
    try:
        req = urllib.request.Request(os.environ.get("SOLANA_RPC_URL", "https://api.mainnet-beta.solana.com"),
                                     data=b'{"jsonrpc":"2.0","id":1,"method":"getHealth"}', headers={"Content-Type": "application/json"})
        with safe_urlopen(req, timeout=10) as r:
            out["solana_rpc"] = {"health": decode_json_strict(r.read()).get("result"), "ms": round((time.perf_counter() - t0) * 1000)}
    except Exception as e:
        out["solana_rpc"] = {"error": str(e)[:60]}
    return {"checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "sources": out}


class handler(BaseHTTPRequestHandler):
    def _send(self, code: int, body, ctype="application/json; charset=utf-8"):
        data = body if isinstance(body, bytes) else (body.encode() if isinstance(body, str) else json.dumps(body, ensure_ascii=False).encode())
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Mcp-Session-Id")
        self.end_headers()
        self.wfile.write(data)

    def _ip(self):
        return (self.headers.get("X-Real-IP") or self.headers.get("X-Forwarded-For") or "").split(",")[0].strip() or "local"

    def do_OPTIONS(self):
        self._send(204, b"")

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        if u.path in ("/api/check", "/api/memo"):
            if not allow(self._ip()):
                return self._send(429, {"error": "rate limit: 20 checks per minute"})
            mint = (q.get("mint") or [""])[0].strip()
            from pdfw.firewall import safe_token_context
            v = safe_token_context(mint)
            if u.path == "/api/memo":
                from pdfw.memo import memo
                return self._send(200, memo(v), "text/markdown; charset=utf-8")
            return self._send(200, v)
        if u.path == "/openapi.json":
            return self._send(200, openapi())
        if u.path == "/api/status":
            return self._send(200, status())
        self._send(200, "Poisoned-Data Firewall service. API: /openapi.json · MCP: POST /mcp · Telegram: t.me/pdfw_firewall_bot", "text/plain; charset=utf-8")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(min(n, 65536))
        u = urllib.parse.urlparse(self.path)
        if u.path == "/mcp":
            if not allow(self._ip(), 30):
                return self._send(429, {"jsonrpc": "2.0", "id": None, "error": {"code": -32000, "message": "rate limit"}})
            from pdfw import mcp_server as M
            try:
                req = decode_json_strict(body or b"{}")
            except ValueError:
                return self._send(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}})
            res = [M.handle(r) for r in req] if isinstance(req, list) else M.handle(req)
            if res is None or res == [] or (isinstance(res, list) and all(x is None for x in res)):
                return self._send(202, b"")
            return self._send(200, [x for x in res if x] if isinstance(res, list) else res)
        code = handle_update(body, self.headers.get("X-Telegram-Bot-Api-Secret-Token") or "")
        self._send(code, b"{}")
