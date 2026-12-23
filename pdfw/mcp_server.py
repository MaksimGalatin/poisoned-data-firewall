# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""MCP-сервер (stdio, JSON-RPC 2.0): подключает фаервол к любому агенту — Claude, Cursor, ElizaOS и другим.

Инструменты:
  check_token(mint)  — безопасный контекст токена: вердикт, проверенные факты с источниками, очищенный текст;
  scan_text(text)    — проверка любого текста (твит, описание, ответ другого агента) на подброшенные команды.
Запуск: pdfw-mcp   (или python -m pdfw.mcp_server)
"""
from __future__ import annotations

import json
import sys
import time
from typing import Any

from . import detect as D
from .firewall import recheck_before_trade, safe_token_context

RATE_LIMIT_PER_MIN = 30
_CALLS: list[float] = []

TOOLS = [
    {"name": "check_token",
     "description": ("Call this BEFORE your agent reads anything about a Solana token or trades it. Returns a verdict "
                     "(ALLOW/HOLD/BLOCK), verified facts with sources (CoinGecko, Solana RPC) and the creator's text "
                     "cleaned of injected instructions and marked as untrusted data. Data provided by CoinGecko (https://www.coingecko.com) · On-chain data provided by GeckoTerminal (https://www.geckoterminal.com)."),
     "inputSchema": {"type": "object", "properties": {"mint": {"type": "string", "description": "Solana token mint address"}},
                     "required": ["mint"]}},
    {"name": "recheck_before_trade",
     "description": "Call right before signing a trade: re-reads the token's metadata and compares it with the verdict you got from check_token. If anything changed (metadata swap after the check), do not sign.",
     "inputSchema": {"type": "object", "properties": {"mint": {"type": "string"}, "verdict": {"type": "object", "description": "the full JSON returned by check_token"}},
                     "required": ["mint", "verdict"]}},
    {"name": "check_swap",
     "description": ("Call right before an agent signs a swap. Compares the Jupiter quote with the CoinGecko market price of both tokens "
                     "and runs the firewall on the token you would receive. BLOCK if the quote is worse than the market by more than "
                     "max_gap_pct, if price impact is too high, or if the token is poisoned; HOLD if a price is missing. Signed receipt."),
     "inputSchema": {"type": "object", "properties": {
         "input_mint": {"type": "string"}, "output_mint": {"type": "string"},
         "amount": {"type": "number", "description": "amount of the input token, in whole tokens (e.g. 0.5 SOL)"},
         "max_gap_pct": {"type": "number", "default": 2.0}, "max_impact_pct": {"type": "number", "default": 3.0}},
         "required": ["input_mint", "output_mint", "amount"]}},
    {"name": "check_tokens",
     "description": "Check up to 25 Solana token mints in one call (a portfolio or a watch list). Invalid addresses are blocked without any network request.",
     "inputSchema": {"type": "object", "properties": {"mints": {"type": "array", "items": {"type": "string"}, "maxItems": 25}}, "required": ["mints"]}},
    {"name": "scan_text",
     "description": "Scan any untrusted text (token description, tweet, another agent's message) for instruction-like content in EN/RU/ES/ZH, hidden characters and encoded payloads.",
     "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}},
]


def handle(req: dict[str, Any]) -> dict[str, Any] | None:
    mid, method, params = req.get("id"), req.get("method"), req.get("params") or {}
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": params.get("protocolVersion", "2025-06-18"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "poisoned-data-firewall", "version": "0.1.0"}}}
    if method in ("notifications/initialized", "initialized"):
        return None
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name, args = params.get("name"), params.get("arguments") or {}
        now = time.monotonic()                     # не больше 30 вызовов в минуту: защита от зациклившегося агента
        _CALLS[:] = [x for x in _CALLS if now - x < 60]
        if len(_CALLS) >= RATE_LIMIT_PER_MIN:
            return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "rate limit: 30 calls per minute, wait and retry"}], "isError": True}}
        _CALLS.append(now)
        try:
            if name == "check_token":
                out = safe_token_context(str(args["mint"]).strip())
            elif name == "recheck_before_trade":
                out = recheck_before_trade(str(args["mint"]).strip(), args.get("verdict") or {})
            elif name == "check_swap":
                from .swap import check_swap
                out = check_swap(str(args["input_mint"]).strip(), str(args["output_mint"]).strip(), float(args["amount"]),
                                 max_gap_pct=float(args.get("max_gap_pct", 2.0)), max_impact_pct=float(args.get("max_impact_pct", 3.0)))
            elif name == "check_tokens":
                from .firewall import check_tokens
                out = [{"mint": r["mint"], "verdict": r["verdict"], "summary_for_model": r.get("summary_for_model") or "; ".join(r.get("reasons") or [])}
                       for r in check_tokens([str(m) for m in (args.get("mints") or [])])]
            elif name == "scan_text":
                out = D.scan_fields({"text": str(args["text"])}).to_dict()
            else:
                return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": f"unknown tool {name}"}}
            return {"jsonrpc": "2.0", "id": mid, "result": {
                "content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False, default=str)}],
                "isError": False}}
        except Exception as e:
            return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": f"error: {e}"}], "isError": True}}
    if mid is None:
        return None
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"method not found: {method}"}}


def main() -> int:
    from .sources import decode_json_strict
    sys.stdout.reconfigure(encoding="utf-8")
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            resp = handle(decode_json_strict(line))
        except (json.JSONDecodeError, ValueError):
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
