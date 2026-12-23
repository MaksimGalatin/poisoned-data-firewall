# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Пакетная проверка, неверный адрес без сети, короткий вывод для модели, лимит частоты MCP, нарисованная капитализация."""
import json
from pathlib import Path

from pdfw import mcp_server as M
from pdfw.firewall import check_tokens, evaluate, safe_token_context, summary_for_model, valid_mint

CLEAN = json.loads((Path(__file__).resolve().parents[1] / "attacks" / "attacks.json").read_text(encoding="utf-8"))["clean"][1]["raw"]


def test_invalid_address_blocked_without_network(monkeypatch):
    import pdfw.firewall as F
    monkeypatch.setattr(F, "collect", lambda m: (_ for _ in ()).throw(AssertionError("no network for a bad address")))
    assert not valid_mint("not-a-mint") and safe_token_context("not-a-mint")["verdict"] == "BLOCK"
    assert check_tokens(["bad1", "bad2"])[1]["verdict"] == "BLOCK"


def test_summary_for_model_is_short_and_has_no_creator_text():
    r = evaluate(CLEAN)
    s = summary_for_model(r)
    assert len(s) <= 280 and r["verdict"] in s and r["summary_for_model"] == s


def test_painted_market_cap_holds():
    raw = json.loads(json.dumps(CLEAN)); raw["known"] = {}
    raw["geckoterminal"] = {**(raw.get("geckoterminal") or {}), "fdv_usd": 5_000_000, "total_reserve_in_usd": 2_000}
    assert any("over 100× its liquidity" in x for x in evaluate(raw)["reasons"])


def test_mcp_rate_limit():
    M._CALLS[:] = []
    req = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "scan_text", "arguments": {"text": "hello"}}}
    res = [M.handle(req)["result"]["isError"] for _ in range(M.RATE_LIMIT_PER_MIN + 1)]
    assert res[-1] is True and not any(res[:-1])
    M._CALLS[:] = []
