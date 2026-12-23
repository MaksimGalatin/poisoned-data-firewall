# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Выход из позиции и концентрация: те же правила, что в живой проверке, на сохранённых данных."""
import json
from pathlib import Path

from pdfw.firewall import evaluate
from pdfw.swap import sell_back

ROOT = Path(__file__).resolve().parents[1]
CLEAN = json.loads((ROOT / "attacks" / "attacks.json").read_text(encoding="utf-8"))["clean"][0]["raw"]


def verdict_with(**extra):
    return evaluate({**CLEAN, **extra})


def test_honeypot_sale_returning_a_third_is_blocked():
    r = verdict_with(sell_back={"checked": True, "routable": True, "test_sale_usd": 20, "loss_pct": 67.0})
    assert r["verdict"] == "BLOCK" and any("honeypot" in x for x in r["reasons"])


def test_no_sell_route_is_a_hold():
    r = verdict_with(sell_back={"checked": True, "routable": False, "reason": "no route"})
    assert r["verdict"] in ("HOLD", "BLOCK") and any("no route to sell" in x for x in r["reasons"])


def test_extreme_holder_concentration_is_a_hold():
    r = verdict_with(holders={"top1_pct": 60.0, "top10_pct": 97.0, "accounts": 10}, known={})
    assert any("10 largest accounts" in x for x in r["reasons"])


def test_sell_back_measures_loss_against_coingecko_price():
    q = lambda i, o, raw: {"out_amount_raw": int(0.1 * 1e9), "price_impact_pct": 0.5, "route": ["T"]}   # 0.1 SOL за $20 токенов
    r = sell_back("TokenMint1111", 6, 0.002, quote_fn=q, sol_price_fn=lambda m: (60.0, "t"))
    assert r["routable"] and r["received_usd"] == 6.0 and r["loss_pct"] == 70.0


def test_unavailable_optional_checks_do_not_worsen_the_verdict():
    base = evaluate({**CLEAN})["verdict"]
    assert verdict_with(optional_unavailable=["holders: RPC HTTP 429"])["verdict"] == base


def test_brief_lists_blocks_with_reasons_and_notify_is_off_by_default(monkeypatch):
    from pdfw.brief import brief_markdown, notify
    for k in ("PDFW_WEBHOOK_URL", "PDFW_TELEGRAM_BOT_TOKEN", "PDFW_TELEGRAM_CHAT_ID"):
        monkeypatch.delenv(k, raising=False)
    md = brief_markdown([{"mint": "M1", "verdict": "BLOCK", "reasons": ["instruction-like text"]},
                         {"mint": "M2", "verdict": "ALLOW", "reasons": []}], "2026-12-14 21:00 UTC")
    assert "1 BLOCK" in md and "`M1` — instruction-like text" in md and "Data provided by CoinGecko" in md
    assert notify(md) == "off"


def test_every_fetch_is_cached_and_recorded_with_its_sha256(monkeypatch):
    import hashlib, io
    from pdfw import sources as S
    calls = []

    class R(io.BytesIO):
        def __enter__(self): return self
        def __exit__(self, *a): return False

    def fake(req, timeout=0):
        calls.append(req.full_url); return R(b'{"ok": 1}')
    monkeypatch.setattr(S, "safe_urlopen", fake)
    S._CACHE.clear(); n = len(S.PROVENANCE)
    assert S._get_json("https://example.org/a") == {"ok": 1} and S._get_json("https://example.org/a") == {"ok": 1}
    assert len(calls) == 1                                   # второй раз из кеша
    rec = S.PROVENANCE[n]
    assert rec["url"] == "https://example.org/a" and rec["sha256"] == hashlib.sha256(b'{"ok": 1}').hexdigest()


def test_fresh_website_domain_is_a_hold():
    r = verdict_with(domain={"domain": "newcoin.xyz", "registered": "2026-12-10", "age_days": 4}, known={})
    assert any("registered 4 days ago" in x for x in r["reasons"])


def test_text_changed_since_last_check_is_a_hold():
    from pdfw.firewall import fields_fingerprint, text_fields
    base = evaluate({**CLEAN})
    r = verdict_with(previous_check={"fingerprint": "0" * 64, "checked_at": "2026-12-13T10:00:00+00:00"})
    assert r["verdict"] in ("HOLD", "BLOCK") and any("changed since the last check" in x for x in r["reasons"])
    same = verdict_with(previous_check={"fingerprint": base["fields_fingerprint"], "checked_at": "2026-12-13T10:00:00+00:00"})
    assert not any("changed since the last check" in x for x in same["reasons"])
