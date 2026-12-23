# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Карточка безопасности CoinGecko onchain: honeypot, доля разработчика, держатели — офлайн."""
import json
from pathlib import Path

from pdfw.explain import explain
from pdfw.firewall import evaluate

CLEAN = json.loads((Path(__file__).resolve().parents[1] / "attacks" / "attacks.json").read_text(encoding="utf-8"))["clean"][1]["raw"]


def _raw(**gt):
    r = json.loads(json.dumps(CLEAN)); r["known"] = {}
    r["geckoterminal"] = {**(r.get("geckoterminal") or {}), **gt}
    return r


def test_honeypot_blocks():
    ev = evaluate(_raw(is_honeypot="yes"))
    assert ev["verdict"] == "BLOCK" and any("honeypot" in x for x in ev["reasons"])
    assert "honeypot" not in " ".join(evaluate(_raw(is_honeypot="no"))["reasons"])


def test_developer_share_holds_and_facts_cite_coingecko():
    ev = evaluate(_raw(developer_holding_pct=35.0, holders_count=120, gt_score=41.2))
    assert ev["verdict"] in ("HOLD", "BLOCK") and any("developer's wallet holds 35%" in x for x in ev["reasons"])
    assert ev["facts"]["developer_holding_pct"]["source"] == "CoinGecko onchain token info"
    assert ev["facts"]["gt_score"]["value"] == 41.2
    assert "In plain words" in explain(ev)


def test_no_sells_and_pump_hold():
    r = _raw(); r["pool_activity"] = {"trades": 100, "buys": 100, "sells": 0, "max_rise_6h": 8.0}
    ev = evaluate(r)
    assert ev["verdict"] in ("HOLD", "BLOCK")
    assert any("nobody sold" in x for x in ev["reasons"]) and any("rose 8×" in x for x in ev["reasons"])
    ok = _raw(); ok["pool_activity"] = {"trades": 100, "buys": 60, "sells": 40, "max_rise_6h": 1.2}
    assert not any("nobody sold" in x or "rose" in x for x in evaluate(ok)["reasons"])


def test_category_wash_trading_hold():
    r = _raw(); r["category_peers"] = {"category": "meme-token", "turnover": 12.0, "peer_median_turnover": 0.2}
    assert any("wash trading" in x for x in evaluate(r)["reasons"])
    r["category_peers"] = {"category": "meme-token", "turnover": 0.3, "peer_median_turnover": 0.2}
    assert not any("wash trading" in x for x in evaluate(r)["reasons"])
