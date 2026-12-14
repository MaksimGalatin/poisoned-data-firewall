# SPDX-License-Identifier: MIT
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
