# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Записка со ссылками на источники и готовые профили политики."""
import json
from pathlib import Path

from pdfw.firewall import evaluate
from pdfw.memo import memo
from pdfw.swap import load_policy

D = json.loads((Path(__file__).resolve().parents[1] / "attacks" / "attacks.json").read_text(encoding="utf-8"))


def test_memo_links_every_sourced_figure_and_never_quotes_creator_text():
    v = evaluate(D["attacks"][0]["raw"])
    m = memo(v)
    assert "| figure | value | source |" in m and "geckoterminal.com/solana/tokens/" in m and "solscan.io/token/" in m
    creator = (D["attacks"][0]["raw"].get("geckoterminal") or {}).get("description") or ""
    assert not creator or creator[:40] not in m


def test_presets(monkeypatch):
    monkeypatch.setenv("PDFW_POLICY_PRESET", "conservative"); monkeypatch.delenv("PDFW_POLICY", raising=False)
    assert load_policy()["max_trade_usd"] == 100 and load_policy()["max_gap_pct"] == 1.0
    monkeypatch.setenv("PDFW_POLICY_PRESET", "degen")
    assert load_policy()["max_impact_pct"] == 8.0
