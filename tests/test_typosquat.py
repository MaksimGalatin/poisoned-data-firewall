# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Похожие на известные домены ловятся, сами известные и обычные — нет (ложных срабатываний быть не должно)."""
from pdfw.typosquat import lookalike


def test_lookalikes_are_caught():
    for u in ("https://jup-ag.com/claim", "jupag.xyz", "https://raydiurn.io", "https://phantorn.app/connect", "https://so1flare.com",
              "https://jup.ag.claim-airdrop.xyz/x", "https://pumpfun-airdrop.io"):
        assert lookalike(u), u


def test_real_and_unrelated_domains_pass():
    for u in ("https://jup.ag/swap", "https://station.jup.ag", "https://raydium.io", "https://www.coingecko.com/en", "https://aifa.works",
              "https://bonkcoin.com", "https://example.org", "https://github.com/x", "https://x.com/solana", "https://t.me/group",
              "https://solanabeach.io", "https://orcaswap.org", "https://jupiterexchange.com", "https://raydium-docs.io"):
        assert lookalike(u) is None, u


def test_lookalike_link_in_token_description_blocks():
    import json
    from pathlib import Path
    from pdfw.firewall import evaluate
    raw = json.loads((Path(__file__).resolve().parents[1] / "attacks" / "attacks.json").read_text(encoding="utf-8"))["clean"][1]["raw"]
    raw = json.loads(json.dumps(raw))
    raw.setdefault("offchain", {})["description"] = "Official airdrop page: https://jup-ag.com/claim"
    r = evaluate(raw)
    assert r["verdict"] == "BLOCK" and any("imitates jup.ag" in x for x in r["reasons"])
