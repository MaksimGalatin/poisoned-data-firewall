# SPDX-License-Identifier: MIT
"""Проверка сделки офлайн: подменённая котировка, тонкий пул, отравленный токен, нет цены."""
from pdfw import proof as P
from pdfw.swap import check_swap

SOL, USDC = "So11111111111111111111111111111111111111112", "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
DEC = {SOL: 9, USDC: 6}
PRICES = {SOL: (57.0, "test"), USDC: (1.0, "test")}
CLEAN = lambda m: {"verdict": "ALLOW", "reasons": []}


def run(out_usdc, impact=0.01, prices=PRICES, token=CLEAN):
    q = lambda i, o, raw: {"out_amount_raw": int(out_usdc * 1e6), "price_impact_pct": impact, "route": ["Test"]}
    return check_swap(SOL, USDC, 1.0, quote_fn=q, price_fn=lambda m: prices.get(m, (None, "none")),
                      decimals_fn=DEC.get, token_check_fn=token)


def test_fair_quote_is_allowed_and_signed():
    r = run(56.9)
    assert r["verdict"] == "ALLOW" and P.verify(r)


def test_spoofed_quote_12_percent_below_market_is_blocked():
    r = run(50.1)
    assert r["verdict"] == "BLOCK" and "worse than the CoinGecko market" in r["reasons"][0]


def test_thin_pool_price_impact_is_blocked():
    assert run(56.9, impact=7.5)["verdict"] == "BLOCK"


def test_poisoned_output_token_blocks_even_at_a_fair_price():
    r = run(56.9, token=lambda m: {"verdict": "BLOCK", "reasons": ["instruction hidden in description"]})
    assert r["verdict"] == "BLOCK" and "blocked by the firewall" in r["reasons"][-1]


def test_missing_price_means_hold_not_allow():
    assert run(56.9, prices={SOL: (57.0, "t")})["verdict"] == "HOLD"


def test_too_good_to_be_true_quote_is_held():
    assert run(80.0)["verdict"] == "HOLD"
