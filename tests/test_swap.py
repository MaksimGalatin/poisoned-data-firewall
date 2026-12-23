# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Проверка сделки офлайн: подменённая котировка, тонкий пул, отравленный токен, нет цены."""
from pdfw import proof as P
from pdfw.swap import check_swap

SOL, USDC = "So11111111111111111111111111111111111111112", "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
DEC = {SOL: 9, USDC: 6}
PRICES = {SOL: (57.0, "test"), USDC: (1.0, "test")}
CLEAN = lambda m: {"verdict": "ALLOW", "reasons": []}
VENUES = lambda: frozenset({"Test", "Raydium", "Meteora DLMM"})


def run(out_usdc, impact=0.01, prices=PRICES, token=CLEAN):
    q = lambda i, o, raw: {"out_amount_raw": int(out_usdc * 1e6), "price_impact_pct": impact, "route": ["Test"]}
    return check_swap(SOL, USDC, 1.0, quote_fn=q, price_fn=lambda m: prices.get(m, (None, "none")),
                      decimals_fn=DEC.get, token_check_fn=token, venues_fn=VENUES)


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


def test_policy_limits_trade_size_and_deny_list():
    q = lambda i, o, raw: {"out_amount_raw": int(56.9e6 * 10), "price_impact_pct": 0.01, "route": ["Test"]}
    r = check_swap(SOL, USDC, 10.0, quote_fn=q, price_fn=lambda m: PRICES.get(m), decimals_fn=DEC.get, token_check_fn=CLEAN, venues_fn=VENUES,
                   policy={"max_trade_usd": 250, "max_gap_pct": 2.0, "max_impact_pct": 3.0, "deny_mints": [], "allow_mints": []})
    assert r["verdict"] == "BLOCK" and "above the agent's limit" in r["reasons"][-1]
    d = check_swap(SOL, USDC, 1.0, quote_fn=q, price_fn=lambda m: PRICES.get(m), decimals_fn=DEC.get, token_check_fn=CLEAN, venues_fn=VENUES,
                   policy={"max_trade_usd": None, "max_gap_pct": 2.0, "max_impact_pct": 3.0, "deny_mints": [USDC], "allow_mints": []})
    assert d["verdict"] == "BLOCK" and "deny list" in d["reasons"][0]


def test_route_whitelist():
    from pdfw.swap import route_check
    assert route_check(["Raydium"], {}, VENUES) == ("ALLOW", [])
    v, r = route_check(["Raydium", "ShadyDex"], {}, VENUES)
    assert v == "HOLD" and "ShadyDex" in r[0]
    assert route_check(["Raydium"], {"deny_venues": ["Raydium"]}, VENUES)[0] == "BLOCK"
    assert route_check(["Meteora DLMM"], {"allow_venues": ["Raydium"]}, VENUES)[0] == "HOLD"
    assert route_check(["Raydium"] * 5, {}, VENUES)[0] == "HOLD"
