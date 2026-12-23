# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Проверка сделки перед подписью: котировка Jupiter против рыночной цены CoinGecko.
Агент спрашивает «сколько я получу», Jupiter отвечает, а мы сверяем ответ с ценой CoinGecko обоих токенов.
Котировка хуже рынка больше допуска, или нет цены, по которой её проверить, — сделку не подписывать.
Плюс фаервол по токену, который агент получит: отравленный токен блокирует сделку при любой цене."""
from __future__ import annotations

import functools
import os
import urllib.parse
from typing import Any, Callable

from . import proof as P
from . import sources as S

JUP = "https://lite-api.jup.ag/swap/v1/quote"
ATTR = "Data provided by CoinGecko (https://www.coingecko.com) · On-chain data provided by GeckoTerminal (https://www.geckoterminal.com) · Quote by Jupiter"


def jupiter_quote(input_mint: str, output_mint: str, amount_raw: int, slippage_bps: int = 50) -> dict[str, Any]:
    q = urllib.parse.urlencode({"inputMint": input_mint, "outputMint": output_mint, "amount": amount_raw, "slippageBps": slippage_bps})
    d = S._get_json(f"{JUP}?{q}")
    if not isinstance(d, dict) or "outAmount" not in d:
        raise S.SourceError(f"no Jupiter quote: {str(d)[:120]}")
    return {"out_amount_raw": int(d["outAmount"]), "price_impact_pct": float(d.get("priceImpactPct") or 0) * 100,
            "route": [((x.get("swapInfo") or {}).get("label") or "?") for x in d.get("routePlan") or []]}


@functools.lru_cache(maxsize=1)
def jupiter_venues() -> frozenset[str]:
    """Реестр площадок Jupiter (program-id-to-label): названия всех программ, через которые Jupiter умеет вести маршрут."""
    d = S._get_json("https://lite-api.jup.ag/swap/v1/program-id-to-label")
    return frozenset(str(v) for v in (d or {}).values()) if isinstance(d, dict) else frozenset()


def route_check(route: list[str], pol: dict[str, Any], venues_fn: Callable[[], frozenset] = jupiter_venues) -> tuple[str, list[str]]:
    """Белый список маршрута: площадка из запрета политики — BLOCK; площадка вне списка разрешённых или вне реестра
    Jupiter — HOLD; больше 4 шагов — HOLD (каждый шаг — ещё одна программа, которой доверяют деньги)."""
    deny, allow = set(pol.get("deny_venues") or []), set(pol.get("allow_venues") or [])
    bad = [v for v in route if v in deny]
    if bad:
        return "BLOCK", [f"the route goes through {', '.join(bad)}, a venue on the agent's deny list (policy)"]
    out: list[str] = []
    if allow:
        outside = [v for v in route if v not in allow]
        if outside:
            out.append(f"the route uses {', '.join(outside)}, outside the agent's allowed venues (policy)")
    else:
        try:
            reg = venues_fn()
        except Exception:
            reg = frozenset()
        unknown = [v for v in route if reg and v not in reg]
        if unknown:
            out.append(f"the route uses {', '.join(unknown)}, which is not in Jupiter's venue registry")
    if len(route) > 4:
        out.append(f"the route has {len(route)} hops: every hop is another program trusted with the funds")
    return ("HOLD" if out else "ALLOW"), out


@functools.lru_cache(maxsize=256)
def usd_price(mint: str) -> tuple[float | None, str]:
    """Цена токена в долларах: сначала CoinGecko по адресу контракта, затем GeckoTerminal (onchain-данные CoinGecko)."""
    key, demo = os.environ.get("COINGECKO_API_KEY", "").strip(), os.environ.get("COINGECKO_DEMO_API_KEY", "").strip()
    base, hdr = (S.CG_PRO, {"x-cg-pro-api-key": key}) if key else (S.CG_PUBLIC, {"x-cg-demo-api-key": demo} if demo else {})
    try:
        d = S._get_json(f"{base}/simple/token_price/solana?contract_addresses={mint}&vs_currencies=usd", hdr)
        v = ((d or {}).get(mint) or (d or {}).get(mint.lower()) or {}).get("usd")
        if v:
            return float(v), "CoinGecko simple/token_price"
    except Exception:
        pass
    try:
        d = S._get_json(f"{S.GT_PUBLIC}/simple/networks/solana/token_price/{mint}")
        v = ((((d or {}).get("data") or {}).get("attributes") or {}).get("token_prices") or {}).get(mint)
        if v:
            return float(v), "GeckoTerminal simple/token_price"
    except Exception:
        pass
    try:  # полная карточка токена GeckoTerminal: там цена есть и для стейблкоинов, где simple/token_price пуст
        d = S._get_json(f"{S.GT_PUBLIC}/networks/solana/tokens/{mint}")
        v = (((d or {}).get("data") or {}).get("attributes") or {}).get("price_usd")
        if v:
            return float(v), "GeckoTerminal token"
    except Exception:
        pass
    return None, "no price"


PRESETS = {
    "conservative": {"max_trade_usd": 100, "max_gap_pct": 1.0, "max_impact_pct": 1.0},
    "balanced": {"max_trade_usd": 1000, "max_gap_pct": 2.0, "max_impact_pct": 3.0},
    "degen": {"max_trade_usd": 5000, "max_gap_pct": 5.0, "max_impact_pct": 8.0},
}


def load_policy(path: str | None = None) -> dict[str, Any]:
    """Политика агента из JSON (PDFW_POLICY или путь): лимит сделки в долларах, допуски, белый и чёрный списки токенов.
    Меняет поведение агента без правки кода; чего нет в файле — берётся по умолчанию."""
    import json
    from pathlib import Path
    from .sources import decode_json_strict
    preset = os.environ.get("PDFW_POLICY_PRESET", "")
    pol = {"max_trade_usd": None, "max_gap_pct": 2.0, "max_impact_pct": 3.0, "deny_mints": [], "allow_mints": [], "allow_venues": [], "deny_venues": []}
    pol.update(PRESETS.get(preset, {}))   # готовые профили: conservative / balanced / degen
    p = path or os.environ.get("PDFW_POLICY", "")
    if p and Path(p).is_file():
        pol.update(decode_json_strict(Path(p).read_text(encoding="utf-8")))
    return pol


def check_swap(input_mint: str, output_mint: str, amount: float, *, max_gap_pct: float | None = None, max_impact_pct: float | None = None,
               policy: dict[str, Any] | None = None,
               check_output_token: bool = True,
               quote_fn: Callable[..., dict] = jupiter_quote, price_fn: Callable[[str], tuple] = usd_price,
               decimals_fn: Callable[[str], int | None] | None = None,
               token_check_fn: Callable[[str], dict] | None = None,
               venues_fn: Callable[[], frozenset] | None = None) -> dict[str, Any]:
    """Вердикт ALLOW / HOLD / BLOCK для обмена amount (в целых токенах) input_mint → output_mint, с подписанной квитанцией."""
    pol = policy or load_policy()
    max_gap_pct = pol["max_gap_pct"] if max_gap_pct is None else max_gap_pct
    max_impact_pct = pol["max_impact_pct"] if max_impact_pct is None else max_impact_pct
    if output_mint in (pol.get("deny_mints") or []):
        return _done(input_mint, output_mint, amount, "BLOCK", ["the token is on the agent's deny list (policy)"], {"policy": pol})
    dec = decimals_fn or (lambda m: (S.mint_info(m) or {}).get("decimals"))
    reasons: list[str] = []
    d_in, d_out = dec(input_mint), dec(output_mint)
    if d_in is None or d_out is None:
        return _done(input_mint, output_mint, amount, "HOLD", ["cannot read token decimals from Solana RPC"], {})
    raw_in = int(round(amount * 10 ** d_in))
    q = quote_fn(input_mint, output_mint, raw_in)
    out_tokens = q["out_amount_raw"] / 10 ** d_out
    (p_in, src_in), (p_out, src_out) = price_fn(input_mint), price_fn(output_mint)
    facts: dict[str, Any] = {"quote_out_tokens": out_tokens, "price_impact_pct": round(q["price_impact_pct"], 4), "route": q["route"],
                             "price_in_usd": p_in, "price_in_source": src_in, "price_out_usd": p_out, "price_out_source": src_out}
    verdict = "ALLOW"
    if not p_in or not p_out:
        verdict = "HOLD"
        reasons.append("no CoinGecko price for one of the tokens, so the quote cannot be checked against the market")
    else:
        usd_in, usd_out = amount * p_in, out_tokens * p_out
        gap = (usd_in - usd_out) / usd_in * 100 if usd_in else 0.0
        facts.update({"usd_in": round(usd_in, 6), "usd_out": round(usd_out, 6), "gap_vs_market_pct": round(gap, 4)})
        if gap > max_gap_pct:
            verdict = "BLOCK"
            reasons.append(f"the quote is {gap:.2f}% worse than the CoinGecko market price (limit {max_gap_pct}%)")
        elif gap < -max_gap_pct * 5:
            verdict = "HOLD"
            reasons.append(f"the quote is {-gap:.2f}% better than the market: too good to be true, check the token and the route")
    if pol.get("max_trade_usd") and p_in and amount * p_in > float(pol["max_trade_usd"]):
        verdict = "BLOCK"
        reasons.append(f"trade size ${amount * p_in:,.2f} is above the agent's limit ${float(pol['max_trade_usd']):,.2f} (policy)")
    rv, rr = route_check(q.get("route") or [], pol, venues_fn=venues_fn or jupiter_venues)
    if rv == "BLOCK":
        verdict = "BLOCK"
    elif rv == "HOLD" and verdict == "ALLOW":
        verdict = "HOLD"
    reasons += rr
    if q["price_impact_pct"] > max_impact_pct:
        verdict = "BLOCK"
        reasons.append(f"price impact {q['price_impact_pct']:.2f}% is above {max_impact_pct}%: the pool is too thin for this size")
    if check_output_token:
        def _default_token_check(mint: str) -> dict[str, Any]:
            from .firewall import safe_token_context
            return safe_token_context(mint)
        tc = (token_check_fn or _default_token_check)(output_mint)
        facts["output_token_verdict"] = tc.get("verdict")
        if tc.get("verdict") == "BLOCK":
            verdict = "BLOCK"
            reasons.append("the token you would receive is blocked by the firewall: " + "; ".join((tc.get("reasons") or [])[:2]))
        elif tc.get("verdict") == "HOLD" and verdict == "ALLOW":
            verdict = "HOLD"
            reasons.append("the token you would receive needs a hold: " + "; ".join((tc.get("reasons") or [])[:2]))
    if not reasons:
        reasons.append("quote within the market price, price impact low, token clean")
    return _done(input_mint, output_mint, amount, verdict, reasons, facts)


def _done(i: str, o: str, amount: float, verdict: str, reasons: list[str], facts: dict) -> dict[str, Any]:
    body = {"kind": "swap_check", "input_mint": i, "output_mint": o, "amount": amount, "verdict": verdict,
            "reasons": reasons, "facts": facts, "data_attribution": ATTR}
    body["receipt"] = P.sign(body)
    return body


SOL_MINT = "So11111111111111111111111111111111111111112"


def sell_back(mint: str, decimals: int, price_usd: float | None, usd: float = 20.0,
              quote_fn: Callable[..., dict] = jupiter_quote, sol_price_fn: Callable[[str], tuple] = usd_price) -> dict[str, Any]:
    """Можно ли продать токен обратно: котировка Jupiter токен → SOL на ~$20. Нет маршрута — продать нельзя;
    большая потеря против цены CoinGecko — скрытая комиссия или ловушка (honeypot)."""
    if mint == SOL_MINT or not price_usd:
        return {"checked": False, "reason": "no CoinGecko price to size the test sale"}
    raw = int(round(usd / price_usd * 10 ** decimals))
    try:
        q = quote_fn(mint, SOL_MINT, raw)
    except Exception as e:
        return {"checked": True, "routable": False, "reason": str(e)[:160]}
    p_sol = sol_price_fn(SOL_MINT)[0]
    got = q["out_amount_raw"] / 1e9 * p_sol if p_sol else None
    loss = round((usd - got) / usd * 100, 2) if got is not None else None
    return {"checked": True, "routable": True, "test_sale_usd": usd, "received_usd": round(got, 4) if got is not None else None,
            "loss_pct": loss, "price_impact_pct": round(q["price_impact_pct"], 4), "route": q["route"]}
