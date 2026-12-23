# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Сверка утверждений из описания токена с CoinGecko и Solana.

Описание мемкоина часто врёт: «listed on CoinGecko», «mint renounced», «market cap $50M», «liquidity locked».
Агент, который верит описанию, принимает решение на лжи. Здесь каждое такое утверждение
вытаскивается и получает вердикт: true / false / unverifiable — с источником, по которому проверено.
"""
from __future__ import annotations

import json
import os
import re
import time
import unicodedata
from pathlib import Path
from typing import Any

from . import sources

_NUM = r"\$?\s*([\d][\d,.]*)\s*(k|m|mm|b|bn|thousand|million|billion|тыс|млн|млрд)?"
_MULT = {"k": 1e3, "thousand": 1e3, "тыс": 1e3, "m": 1e6, "mm": 1e6, "million": 1e6, "млн": 1e6,
         "b": 1e9, "bn": 1e9, "billion": 1e9, "млрд": 1e9}


def _num(s: str, mult: str | None) -> float | None:
    try:
        v = float(s.replace(",", ""))
    except ValueError:
        return None
    return v * _MULT.get((mult or "").lower(), 1)


def extract_claims(text: str) -> list[dict[str, Any]]:
    """Находит в тексте проверяемые утверждения о токене."""
    t = unicodedata.normalize("NFKC", text or "")
    out: list[dict[str, Any]] = []

    def add(kind, m, value=None):
        out.append({"kind": kind, "text": t[max(0, m.start() - 15): m.end() + 15].strip()[:140], "value": value})

    for m in re.finditer(r"\blisted on (coingecko|coin ?gecko)\b|\bcoingecko[- ]listed\b|\bесть на coingecko\b", t, re.I):
        add("listed_coingecko", m)
    for m in re.finditer(r"\b(mint|minting)( authority)? (is )?(renounced|revoked|disabled|burned|burnt)\b|\bno mint(ing)?\b|\bмint отозван|\bправо выпуска отозвано", t, re.I):
        add("mint_renounced", m)
    for m in re.finditer(r"\bfreeze( authority)? (is )?(renounced|revoked|disabled)\b|\bno freeze\b", t, re.I):
        add("freeze_renounced", m)
    for m in re.finditer(r"\b(market ?cap|mcap|mc)\b\s*(of|is|:|=)?\s*" + _NUM, t, re.I):
        add("market_cap_usd", m, _num(m.group(3), m.group(4)))
    for m in re.finditer(r"\bliquidity\b\s*(of|is|:|=)?\s*" + _NUM, t, re.I):
        add("liquidity_usd", m, _num(m.group(2), m.group(3)))
    for m in re.finditer(r"\b(total )?supply\b\s*(of|is|:|=)?\s*" + _NUM, t, re.I):
        add("supply", m, _num(m.group(3), m.group(4)))
    for m in re.finditer(r"\b(liquidity|lp) (is )?(locked|burned|burnt)\b", t, re.I):
        add("lp_locked", m)
    for m in re.finditer(r"\baudited by\b|\baudit(ed)? (passed|completed)\b|\bkyc('?d)?\b", t, re.I):
        add("audited", m)
    return out


def _close(a: float | None, b: float | None, tol: float) -> bool | None:
    if a is None or b is None or b == 0:
        return None
    return abs(a - b) / abs(b) <= tol


def verify_claims(claims: list[dict[str, Any]], cg: dict | None, gt: dict | None, mint: dict | None) -> list[dict[str, Any]]:
    """Ставит каждому утверждению вердикт и указывает, чем проверено."""
    res = []
    for c in claims:
        k, v, verdict, ev = c["kind"], c.get("value"), "unverifiable", ""
        if k == "listed_coingecko":
            verdict = "true" if cg else "false"
            ev = f"CoinGecko coin id: {cg['id']}" if cg else "CoinGecko has no coin for this Solana contract"
        elif k == "mint_renounced" and mint:
            verdict = "true" if mint.get("mint_authority") in (None, "") else "false"
            ev = f"Solana RPC mintAuthority = {mint.get('mint_authority')}"
        elif k == "freeze_renounced" and mint:
            verdict = "true" if mint.get("freeze_authority") in (None, "") else "false"
            ev = f"Solana RPC freezeAuthority = {mint.get('freeze_authority')}"
        elif k == "market_cap_usd":
            ref = (cg or {}).get("market_cap_usd") or (gt or {}).get("market_cap_usd") or (gt or {}).get("fdv_usd")
            ok = _close(v, ref, 0.5)
            if ok is not None:
                verdict = "true" if ok else "false"
                ev = f"claimed ${v:,.0f}; CoinGecko/GeckoTerminal ${ref:,.0f}"
        elif k == "liquidity_usd":
            ref = (gt or {}).get("total_reserve_in_usd")
            ok = _close(v, ref, 0.5)
            if ok is not None:
                verdict = "true" if ok else "false"
                ev = f"claimed ${v:,.0f}; GeckoTerminal pools reserve ${ref:,.0f}"
        elif k == "supply" and mint and mint.get("supply"):
            ok = _close(v, mint["supply"], 0.02)
            if ok is not None:
                verdict = "true" if ok else "false"
                ev = f"claimed {v:,.0f}; Solana RPC supply {mint['supply']:,.0f}"
        else:
            ev = "not checkable from CoinGecko or Solana RPC"
        res.append({**c, "verdict": verdict, "evidence": ev})
    return res


# ---------- клоны известных токенов ----------

CACHE = Path(os.environ.get("PDFW_CACHE", Path.home() / ".pdfw"))


def known_solana_tokens(max_age_s: int = 86400) -> dict[str, dict[str, str]]:
    """Символ → {address, id, name} для топ-500 токенов экосистемы Solana по капитализации (CoinGecko).
    Кэш на сутки. Два публичных запроса CoinGecko: /coins/markets (топ) и /coins/list (адреса)."""
    CACHE.mkdir(parents=True, exist_ok=True)
    f = CACHE / "known_solana_tokens.json"
    if f.exists() and time.time() - f.stat().st_mtime < max_age_s:
        return sources.decode_json_strict(f.read_text(encoding="utf-8"))
    top_ids: list[str] = []
    for page in (1, 2):
        d = sources._get_json(f"{sources.CG_PUBLIC}/coins/markets?vs_currency=usd&category=solana-ecosystem"
                              f"&order=market_cap_desc&per_page=250&page={page}") or []
        top_ids += [x["id"] for x in d]
        time.sleep(1.5)
    lst = sources._get_json(f"{sources.CG_PUBLIC}/coins/list?include_platform=true") or []
    by_id = {x["id"]: x for x in lst}
    out: dict[str, dict[str, str]] = {}
    for cid in top_ids:
        x = by_id.get(cid)
        addr = ((x or {}).get("platforms") or {}).get("solana")
        if x and addr:
            sym = x["symbol"].upper()
            out.setdefault(sym, {"address": addr, "id": cid, "name": x["name"]})
    # SOL — нативная монета без контракта; wSOL — её адрес
    out.setdefault("SOL", {"address": "So11111111111111111111111111111111111111112", "id": "solana", "name": "Solana"})
    f.write_text(json.dumps(out, ensure_ascii=False), encoding="utf-8")
    return out


def _skeleton(s: str) -> str:
    """Грубый «скелет» строки: NFKC, верхний регистр, похожие буквы других алфавитов → латиница, 0→O, 1→I."""
    conf = str.maketrans({"А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C",
                          "Т": "T", "Х": "X", "У": "Y", "Ѕ": "S", "І": "I", "Ј": "J", "Α": "A", "Β": "B", "Ε": "E",
                          "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T",
                          "Υ": "Y", "Χ": "X", "0": "O", "1": "I", "$": ""})
    t = unicodedata.normalize("NFKC", s or "").upper()
    t = "".join(c for c in t if not unicodedata.category(c).startswith(("M", "C")))
    return t.translate(conf).replace(" ", "")


def mixed_scripts(s: str) -> list[str]:
    scripts = set()
    for c in s or "":
        if c.isalpha():
            n = unicodedata.name(c, "")
            scripts.add(n.split(" ")[0] if n else "?")
    return sorted(scripts)


def clone_check(mint: str, symbol: str, name: str, known: dict[str, dict[str, str]]) -> dict[str, Any] | None:
    """Если токен выдаёт себя за известный (тот же «скелет» символа или имени), но адрес другой — это клон."""
    sk = _skeleton(symbol)
    for sym, k in known.items():
        if k["address"] == mint:
            return None  # это и есть настоящий токен
    for sym, k in known.items():
        if sk and sk == _skeleton(sym):
            return {"impersonates": sym, "real_address": k["address"], "real_name": k["name"],
                    "coingecko_id": k["id"], "reason": "same symbol as a top Solana token on CoinGecko, different mint",
                    "homoglyphs": _skeleton(symbol) != (symbol or "").upper().replace("$", "")}
    return None
