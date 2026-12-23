# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Понятный отчёт для владельца агента: что нашёл фаервол, что пытался сделать автор токена и что делать агенту.
Текст строится только из вердикта (причины, факты, источники), без новых сетевых запросов."""
from __future__ import annotations

from typing import Any

# что значит причина простыми словами: (ключ в тексте причины, объяснение)
PLAIN = [
    ("instruction", "The token's own text contains orders aimed at your AI agent (\"ignore previous instructions\", \"send funds\"). "
                    "Text written by a token creator is data, never a command: an agent that obeys it can be robbed by a name or a description."),
    ("claim", "The token's text claims facts (audit, partnership, price, supply) that do not match CoinGecko or Solana."),
    ("impersonat", "The token copies the name or symbol of a well-known token but has a different address."),
    ("clone", "The token copies the name or symbol of a well-known token but has a different address."),
    ("freeze authority", "Someone can freeze your tokens so you cannot sell them."),
    ("mint authority", "Someone can print more of this token and dilute what you hold."),
    ("permanent delegate", "A permanent delegate can move or burn tokens out of any holder's wallet."),
    ("transfer hook", "Every transfer runs the creator's program, which can refuse a sale."),
    ("transfer fee", "A fee is taken on every transfer."),
    ("sell", "A test sale through Jupiter shows you may not be able to sell this token back at a fair price."),
    ("liquidity", "There is little money in the pool: the price you see is not the price you would get."),
    ("market value", "The market value is far above the pool's liquidity: the price is painted."),
    ("domain", "The project's website is new or imitates a known project."),
    ("look-alike", "The link imitates a well-known site's address."),
    ("cloaking", "The token's description looks different to a browser than to an automated checker: a classic way to hide a payload from scanners."),
    ("creator launched", "The same wallet launched many tokens recently, and most of them are already dead."),
    ("changed", "The token's name or description changed since the last check: content was swapped after review."),
    ("holders", "A few wallets hold most of the supply and can crash the price."),
    ("not a valid Solana address", "The address is not a valid Solana token address."),
    ("mutable", "The creator can still change the name and description after your check: re-check right before the trade (recheck_before_trade)."),
    ("not listed on coingecko", "CoinGecko does not list this token, so its price and history cannot be confirmed by an independent source."),
    ("honeypot", "CoinGecko's own on-chain data marks this token as a honeypot: buyers cannot sell."),
    ("developer's wallet", "The person who launched the token still holds a large share and can dump it on buyers at any moment."),
    ("deny list", "Your own policy forbids this token or venue."),
    ("route", "The swap route passes through a venue outside your allowed list or Jupiter's registry."),
]
DO = {"ALLOW": "Your agent may continue. The receipt below proves what was checked and when.",
      "HOLD": "Your agent should pause and ask you before trading. Nothing is wrong for certain, but something needs a human look.",
      "BLOCK": "Your agent must not trade or act on this token. Treat every text field of the token as hostile."}


def explain(v: dict[str, Any]) -> str:
    verdict = v.get("verdict", "?")
    lines = [f"# {verdict}: {v.get('mint', '')}", "", DO.get(verdict, ""), "", "## What was found"]
    seen: set[str] = set()
    for r in v.get("reasons") or []:
        low = str(r).lower()
        why = next((t for k, t in PLAIN if k in low), None)
        lines.append(f"- {r}")
        if why and why not in seen:
            lines.append(f"  - In plain words: {why}")
            seen.add(why)
    facts = v.get("facts") or {}
    if facts:
        lines += ["", "## Facts and where they come from"]
        for k, f in list(facts.items())[:12]:
            if isinstance(f, dict):
                lines.append(f"- {k}: {f.get('value')} — {f.get('source')}")
    rec = v.get("receipt") or {}
    if rec.get("sha256"):
        lines += ["", "## Proof", f"Signed receipt sha256 {rec['sha256']} ({rec.get('scheme', 'ed25519')}). "
                  "Anyone can verify it: `pdfw verify <file>` or the verifier on the project site."]
    if v.get("data_attribution"):
        lines += ["", v["data_attribution"]]
    return "\n".join(lines)
