# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Записка due-diligence по токену: каждое число стоит рядом со ссылкой на данные, из которых оно взято.
Текст создателя токена в записку не попадает — только проверенные факты, вердикт и причины."""
from __future__ import annotations

from typing import Any

LINKS = {
    "CoinGecko": "https://www.coingecko.com/en/coins/{cg_id}",
    "CoinGecko onchain": "https://www.geckoterminal.com/solana/tokens/{mint}",
    "GeckoTerminal": "https://www.geckoterminal.com/solana/tokens/{mint}",
    "Solana RPC": "https://solscan.io/token/{mint}",
    "Metaplex": "https://solscan.io/token/{mint}#metadata",
    "Jupiter": "https://jup.ag/swap/SOL-{mint}",
    "RDAP": "https://rdap.org/",
}


def _link(source: str, mint: str, cg_id: str | None) -> str | None:
    for key, url in LINKS.items():
        if key.lower() in (source or "").lower():
            if "{cg_id}" in url and not cg_id:
                continue
            return url.format(mint=mint, cg_id=cg_id or "")
    return None


def memo(v: dict[str, Any]) -> str:
    mint = v.get("mint", "")
    facts = v.get("facts") or {}
    cg_id = (facts.get("coingecko_id") or {}).get("value")
    lines = [f"# Due-diligence memo: {mint}", "",
             f"**Verdict: {v.get('verdict')}** (risk {v.get('risk_score', '?')}/100), checked {v.get('checked_at', '')}.", "",
             "## Why", *[f"- {r}" for r in (v.get("reasons") or ["no red flags in the checked sources"])], "",
             "## Figures and where each one comes from", "", "| figure | value | source |", "|---|---|---|"]
    for k, f in facts.items():
        if not isinstance(f, dict) or f.get("value") in (None, [], {}, ""):
            continue
        val = f.get("value")
        if isinstance(val, float):
            val = f"{val:,.6g}"
        src = f.get("source", "")
        url = _link(src, mint, cg_id)
        lines.append(f"| {k.replace('_', ' ')} | {str(val)[:80]} | {f'[{src}]({url})' if url else src} |")
    rec = v.get("receipt") or {}
    lines += ["", "The token creator's own text is not quoted here: it is untrusted data.",
              f"Signed receipt sha256 `{rec.get('sha256', '')}` ({rec.get('scheme', '')}) — verify with `pdfw verify`.", "",
              v.get("data_attribution", "")]
    return "\n".join(lines)
