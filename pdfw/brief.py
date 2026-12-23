# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Сводка агента: что он проверил сам, что заблокировал и почему. Markdown для сайта и людей,
и необязательное оповещение: PDFW_WEBHOOK_URL (Discord-совместимый webhook) или PDFW_TELEGRAM_BOT_TOKEN + PDFW_TELEGRAM_CHAT_ID."""
from __future__ import annotations

import json
import os
import urllib.request
from typing import Any

from .sources import safe_urlopen


def brief_markdown(results: list[dict[str, Any]], when: str) -> str:
    n = len(results)
    by = {v: [r for r in results if r.get("verdict") == v] for v in ("BLOCK", "HOLD", "ALLOW")}
    lines = [f"# Firewall brief — {when}", "",
             f"Checked **{n}** new Solana tokens on its own: **{len(by['BLOCK'])} BLOCK**, {len(by['HOLD'])} HOLD, {len(by['ALLOW'])} ALLOW.", ""]
    for v in ("BLOCK", "HOLD"):
        if by[v]:
            lines.append(f"## {v}")
            for r in by[v][:15]:
                lines.append(f"- `{r['mint']}` — " + "; ".join((r.get("reasons") or [])[:2]))
            lines.append("")
    lines.append("Data provided by CoinGecko (https://www.coingecko.com) · On-chain data provided by GeckoTerminal (https://www.geckoterminal.com)")
    return "\n".join(lines)


def notify(text: str) -> str:
    """Отправляет короткое сообщение, если оповещение настроено. Возвращает, куда ушло, или «off»."""
    hook = os.environ.get("PDFW_WEBHOOK_URL", "").strip()
    tg, chat = os.environ.get("PDFW_TELEGRAM_BOT_TOKEN", "").strip(), os.environ.get("PDFW_TELEGRAM_CHAT_ID", "").strip()
    if hook.startswith("https://"):
        _post(hook, {"content": text[:1900]})
        return "webhook"
    if tg and chat:
        _post(f"https://api.telegram.org/bot{tg}/sendMessage", {"chat_id": chat, "text": text[:4000], "disable_web_page_preview": True})
        return "telegram"
    return "off"


def _post(url: str, body: dict) -> None:
    rq = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json", "User-Agent": "pdfw"})
    safe_urlopen(rq, timeout=15).read()
