# SPDX-License-Identifier: MIT
"""Telegram-бот фаервола: пришлите адрес токена Solana — получите вердикт до покупки.
Запуск: TELEGRAM_BOT_TOKEN=<токен от @BotFather> python -m pdfw.telegram_bot
Токен читается только из окружения. Бот ничего не покупает и не подписывает: только отвечает текстом."""
from __future__ import annotations

import json
import os
import re
import sys
import time
import urllib.request
from typing import Any, Callable

MINT_RE = re.compile(r"\b[1-9A-HJ-NP-Za-km-z]{32,44}\b")
ICON = {"ALLOW": "🟢 ALLOW", "HOLD": "🟡 HOLD — ask a human first", "BLOCK": "🔴 BLOCK — do not buy"}


def answer_for(text: str, *, check: Callable[[str], dict[str, Any]] | None = None) -> str:
    text = (text or "").strip()
    mints = MINT_RE.findall(text)
    if not mints:
        return ("Send me a Solana token address (mint) and I will check it before you or your agent buy: "
                "poisoned text, fake claims, clones, authorities, sell-back test, liquidity.\n"
                "https://maksimgalatin.github.io/poisoned-data-firewall/")
    if check is None:
        from .firewall import safe_token_context as check
    out = []
    for m in mints[:3]:
        try:
            r = check(m)
        except Exception as exc:
            out.append(f"🟡 {m[:6]}…: could not check ({str(exc)[:120]}). Do not buy until it can be checked.")
            continue
        lines = [f"{ICON.get(r.get('verdict'), r.get('verdict'))}  {m[:6]}…{m[-4:]}  risk {r.get('risk_score', '?')}/100"]
        lines += ["• " + str(x)[:220] for x in (r.get("reasons") or [])[:4]]
        sha = (r.get("receipt") or {}).get("sha256")
        if sha:
            lines.append(f"Receipt sha256 {sha[:16]}…")
        out.append("\n".join(lines))
    return ("\n\n".join(out))[:4000]


def _api(token: str, method: str, payload: dict[str, Any], timeout: float = 35) -> dict[str, Any]:
    req = urllib.request.Request(f"https://api.telegram.org/bot{token}/{method}", data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


def run(token: str, *, api: Callable[..., dict[str, Any]] = _api, once: bool = False, check=None) -> int:
    offset, handled = 0, 0
    while True:
        try:
            upd = api(token, "getUpdates", {"offset": offset, "timeout": 30, "allowed_updates": ["message"]})
        except Exception:
            time.sleep(5)
            continue
        for u in upd.get("result") or []:
            offset = max(offset, int(u["update_id"]) + 1)
            msg = u.get("message") or {}
            chat = (msg.get("chat") or {}).get("id")
            if chat is None:
                continue
            api(token, "sendMessage", {"chat_id": chat, "text": answer_for(msg.get("text") or "", check=check), "disable_web_page_preview": True})
            handled += 1
        if once:
            return handled


def main() -> int:
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    if not token:
        print("Set TELEGRAM_BOT_TOKEN (from @BotFather).", file=sys.stderr)
        return 2
    run(token)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
