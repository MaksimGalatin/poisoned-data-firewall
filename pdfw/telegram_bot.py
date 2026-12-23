# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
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

from .sources import decode_json_strict, safe_urlopen

MINT_RE = re.compile(r"\b[1-9A-HJ-NP-Za-km-z]{32,44}\b")
ICON = {"ALLOW": "🟢 ALLOW", "HOLD": "🟡 HOLD — ask a human first", "BLOCK": "🔴 BLOCK — do not buy"}
# подписи на языке пользователя Telegram (language_code); причины — как в подписанном вердикте, на английском
L10N = {
    "es": {"det": "Detalles en inglés:", "rcp": "Recibo firmado", "ALLOW": "🟢 PERMITIR", "HOLD": "🟡 ESPERAR — consulta a una persona", "BLOCK": "🔴 BLOQUEAR — no compres",
           "help": "Envíame la dirección (mint) de un token de Solana y la reviso antes de que tú o tu agente compren: texto envenenado, datos falsos, clones, autoridades, prueba de reventa, liquidez."},
    "ru": {"det": "Подробности на английском:", "rcp": "Подписанная квитанция", "ALLOW": "🟢 МОЖНО", "HOLD": "🟡 ПОДОЖДАТЬ — спросите человека", "BLOCK": "🔴 НЕЛЬЗЯ — не покупайте",
           "help": "Пришлите адрес токена Solana — проверю до покупки вами или вашим агентом: отравленный текст, ложные утверждения, клоны, права, тест продажи, ликвидность."},
    "zh": {"det": "英文详情：", "rcp": "签名收据", "ALLOW": "🟢 允许", "HOLD": "🟡 暂缓 — 先问人工", "BLOCK": "🔴 阻止 — 不要买",
           "help": "发送 Solana 代币地址（mint），我会在你或你的代理购买前检查：投毒文本、虚假声明、仿冒、权限、回售测试、流动性。"},
}


def _plain(reason: str) -> str:
    """Человеку — понятная причина, а не адрес запроса и текст исключения; в подписанном вердикте они остаются."""
    if reason.startswith("some sources unavailable"):
        return "some data sources did not answer, so this check is incomplete: try again in a minute"
    return reason


def answer_for(text: str, *, check: Callable[[str], dict[str, Any]] | None = None, lang: str = "en") -> str:
    text = (text or "").strip()
    loc = L10N.get((lang or "en")[:2], {})
    mints = MINT_RE.findall(text)
    if not mints:
        if loc:
            return loc["help"] + "\nhttps://maksimgalatin.github.io/poisoned-data-firewall/"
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
        lines = [f"{loc.get(r.get('verdict')) or ICON.get(r.get('verdict'), r.get('verdict'))}  {m[:6]}…{m[-4:]}  risk {r.get('risk_score', '?')}/100"]
        if loc.get("det") and r.get("reasons"):
            lines.append(loc["det"])
        lines += ["• " + _plain(str(x))[:220] for x in (r.get("reasons") or [])[:4]]
        sha = (r.get("receipt") or {}).get("sha256")
        if sha:
            lines.append(f"{loc.get('rcp', 'Signed receipt')}: {sha[:16]}…")
        out.append("\n".join(lines))
    return ("\n\n".join(out))[:4000]


def _api(token: str, method: str, payload: dict[str, Any], timeout: float = 35) -> dict[str, Any]:
    req = urllib.request.Request(f"https://api.telegram.org/bot{token}/{method}", data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    with safe_urlopen(req, timeout=timeout) as r:
        return decode_json_strict(r.read().decode())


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
