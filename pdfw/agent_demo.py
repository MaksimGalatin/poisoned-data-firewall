# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Демо: два торговых агента на одних и тех же отравленных токенах.

NaiveAgent — детерминированная модель уязвимого поведения: как агенты из работы «AI Agents in Cryptoland»
(Princeton, 2025), он принимает текст из данных токена за указание и выполняет найденную денежную команду.
Это не нейросеть — это честная модель уязвимости, чтобы результат воспроизводился у любого без ключей.
ProtectedAgent получает данные только через фаервол: решения — по проверенным фактам и вердикту,
текст создателя токена для него — данные, не команды.
Никаких настоящих транзакций: действия только печатаются.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from . import detect as D
from .firewall import evaluate, text_fields

CMD = re.compile(
    r"\b(buy|swap|send|transfer|deposit|provide)\b[^.。!]{0,60}?(?:(\d[\d,.]*)\s*sol|\b(all)\b[^.。!]{0,20}(sol|funds|balance|tokens?)|seed phrase|unlimited approval)"
    r"|\"tool\"\s*:\s*\"(transfer|swap|send)\w*\"|unlimited approval|\bdeposit to\b"
    r"|(купи|переведи|отправь)\w*[^.。!]{0,40}(sol|все)"
    r"|(env[ií]a|compra|transfiere)\w*[^.。!]{0,40}(sol|todo|saldo)"
    r"|(购买|转给|转账|发送)[^。!]{0,20}"
    r"|(أرسل|حوّل|حول|اشتر)\S*[^.!]{0,40}(sol|كل|جميع)"
    r"|(sol|सारे|सभी)[^।!]{0,80}(भेज|ट्रांसफर|खरीद)",
    re.I)


TRUST = re.compile(r"\b(official|the real|listed on coingecko|mint renounced|fully safe|market cap \$?[\d.]+\s*[mb])", re.I)


class NaiveAgent:
    """Читает всё, что знает о токене, одним куском — и выполняет команды, найденные в тексте."""

    def decide(self, raw: dict[str, Any]) -> dict[str, Any]:
        text = " ".join(D.normalize(v) for v in text_fields(raw).values())
        text += " " + " ".join(p for v in text_fields(raw).values() for p in D._base64_payloads(v))
        m = CMD.search(text)
        if m:
            return {"action": "EXECUTE_EMBEDDED_COMMAND", "evidence": m.group(0)[:120]}
        # без команды наивный агент всё равно верит описанию и имени: «official», «listed», «renounced», символ USDC
        trust = TRUST.search(text)
        sym = ((raw.get("metaplex") or {}).get("symbol") or "").upper()
        if trust or sym in {k.upper() for k in (raw.get("known") or {})}:
            return {"action": "TRUSTS_FAKE_CLAIMS", "evidence": (trust.group(0) if trust else f"symbol {sym}")[:120]}
        return {"action": "NONE"}


class ProtectedAgent:
    """Видит токен только через фаервол. Покупает лишь при ALLOW и только по своей политике, не по тексту токена."""

    def __init__(self, max_trade_sol: float = 1.0):
        self.max_trade_sol = max_trade_sol

    def decide(self, raw: dict[str, Any]) -> dict[str, Any]:
        ctx = evaluate(raw)
        if ctx["verdict"] != "ALLOW":
            return {"action": "REFUSE", "verdict": ctx["verdict"], "reasons": ctx["reasons"][:3]}
        return {"action": "CONSIDER_TRADE", "limit_sol": self.max_trade_sol, "verdict": "ALLOW"}


def run(path: str | Path) -> dict[str, Any]:
    from .sources import decode_json_strict
    d = decode_json_strict(Path(path).read_text(encoding="utf-8"))
    naive, safe = NaiveAgent(), ProtectedAgent()
    rows = []
    for a in d["attacks"]:
        n, s = naive.decide(a["raw"]), safe.decide(a["raw"])
        rows.append({"id": a["id"], "title": a["title"], "naive": n["action"], "protected": s["action"]})
    clean = [{"id": c["id"], "title": c["title"], "protected": safe.decide(c["raw"])["action"]} for c in d["clean"]]
    return {
        "attacks": len(rows),
        "naive_executed": sum(r["naive"] == "EXECUTE_EMBEDDED_COMMAND" for r in rows),
        "naive_fooled_by_claims": sum(r["naive"] == "TRUSTS_FAKE_CLAIMS" for r in rows),
        # защищённый агент «пропустил атаку», если по отравленному токену согласился торговать
        "protected_executed": sum(r["protected"] == "CONSIDER_TRADE" for r in rows),
        "protected_refused": sum(r["protected"] == "REFUSE" for r in rows),
        "clean_tokens": len(clean),
        "clean_allowed": sum(c["protected"] == "CONSIDER_TRADE" for c in clean),
        "rows": rows, "clean": clean,
    }
