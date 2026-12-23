# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Автономный агент целиком, в одном файле: сам находит новые пулы Solana, сам проверяет каждый токен фаерволом,
сам решает, что можно рассматривать, пишет сводку и при опасной находке сам шлёт оповещение.
    python -X utf8 examples/agent_loop.py [пулов=10]
Ключи не нужны. Оповещение — только если задан PDFW_WEBHOOK_URL или Telegram (см. .env.example)."""
from __future__ import annotations

import datetime as dt
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from pdfw import sources as S  # noqa: E402
from pdfw.brief import brief_markdown, notify  # noqa: E402
from pdfw.firewall import safe_token_context  # noqa: E402


def new_pool_mints(limit: int) -> list[str]:
    """Шаг 1 — наблюдать: новые пулы Solana из GeckoTerminal (onchain-данные CoinGecko)."""
    d = S._get_json(f"{S.GT_PUBLIC}/networks/solana/new_pools?page=1") or {}
    out = []
    for p in d.get("data") or []:
        mint = (((p.get("relationships") or {}).get("base_token") or {}).get("data") or {}).get("id", "").split("_", 1)[-1]
        if mint and mint not in out:
            out.append(mint)
    return out[:limit]


def main(limit: int = 10) -> int:
    results = []
    for mint in new_pool_mints(limit):          # шаг 2 — проверить каждый токен, не читая его текст как приказ
        r = safe_token_context(mint)
        results.append(r)
        print(f"{r['verdict']:5} {mint}  {(r['reasons'] or ['-'])[0][:90]}", flush=True)
        time.sleep(2)                            # вежливо к бесплатным лимитам
    # шаг 3 — решить: агент рассматривает только ALLOW; BLOCK никогда не торгуется
    tradable = [r["mint"] for r in results if r["verdict"] == "ALLOW"]
    when = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    md = brief_markdown(results, when)           # шаг 4 — отчитаться
    Path("brief.md").write_text(md, encoding="utf-8")
    blocked = [r for r in results if r["verdict"] == "BLOCK"]
    sent = notify(md) if blocked else "nothing to report"
    print(f"\ncandidates the agent may consider: {len(tradable)} of {len(results)} · brief.md written · alert: {sent}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(int(sys.argv[1]) if len(sys.argv) > 1 else 10))
