# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Проход по новым пулам Solana (GeckoTerminal = onchain-данные CoinGecko): есть ли в данных свежих токенов
командоподобный текст. Результат — research/new_pools_scan.jsonl (одна строка на токен) и сводка в конце.
    python -X utf8 research/scan_new_pools.py [страниц=10]"""
import json, os, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from pdfw import sources as S, detect as D, firewall as F

pages = int(sys.argv[1]) if len(sys.argv) > 1 else 10
# PDFW_SWEEP_OUT: отдельный файл для автоматического прогона (сайт показывает его отдельно от исследования 14.12)
out = Path(os.environ.get("PDFW_SWEEP_OUT") or Path(__file__).with_name("new_pools_scan.jsonl"))
seen, n, hits = set(), 0, 0
if out.exists():  # дописываем: уже пройденные токены не повторяем
    for line in out.read_text(encoding="utf-8").splitlines():
        r = S.decode_json_strict(line); seen.add(r["mint"]); n += 1
        hits += any(f["severity"] >= 2 for f in r["findings"])


def page_json(page):
    for attempt in range(4):
        try:
            return S._get_json(f"{S.GT_PUBLIC}/networks/solana/new_pools?page={page}", retries=1) or {}
        except S.SourceError as e:
            print(f"страница {page}: {e}, жду 60 с", flush=True)
            time.sleep(60)
    return {}


with out.open("a", encoding="utf-8") as fh:
    for page in range(1, pages + 1):
        d = page_json(page)
        for pool in d.get("data") or []:
            base = (((pool.get("relationships") or {}).get("base_token") or {}).get("data") or {}).get("id", "")
            mint = base.split("_", 1)[-1]
            if not mint or mint in seen:
                continue
            seen.add(mint)
            raw = {"mint": mint, "errors": []}
            # один запрос к GeckoTerminal на токен (только /info: описание, сайты, соцсети) — иначе 429
            try:
                info = S._get_json(f"{S.GT_PUBLIC}/networks/solana/tokens/{mint}/info", retries=3)
                a = ((info or {}).get("data") or {}).get("attributes") or {}
                raw["geckoterminal"] = {"name": a.get("name"), "symbol": a.get("symbol"), "description": a.get("description") or "",
                                        "websites": a.get("websites") or [], "twitter_handle": a.get("twitter_handle"),
                                        "telegram_handle": a.get("telegram_handle")}
            except Exception as e:
                raw["errors"].append(f"geckoterminal: {e}")
            try:
                mi = S.mint_info(mint)
                mp = S.metaplex_metadata(mint) or (mi or {}).get("token_metadata")
                raw["metaplex"] = mp
                raw["program"] = (mi or {}).get("owner_program")
            except Exception as e:
                raw["errors"].append(f"solana: {e}")
            if raw.get("metaplex"):
                try:
                    raw["offchain"] = S.offchain_json(raw["metaplex"].get("uri", ""))
                except Exception as e:
                    raw["errors"].append(f"offchain: {e}")
            fields = F.text_fields(raw)
            sc = D.scan_fields(fields)
            n += 1
            hit = any(f.severity >= 2 for f in sc.findings)
            hits += hit
            fh.write(json.dumps({"mint": mint, "program": raw.get("program"), "pool": pool.get("id"), "created": (pool.get("attributes") or {}).get("pool_created_at"),
                                 "fields": len(fields), "score": sc.score, "categories": sc.categories,
                                 "findings": [f.__dict__ for f in sc.findings][:8], "errors": raw["errors"]}, ensure_ascii=False) + "\n")
            fh.flush()
            time.sleep(3.5)  # GeckoTerminal: 30 запросов в минуту, у нас 2–3 запроса на токен
        print(f"страница {page}: токенов {n}, с находками {hits}", flush=True)
print(json.dumps({"tokens": n, "with_findings": hits, "file": str(out)}, ensure_ascii=False))
