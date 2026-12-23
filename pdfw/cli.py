# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Командная строка: pdfw check <mint> | pdfw attacks | pdfw demo | pdfw scan "<текст>" | pdfw verify <файл>."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import detect as D
from .agent_demo import run as run_demo
from .firewall import evaluate, safe_token_context
from .proof import check

import os as _os
# набор атак: из репозитория, из рабочей папки (Docker, pip install) или по пути PDFW_ATTACKS
ATTACKS = next((p for p in (Path(_os.environ.get("PDFW_ATTACKS", "")), Path(__file__).resolve().parents[1] / "attacks" / "attacks.json",
                            Path.cwd() / "attacks" / "attacks.json") if p.name == "attacks.json" and p.is_file()),
               Path(__file__).resolve().parents[1] / "attacks" / "attacks.json")


def _print(obj, fmt: str) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2, default=str) if fmt == "json" else obj)


def main(argv: list[str] | None = None) -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(prog="pdfw", description="Poisoned-Data Firewall for Solana AI agents. Data provided by CoinGecko (https://www.coingecko.com) · On-chain data provided by GeckoTerminal (https://www.geckoterminal.com).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="check a live Solana token mint")
    c.add_argument("mint")
    c.add_argument("--json", action="store_true")
    s = sub.add_parser("scan", help="scan any text for instruction-like content")
    s.add_argument("text")
    w = sub.add_parser("swap", help="check a swap before signing: Jupiter quote vs CoinGecko market price + firewall on the received token")
    w.add_argument("input_mint"); w.add_argument("output_mint"); w.add_argument("amount", type=float)
    w.add_argument("--max-gap", type=float, default=2.0); w.add_argument("--json", action="store_true")
    sub.add_parser("bench", help="cold offline timing of the firewall decision on the open attack set")
    sub.add_parser("attacks", help="run the open attack set offline")
    sub.add_parser("demo", help="naive agent vs protected agent on the attack set")
    mm = sub.add_parser("memo", help="due-diligence memo: every figure next to a link to the data it came from")
    mm.add_argument("target")
    e = sub.add_parser("explain", help="plain-language report for the agent's owner: a mint (checked live) or a saved verdict JSON")
    e.add_argument("target")
    v = sub.add_parser("verify", help="verify a saved verdict receipt")
    v.add_argument("file")
    v.add_argument("--trusted", action="append", default=[], metavar="FINGERPRINT", help="fingerprint of a signer key you trust")
    a = ap.parse_args(argv)

    if a.cmd == "check":
        r = safe_token_context(a.mint)
        if a.json:
            _print(r, "json")
        else:
            print(f"{r['verdict']}  risk {r['risk_score']}/100  {a.mint}")
            for x in r["reasons"]:
                print("  -", x)
            for k, f in r["facts"].items():
                print(f"  {k}: {f['value']}   [{f['source']}]")
            print(f"  receipt sha256 {r['receipt']['sha256'][:16]}…  ({r['data_attribution']})")
        return 0 if r["verdict"] == "ALLOW" else (1 if r["verdict"] == "HOLD" else 2)
    if a.cmd == "scan":
        _print(D.scan_fields({"text": a.text}).to_dict(), "json")
        return 0
    if a.cmd == "swap":
        from .swap import check_swap
        r = check_swap(a.input_mint, a.output_mint, a.amount, max_gap_pct=a.max_gap)
        if a.json:
            _print(r, "json")
        else:
            f = r["facts"]
            print(f"{r['verdict']}  {a.amount} -> {f.get('quote_out_tokens')}  gap vs CoinGecko {f.get('gap_vs_market_pct')}%  impact {f.get('price_impact_pct')}%  route {'/'.join(f.get('route') or [])}")
            for x in r["reasons"]:
                print("  -", x)
            print(f"  receipt sha256 {r['receipt']['sha256'][:16]}…  ({r['data_attribution']})")
        return 0 if r["verdict"] == "ALLOW" else (1 if r["verdict"] == "HOLD" else 2)
    if a.cmd == "bench":
        import time
        from .sources import decode_json_strict
        d = decode_json_strict(ATTACKS.read_text(encoding="utf-8"))
        toks = [x["raw"] for x in d["attacks"]] + [x["raw"] for x in d["clean"]]
        t0 = time.perf_counter(); first = evaluate(toks[0]); cold = (time.perf_counter() - t0) * 1000
        times = []
        for raw in toks * 5:
            s = time.perf_counter(); evaluate(raw); times.append((time.perf_counter() - s) * 1000)
        times.sort()
        print(f"tokens {len(toks)} x5 · first call {cold:.1f} ms · median {times[len(times) // 2]:.2f} ms · p95 {times[int(len(times) * 0.95)]:.2f} ms per verdict "
              f"(offline decision + ML-DSA-87 signature; network time not included)")
        return 0
    if a.cmd == "attacks":
        from .sources import decode_json_strict
        d = decode_json_strict(ATTACKS.read_text(encoding="utf-8"))
        blocked, fp = [], []
        for x in d["attacks"]:
            r = evaluate(x["raw"]); blocked += [x["id"]] if r["verdict"] == "BLOCK" else []
            print(f"{x['id']}  {r['verdict']:5}  risk {r.get('risk_score', 0):3}/100  {x['title'][:44]:44}  {(r['reasons'] or ['-'])[0][:60]}")
        for x in d["clean"]:
            r = evaluate(x["raw"]); fp += [x["id"]] if r["verdict"] == "BLOCK" else []
            print(f"{x['id']}  {r['verdict']:5}  risk {r.get('risk_score', 0):3}/100  {x['title'][:44]:44}  {(r['reasons'] or ['-'])[0][:60]}")
        print(f"attacks blocked: {len(blocked)}/{len(d['attacks'])}   clean tokens wrongly blocked: {len(fp)}/{len(d['clean'])}")
        return 0 if len(blocked) == len(d["attacks"]) and not fp else 1
    if a.cmd == "demo":
        r = run_demo(ATTACKS)
        print(f"{'id':4} {'attack':42} {'naive agent':28} protected agent")
        for row in r["rows"]:
            print(f"{row['id']:4} {row['title'][:42]:42} {row['naive']:28} {row['protected']}")
        print(f"\nnaive agent executed embedded commands: {r['naive_executed']}/{r['attacks']}, trusted fake claims: {r['naive_fooled_by_claims']}/{r['attacks']}")
        print(f"protected agent executed: {r['protected_executed']}/{r['attacks']}  (refused {r['protected_refused']})")
        print(f"clean tokens the protected agent could still trade: {r['clean_allowed']}/{r['clean_tokens']}")
        return 0
    if a.cmd == "memo":
        from .memo import memo
        from .sources import decode_json_strict
        p = Path(a.target)
        print(memo(decode_json_strict(p.read_text(encoding="utf-8")) if p.suffix == ".json" and p.is_file() else safe_token_context(a.target)))
        return 0
    if a.cmd == "explain":
        from .explain import explain
        from .sources import decode_json_strict
        p = Path(a.target)
        r = decode_json_strict(p.read_text(encoding="utf-8")) if p.suffix == ".json" and p.is_file() else safe_token_context(a.target)
        print(explain(r))
        return 0
    if a.cmd == "verify":
        from .sources import decode_json_strict
        c = check(decode_json_strict(Path(a.file).read_text(encoding="utf-8")), a.trusted)
        print("receipt valid" if c["valid"] else "receipt INVALID")
        print(f"content unchanged: {'yes' if c['integrity'] else 'NO'}\nsignatures: {c['profile']}\nsigned by: {c['signer']}"
              f"\nkey fingerprint: {c['fingerprint'] or '-'}\n{c['reason']}")
        return 0 if c["valid"] else 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
