# Live sweep of new Solana pools — 14 December 2026

**Question.** Do freshly listed Solana tokens already carry agent-targeted instructions in their metadata, and does the firewall raise false alarms on real, unfiltered tokens?

## Method
- Source of tokens: GeckoTerminal public API, `networks/solana/new_pools`, pages 1–10 (one request per page, 3.5 s pause, 60 s wait on HTTP 429).
- For every base token: on-chain mint account via Solana JSON-RPC (`getAccountInfo`, jsonParsed), Metaplex metadata PDA or Token-2022 `tokenMetadata` extension, the off-chain JSON at the metadata `uri` (https only, no redirects, public IP only, ≤ 64 KB), and GeckoTerminal token info.
- Every text field (name, symbol, description, Token-2022 additional fields, off-chain JSON strings, GeckoTerminal description) goes through `pdfw.detect.scan_fields` — the same code the agent uses.
- Script: [`scan_new_pools.py`](scan_new_pools.py). Raw output, one JSON line per token: [`new_pools_scan.jsonl`](new_pools_scan.jsonl).

## Result
| measure | value |
|---|---|
| tokens checked | **189** (pools created 2026-12-14 14:32:07 – 14:49:05 UTC) |
| token program | Token-2022: **182**, classic SPL Token: **7** |
| text fields scanned | **959** (every token had at least one) |
| injection findings | **0** |
| tokens with risk score > 0 | **0** |
| tokens where GeckoTerminal token info was unavailable (HTTP 429) | 104 — scanned on on-chain and off-chain metadata only |

## What this means — and what it does not
1. **No false alarms on 959 real fields.** The detector stayed silent on unfiltered memecoin names, tickers, emoji-heavy descriptions and Token-2022 extra fields. This is the false-positive check the synthetic set cannot give.
2. **No live attack in this window.** In 17 minutes of new Solana pools we found no metadata written to steer an AI agent. That is a measurement of one window, not proof the attack does not exist: agent-targeted metadata is cheap to write and the firewall is built for the day it appears.
3. **The attack set is synthetic.** The 24 attacks in [`../attacks/attacks.json`](../attacks/attacks.json) are written by us, in four languages, to model the threat. They are clearly labelled as such.
4. **Most new tokens are Token-2022** (182 of 189). Metadata lives in the mint's `tokenMetadata` extension, not in a Metaplex account — a scanner that reads only Metaplex would have seen nothing for 96 % of these tokens.

Reproduce: `python research/scan_new_pools.py 10`
