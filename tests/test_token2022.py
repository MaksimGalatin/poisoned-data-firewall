# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Опасные расширения Token-2022: постоянный делегат и запрет передачи — BLOCK, хук и комиссия — HOLD/BLOCK."""
import json
from pathlib import Path

from pdfw.firewall import evaluate
from pdfw.sources import _risky_extensions

CLEAN = json.loads((Path(__file__).resolve().parents[1] / "attacks" / "attacks.json").read_text(encoding="utf-8"))["clean"][1]["raw"]


def with_ext(rx):
    mi = {**(CLEAN.get("mint_info") or {"is_mint": True}), "risky_extensions": rx}
    return evaluate({**CLEAN, "mint_info": mi, "known": {}})


def test_parsing_of_rpc_extensions():
    rx = _risky_extensions([{"extension": "permanentDelegate", "state": {"delegate": "Dlg111"}},
                            {"extension": "transferHook", "state": {"programId": "Hook111"}},
                            {"extension": "transferFeeConfig", "state": {"newerTransferFee": {"transferFeeBasisPoints": 1500}}},
                            {"extension": "defaultAccountState", "state": {"accountState": "frozen"}},
                            {"extension": "nonTransferable", "state": {}}])
    assert rx == {"permanent_delegate": "Dlg111", "transfer_hook": "Hook111", "transfer_fee_bps": 1500, "default_frozen": True, "non_transferable": True}


def test_permanent_delegate_blocks():
    r = with_ext({"permanent_delegate": "Dlg111"})
    assert r["verdict"] == "BLOCK" and any("permanent delegate" in x for x in r["reasons"])


def test_high_transfer_fee_blocks_small_fee_holds():
    assert with_ext({"transfer_fee_bps": 1500})["verdict"] == "BLOCK"
    assert with_ext({"transfer_fee_bps": 200})["verdict"] in ("HOLD", "BLOCK")


def test_transfer_hook_holds():
    r = with_ext({"transfer_hook": "Hook111"})
    assert r["verdict"] in ("HOLD", "BLOCK") and any("transfer hook" in x for x in r["reasons"])
