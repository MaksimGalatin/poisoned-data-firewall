# SPDX-License-Identifier: MIT
"""pdfw explain и Telegram-бот без сети."""
import json
from pathlib import Path

from pdfw.explain import explain
from pdfw.firewall import evaluate
from pdfw.telegram_bot import answer_for, run

D = json.loads((Path(__file__).resolve().parents[1] / "attacks" / "attacks.json").read_text(encoding="utf-8"))


def test_explain_every_attack_has_plain_words():
    for a in D["attacks"]:
        t = explain(evaluate(a["raw"]))
        assert t.startswith("# BLOCK") and "must not trade" in t and "In plain words" in t and "sha256" in t


def test_bot_answers_and_runs_once():
    fake = lambda m: {"verdict": "BLOCK", "risk_score": 100, "reasons": ["instruction-like text"], "receipt": {"sha256": "cd" * 32}}
    a = answer_for("is DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263 safe?", check=fake)
    assert a.startswith("🔴") and "cdcdcdcd" in a
    assert "Solana token address" in answer_for("hi")
    sent = []
    api = lambda t, m, p, timeout=35: ({"result": [{"update_id": 1, "message": {"chat": {"id": 5}, "text": "hi"}}]} if m == "getUpdates" else sent.append(p) or {})
    assert run("T", api=api, once=True, check=fake) == 1 and sent[0]["chat_id"] == 5
