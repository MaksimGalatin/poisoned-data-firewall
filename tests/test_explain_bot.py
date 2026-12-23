# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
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


def test_webhook_secret_and_reply(monkeypatch):
    import importlib.util, sys
    spec = importlib.util.spec_from_file_location("tgwh", str(Path(__file__).resolve().parents[1] / "api" / "telegram.py"))
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
    assert m.handle_update(b"{}", "x") == 503
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "T"); monkeypatch.setenv("TELEGRAM_WEBHOOK_SECRET", "s")
    assert m.handle_update(b"{}", "bad") == 401
    sent = []
    upd = json.dumps({"message": {"chat": {"id": 3}, "text": "hello"}}).encode()
    assert m.handle_update(upd, "s", send=sent.append) == 200 and json.loads(sent[0])["chat_id"] == 3


def test_seed_from_environment(monkeypatch):
    from pdfw import proof
    monkeypatch.setenv("PDFW_SIGNING_SEED_HEX", "11" * 32)
    assert proof._seed() == bytes.fromhex("11" * 32)


def test_service_routes_offline(monkeypatch):
    import importlib.util, io
    spec = importlib.util.spec_from_file_location("svc", str(Path(__file__).resolve().parents[1] / "api" / "telegram.py"))
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    o = m.openapi()
    assert set(o["paths"]) == {"/api/check", "/api/memo", "/mcp", "/api/status"}
    m._HITS.clear()
    assert all(m.allow("1.1.1.1", 3) for _ in range(3)) and not m.allow("1.1.1.1", 3)
    from pdfw.telegram_bot import answer_for
    assert answer_for("hola", lang="es").startswith("Envíame") and answer_for("x", lang="ru").startswith("Пришлите")
    fake = lambda mint: {"verdict": "BLOCK", "reasons": ["r"], "receipt": {}}
    assert answer_for("DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263", check=fake, lang="zh").startswith("🔴 阻止")


def test_bot_hides_raw_errors():
    from pdfw.telegram_bot import answer_for
    rep = {"verdict": "HOLD", "risk_score": 0, "reasons": ["some sources unavailable: geckoterminal: HTTP 429 for https://x; 'list' object has no attribute 'get'"]}
    a = answer_for("DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263", check=lambda m: rep)
    assert "HTTP 429" not in a and "attribute" not in a and "try again" in a
