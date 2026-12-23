# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Сайт собирается из файлов репозитория: числа совпадают с прогоном атак, в браузер уходит тот же detect.py."""
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
import os
os.environ["PDFW_SITE_OFFLINE"] = "1"   # тесты сборки сайта не ходят в сеть


def test_site_builds_with_real_numbers():
    spec = importlib.util.spec_from_file_location("site_build", ROOT / "site" / "build.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    page = m.build()
    html = page.read_text(encoding="utf-8")
    data = json.loads((page.parent / "data.json").read_text(encoding="utf-8"))
    a = data["attacks"]
    assert a["blocked"] == a["attacks"] >= 26 and a["clean_blocked"] == 0
    assert f"{a['blocked']}/{a['attacks']}" in html
    assert "Data provided by" in html and "On-chain data provided by" in html
    assert (page.parent / "detect.py").read_bytes() == (ROOT / "pdfw" / "detect.py").read_bytes()


def test_site_shows_the_automatic_run(tmp_path):
    """Раздел автоматического обхода (его пишет GitHub Actions) собирается и считает строки файла."""
    spec = importlib.util.spec_from_file_location("site_build2", ROOT / "site" / "build.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    w = tmp_path / "watch.jsonl"
    rows = [{"mint": f"Mint{i:040d}", "program": "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb", "pool": f"solana_P{i}",
             "created": f"2026-12-14T18:3{i}:00Z", "fields": 4, "score": 0, "categories": [], "findings": [],
             "errors": ["geckoterminal: HTTP 429"] if i == 0 else []} for i in range(3)]
    w.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
    html = m.build(w).read_text(encoding="utf-8")
    assert "Latest automatic run" in html and "3 new tokens, 12 text fields" in html
    assert "did not answer: 1" in html
    m.build(tmp_path / "missing.jsonl")  # без файла раздел просто не выводится


def test_site_receipt_is_the_exact_signed_bytes():
    """Браузер проверяет квитанцию по receipt_example.canonical.json — это ровно подписанные байты, и квитанция верна."""
    import hashlib
    from pdfw import proof as P
    spec = importlib.util.spec_from_file_location("site_build3", ROOT / "site" / "build.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    out = m.build().parent
    body = json.loads((out / "receipt_example.json").read_text(encoding="utf-8"))
    raw = (out / "receipt_example.canonical.json").read_bytes()
    sig = json.loads((out / "receipt_example.sig.json").read_text(encoding="utf-8"))
    assert P.verify(body) and raw == P.canonical(body)
    assert hashlib.sha256(raw).hexdigest() == sig["sha256"]


def test_published_public_keys_are_well_formed():
    """В репозитории лежат только публичные ключи сайта (сид — в секрете GitHub Actions)."""
    k = json.loads((ROOT / "keys" / "PUBLIC_KEYS.json").read_text(encoding="utf-8"))
    assert set(k) == {"scheme", "ed25519_public", "pq_alg", "pq_public_b64"}
    assert len(bytes.fromhex(k["ed25519_public"])) == 32
