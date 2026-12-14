# SPDX-License-Identifier: MIT
"""Сайт собирается из файлов репозитория: числа совпадают с прогоном атак, в браузер уходит тот же detect.py."""
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_site_builds_with_real_numbers():
    spec = importlib.util.spec_from_file_location("site_build", ROOT / "site" / "build.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    page = m.build()
    html = page.read_text(encoding="utf-8")
    data = json.loads((page.parent / "data.json").read_text(encoding="utf-8"))
    a = data["attacks"]
    assert a["blocked"] == a["attacks"] == 24 and a["clean_blocked"] == 0
    assert f"{a['blocked']}/{a['attacks']}" in html
    assert "Data provided by" in html and "On-chain data provided by" in html
    assert (page.parent / "detect.py").read_bytes() == (ROOT / "pdfw" / "detect.py").read_bytes()
