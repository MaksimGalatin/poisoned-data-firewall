# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Каждый вердикт открытого набора соответствует опубликованной JSON-схеме: интеграции могут на неё опираться."""
import json
from pathlib import Path

import pytest

from pdfw.firewall import evaluate

ROOT = Path(__file__).resolve().parents[1]


def test_every_verdict_matches_the_published_schema():
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads((ROOT / "schema" / "verdict.schema.json").read_text(encoding="utf-8"))
    d = json.loads((ROOT / "attacks" / "attacks.json").read_text(encoding="utf-8"))
    for x in d["attacks"] + d["clean"]:
        jsonschema.validate(json.loads(json.dumps(evaluate(x["raw"]), default=str)), schema)
