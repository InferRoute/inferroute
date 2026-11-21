"""The app's data credits, read from their ONE definition in probant_web/common.js, so the web page, the exported
matter report and the name-check report cannot say different things. The texts are Henry-approved and verbatim as
on anteriora.inferroute.ai/legal; tests/test_patent_data_credit.py pins them."""
from __future__ import annotations

import json
import re
from pathlib import Path

_COMMON = Path(__file__).resolve().parent / "probant_web" / "common.js"


def _constant(name: str) -> str:
    src = _COMMON.read_text(encoding="utf-8")
    m = re.search(r"const " + re.escape(name) + r' = ("(?:[^"\\\\]|\\\\.)*");', src)
    if not m:
        raise RuntimeError(f"{name} is missing from probant_web/common.js")
    return json.loads(m.group(1))


def patent_data_credit() -> str:
    return _constant("PATENT_DATA_CREDIT")


def trademark_data_credit() -> str:
    return _constant("TRADEMARK_DATA_CREDIT")
