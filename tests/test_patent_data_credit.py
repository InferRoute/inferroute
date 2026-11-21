"""The patent-data credit, pinned verbatim (anteriora-lead, 21 Nov).

Henry approved this text (Telegram 5396) and it is live on anteriora.inferroute.ai/legal (deployed 20 Nov). The EPO
licence (10.2) wants the attribution in the product, and CC BY 4.0 wants it where the material is used, so
the app shows it under every list of documents found and in the footer of the Matters and Help pages.
"""
import re
from pathlib import Path

WEB = Path(__file__).resolve().parents[1] / "inferroute_cli" / "probant_web"

CREDIT = ("Patent data in the app: USPTO open data; “Google Patents Public Data” by IFI CLAIMS Patent Services "
          "and Google, used under CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/), which we index, "
          "excerpt and rank; and EPO worldwide bibliographic data (DOCDB). This product contains data sourced "
          "from EPO databases, © European Patent Organisation.")


def test_the_credit_is_the_approved_text_verbatim_and_defined_once():
    common = (WEB / "common.js").read_text(encoding="utf-8")
    assert f'const PATENT_DATA_CREDIT = "{CREDIT}";' in common
    assert re.search(r"return \{[^}]*\bPATENT_DATA_CREDIT\b[^}]*\};", common), "common.js does not export the credit"
    for name in ("app.js", "home.js", "index.html", "home.html"):
        assert "IFI CLAIMS" not in (WEB / name).read_text(encoding="utf-8"), f"{name} carries its own copy"


def test_the_credit_is_shown_under_the_documents_found_and_in_the_legal_footer():
    app = (WEB / "app.js").read_text(encoding="utf-8")
    home = (WEB / "home.js").read_text(encoding="utf-8")
    index = (WEB / "index.html").read_text(encoding="utf-8")
    panel = index[index.index('<section id="results-panel"'):]
    panel = panel[:panel.index("</section>")]
    assert 'id="results-credit"' in panel, "no credit line inside the Documents found panel"
    render = app[app.index("function renderResultsPanel()"):]
    render = render[:render.index("\n  }\n")]
    assert '$("results-credit").textContent = PATENT_DATA_CREDIT;' in render
    assert re.search(r"const \{[^}]*\bPATENT_DATA_CREDIT\b[^}]*\} = window.ProbantUI", app)
    footer = home[home.index("function legalFooter()"):]
    footer = footer[:footer.index("\n  }\n")]
    assert "PATENT_DATA_CREDIT" in footer
    assert re.search(r"const \{[^}]*\bPATENT_DATA_CREDIT\b[^}]*\} = window.ProbantUI", home)


def test_the_exported_report_carries_the_same_credit_from_the_same_definition():
    """The exported report goes to third parties with titles and excerpts, which is where CC BY applies. It
    reads the credit from common.js, so there is one definition, and it is placed in the matter export."""
    import inspect
    from inferroute_cli import probant_export as X
    assert X.patent_data_credit() == CREDIT
    src = inspect.getsource(X)
    assert 'A(f"<p class=note id=patent-data-credit>{_e(patent_data_credit())}</p>")' in src
    body = src[src.index("def build_bundle("):src.index("def build_name_bundle(")]
    assert "patent_data_credit()" in body, "the credit is not in the matter export"
    assert "IFI CLAIMS" not in src, "probant_export carries its own copy of the credit"


TM_CREDIT = "Trademark data in the app: USPTO and INPI open data."


def test_the_trademark_credit_is_the_legal_line_verbatim_and_defined_once():
    common = (WEB / "common.js").read_text(encoding="utf-8")
    assert f'const TRADEMARK_DATA_CREDIT = "{TM_CREDIT}";' in common
    assert re.search(r"return \{[^}]*\bTRADEMARK_DATA_CREDIT\b[^}]*\};", common)
    from inferroute_cli import data_credits
    assert data_credits.trademark_data_credit() == TM_CREDIT
    assert data_credits.patent_data_credit() == CREDIT
    home = (WEB / "home.js").read_text(encoding="utf-8")
    footer = home[home.index("function legalFooter()"):]
    footer = footer[:footer.index("\n  }\n")]
    assert "TRADEMARK_DATA_CREDIT" in footer and "PATENT_DATA_CREDIT" in footer



def test_the_reader_decodes_escaped_characters(tmp_path, monkeypatch):
    """privacy, 21 Nov: the reader must take a JS string with escapes (\\" and \\u…), not only plain text."""
    from inferroute_cli import data_credits
    f = tmp_path / "common.js"
    f.write_text('  const PATENT_DATA_CREDIT = "a \\"quoted\\" \\u00a9 b";\n', encoding="utf-8")
    monkeypatch.setattr(data_credits, "_COMMON", f)
    assert data_credits.patent_data_credit() == 'a "quoted" © b'
