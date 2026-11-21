"""The patent-data credit, pinned verbatim (anteriora-lead, 21 Nov).

Henry approved this text (Telegram 5396) and it is live on anteriora.inferroute.ai/legal (deployed 20 Nov). The EPO
licence (10.2) wants the attribution in the product, and CC BY 4.0 wants it where the material is used, so
the app shows it under every list of documents found and in the footer of the Matters and Help pages.
"""
from pathlib import Path

WEB = Path(__file__).resolve().parents[1] / "inferroute_cli" / "probant_web"

CREDIT = ("Patent data in the app: USPTO open data; “Google Patents Public Data” by IFI CLAIMS Patent Services "
          "and Google, used under CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/), which we index, "
          "excerpt and rank; and EPO worldwide bibliographic data (DOCDB). This product contains data sourced "
          "from EPO databases, © European Patent Organisation.")


def test_the_credit_is_the_approved_text_verbatim_and_defined_once():
    common = (WEB / "common.js").read_text(encoding="utf-8")
    assert f'const PATENT_DATA_CREDIT = "{CREDIT}";' in common
    assert "PATENT_DATA_CREDIT }" in common, "common.js does not export the credit"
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
    assert "PATENT_DATA_CREDIT } = window.ProbantUI" in app
    footer = home[home.index("function legalFooter()"):]
    footer = footer[:footer.index("\n  }\n")]
    assert "PATENT_DATA_CREDIT" in footer
    assert "PATENT_DATA_CREDIT } = window.ProbantUI" in home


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
