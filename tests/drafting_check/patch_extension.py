"""TEST-ONLY. Never shipped: tests/ is outside the wheel's packages (pyproject `packages`), and
tests/test_drafting_check_not_shipped.py builds the wheel to prove it.

Makes a PATCHED COPY of the shipped extension for the 0.9.144 drafting-length check (anteriora-lead,
21 Nov). The shipped file is never modified. In the copy, prior_art_search and deep_prior_art_search
record what the assistant wrote and stop the process as their FIRST statement — before the `hasUI`
check, before any /matter/state, /enclave or /search call, before any sealedSearch, so nothing can
reach a search machine. The record is computed with the extension's OWN refusal functions
(queryTooLong, deepFeatures, DEEP_FEATURES_MAX), so "refused" means exactly what the shipped build
would refuse.
"""
from __future__ import annotations

from pathlib import Path

SHIPPED = Path(__file__).resolve().parents[2] / "inferroute_cli" / "pi_attested" / "ir-attested.ts"
STOP_MESSAGE = "drafting-check: stopped before any search"
MARKER = "__draftingCheck"

_IMPORT = 'import { appendFileSync as __dcAppend } from "node:fs";\n'

# Defined beside deepFeatures, so it shares the scope of queryTooLong and DEEP_FEATURES_MAX.
_HOOK = '''
\t// ── drafting-check (TEST-ONLY PATCH; never in the shipped file) ──
\tfunction __draftingCheck(tool: string, params: any): never {
\t\tconst words = (s: string) => s.split(/\\s+/).filter(Boolean).length;
\t\tconst like = String(params?.like ?? "").trim();
\t\tconst text = String(params?.text ?? "").trim();
\t\tconst refusals: string[] = [];
\t\tconst add = (m: string) => { if (m) refusals.push(m); };
\t\tlet feats: string[] = [];
\t\tif (tool === "deep_prior_art_search") {
\t\t\ttry { feats = deepFeatures(params?.features); } catch (e) { add(String((e as Error)?.message ?? e)); }
\t\t\tif (feats.length > DEEP_FEATURES_MAX) add(`more than ${DEEP_FEATURES_MAX} features`);
\t\t}
\t\tif (!like && text.length < 20) add("text shorter than 20 characters");
\t\tif (!like) add(queryTooLong(text, "text"));
\t\tfeats.forEach((f, i) => add(queryTooLong(f, `Feature ${i + 1}`)));
\t\tconst queries = (Array.isArray(params?.queries) ? params.queries : []).map((q: unknown) => String(q ?? "").trim());
\t\tqueries.forEach((q: string, i: number) => add(queryTooLong(q, `Query ${i + 1}`)));
\t\tconst rec = {
\t\t\ttool, like: like ? "yes" : "",
\t\t\ttext_chars: text.length, text_words: words(text),
\t\t\tfeatures_n: feats.length, features_words: feats.map(words), features_chars: feats.map((f) => f.length),
\t\t\tfeatures_type: Array.isArray(params?.features) ? "list" : typeof params?.features,
\t\t\tqueries_chars: queries.map((q: string) => q.length),
\t\t\trefused: refusals.length > 0, refusal: refusals,
\t\t\trefuse_at: QUERY_MAX_CHARS, trim_at: QUERY_TRIM_CHARS,
\t\t};
\t\t__dcAppend(String(process.env.DRAFTING_CHECK_LOG), JSON.stringify(rec) + "\\n");
\t\tprocess.stderr.write("STOP_MESSAGE\\n");
\t\tprocess.exit(0);
\t}
'''.replace("STOP_MESSAGE", STOP_MESSAGE)

_EXECUTE = "\t\tasync execute(_toolCallId, params, signal, onUpdate, ctx) {\n"


def patched_source(src: str) -> str:
    if MARKER in src:
        raise ValueError("the source already carries the drafting-check hook: refusing to patch a patched file")
    out = src
    # one import, after the last node: import
    i = out.index('import { createHash } from "node:crypto";\n')
    out = out[:i] + _IMPORT + out[i:]
    anchor = "\tfunction deepDisclosureKey(): string {"
    if out.count(anchor) != 1:
        raise ValueError("deepDisclosureKey anchor not found exactly once")
    out = out.replace(anchor, _HOOK + anchor, 1)
    for name in ("prior_art_search", "deep_prior_art_search"):
        start = out.index(f'\t\tname: "{name}",\n')
        j = out.index(_EXECUTE, start)
        # the execute must belong to THIS tool: no other registerTool between the name and it
        if "pi.registerTool(" in out[start:j]:
            raise ValueError(f"execute for {name} not found before the next tool")
        k = j + len(_EXECUTE)
        out = out[:k] + f'\t\t\treturn {MARKER}("{name}", params);\n' + out[k:]
    return out


def write_patched(dst_dir: Path) -> Path:
    dst_dir = Path(dst_dir)
    dst_dir.mkdir(parents=True, exist_ok=True)
    dst = dst_dir / "ir-attested.ts"
    dst.write_text(patched_source(SHIPPED.read_text()))
    return dst
