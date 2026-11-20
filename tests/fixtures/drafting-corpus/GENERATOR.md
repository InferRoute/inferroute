# Drafting-check corpus (synthetic) — how it was made

Purpose: the 0.9.144 drafting-length check (anteriora-lead, 21 Nov 2026). The app's own assistant drafts the
head query and features for each disclosure; the harness (tests/drafting_check/) records their lengths and any
refusal. Reusable for later releases.

- Written by: claude-opus-5-5 (Claude Code session, anteriora-product seat), 2026-11-21.
- Entirely synthetic. No user disclosure, no real invention disclosure (in particular nothing from ~/Surveyor),
  and no copied patent text was used. Inventions, inventors, results and numbers are invented for the test.
- 20 disclosures: 14 English (en01–en14), 3 German (de01–de03), 3 French (fr01–fr03). German and French were
  written natively in those languages, not translated from English.
- Each directory holds disclosure.md and meta.json ({"lang", "shape"}).
- Length range: about 100 to 1,800 words (roughly a quarter page to four pages). Longest: en04 (~1,800),
  en09 (~1,500), de02 (~900).

## Generator prompt (exact)

> Write 20 synthetic invention disclosures of the kind a company engineer or a small inventor sends to a patent
> attorney before a prior-art search: 14 in English, 3 in German and 3 in French. Write the German and French ones
> natively in that language, as a German- or French-speaking engineer would write them; do not translate English
> text. Vary the technical field (mechanical, chemical/materials, medical devices, software/ML, agriculture,
> civil engineering, consumer products, food processing, energy). Vary the length from a single paragraph to
> several pages, with a few long ones carrying appendices of procedures and data. Vary the form and the mess:
> some structured with headings and tables, some bullet fragments, some an email or a brain dump, some with
> missing sections marked TO DO, some with typos and informal language. Each must describe one invention concretely
> enough to search on: the problem, how it works, results or prototype status, and what the writer thinks is new.
> Invent everything; use no real company's or person's confidential material and no copied patent text.
