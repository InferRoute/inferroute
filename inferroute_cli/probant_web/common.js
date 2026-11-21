// Shared by the Anteriora pages (the live session page and the home page). Builds TEXT NODES only: nothing
// received is parsed as markup, made a link, or used as a resource address. tests/test_probant_web.py and
// tests/test_probant_home.py grep this file for the constructs that would break that rule.
"use strict";

window.ProbantUI = (() => {
  // ── DOM helpers: text only ──
  function el(tag, cls, ...children) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    for (const c of children) {
      if (c === null || c === undefined || c === false) continue;
      n.append(typeof c === "string" || typeof c === "number" ? document.createTextNode(String(c)) : c);
    }
    return n;
  }
  function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); }

  // A small formatter for the assistant's markdown: headings, lists, tables, code, **bold**, *italic*,
  // `code`. Links are shown as their text and address in plain type; images are not shown.
  function inline(text) {
    const frag = document.createDocumentFragment();
    const re = /(\*\*[^*\n]+\*\*|`[^`\n]+`|\*[^*\s][^*\n]*\*|\[[^\]\n]+\]\([^)\n]+\))/g;
    let last = 0, m;
    while ((m = re.exec(text)) !== null) {
      if (m.index > last) frag.append(document.createTextNode(text.slice(last, m.index)));
      const t = m[0];
      if (t.startsWith("**")) frag.append(el("strong", "", t.slice(2, -2)));
      else if (t.startsWith("`")) frag.append(el("code", "", t.slice(1, -1)));
      else if (t.startsWith("[")) {
        const mm = /^\[([^\]]+)\]\(([^)]+)\)$/.exec(t);
        frag.append(document.createTextNode(mm ? `${mm[1]} (${mm[2]})` : t));
      } else frag.append(el("em", "", t.slice(1, -1)));
      last = m.index + t.length;
    }
    if (last < text.length) frag.append(document.createTextNode(text.slice(last)));
    return frag;
  }

  function markdown(src) {
    const out = document.createDocumentFragment();
    const lines = String(src || "").replace(/\r/g, "").split("\n");
    let i = 0;
    const isTable = (l) => /^\s*\|.*\|\s*$/.test(l);
    while (i < lines.length) {
      const line = lines[i];
      if (/^\s*```/.test(line)) {
        const buf = [];
        i++;
        while (i < lines.length && !/^\s*```/.test(lines[i])) buf.push(lines[i++]);
        i++;
        out.append(el("pre", "", el("code", "", buf.join("\n"))));
        continue;
      }
      if (!line.trim()) { i++; continue; }
      if (/^\s*(-{3,}|\*{3,}|_{3,})\s*$/.test(line)) { out.append(el("hr", "")); i++; continue; }
      const h = /^\s*#{1,6}\s+(.*)$/.exec(line);
      if (h) { out.append(el("h4", "", inline(h[1]))); i++; continue; }
      if (/^\s*!\[/.test(line)) { i++; continue; }
      // A quoted passage ("> …"), as a draft matter carries its supporting passage: shown as a quote, not as a line
      // that starts with ">" (21 Oct audit, the review-draft preview).
      if (/^\s*>/.test(line)) {
        const quote = [];
        while (i < lines.length && /^\s*>/.test(lines[i])) quote.push(lines[i++].replace(/^\s*>\s?/, ""));
        out.append(el("blockquote", "", inline(quote.join(" ").trim())));
        continue;
      }
      if (isTable(line)) {
        const table = el("table", "");
        let header = true;
        while (i < lines.length && isTable(lines[i])) {
          const row = lines[i++];
          if (/^[\s|:-]+$/.test(row) && row.includes("-")) { header = false; continue; }   // | --- | :--: |
          const cells = row.trim().replace(/^\|/, "").replace(/\|$/, "").split("|");
          const tr = el("tr", "");
          for (const c of cells) tr.append(el(header ? "th" : "td", "", inline(c.trim())));
          table.append(tr);
          header = false;
        }
        out.append(table);
        continue;
      }
      const ul = /^\s*[-*•]\s+(.*)$/, ol = /^\s*\d+[.)]\s+(.*)$/;
      if (ul.test(line) || ol.test(line)) {
        const ordered = ol.test(line) && !ul.test(line);
        const list = el(ordered ? "ol" : "ul", "");
        // Keep the model's own numbering: items separated by a paragraph are still 1, 2, 3, not 1, 1, 1.
        if (ordered) list.start = Number(/^\s*(\d+)/.exec(line)[1]) || 1;
        const re = ordered ? ol : ul;
        while (i < lines.length && re.test(lines[i])) list.append(el("li", "", inline(re.exec(lines[i++])[1])));
        out.append(list);
        continue;
      }
      const para = [];
      while (i < lines.length && lines[i].trim() && !/^\s*(#{1,6}\s|```|[-*•]\s|\d+[.)]\s|\||>|-{3,}\s*$)/.test(lines[i])) para.push(lines[i++].trim());
      if (!para.length) { para.push(lines[i++].trim()); }
      out.append(el("p", "", inline(para.join(" "))));
    }
    return out;
  }

  // ── an exported record's check, in the words a professional needs ──
  // Shared by the home page and the session page so the two can never say different things about the same
  // record. The verdict is the verifier's own exit code (probant_check.py); these are only its words. Every
  // failure says what it costs the person holding the record and what to do.
  const CHECK_PILL = { passed: "✓ Checked out", failed: "✗ Did not check out", refused: "○ Could not run",
    test: "◐ Test run", unauthenticated: "◐ Reference unauthenticated", nothing: "○ Nothing to check yet",
    unchanged: "○ Files unchanged", limited: "○ Passed, with limits" };
  // `compact` (the session panel, which must leave the marks in view): each question is one line, and its
  // answer opens on click — except a question that did NOT pass, which opens by itself.
  function renderCheck(box, r, compact) {
    clear(box);
    box.append(el("div", `check-verdict ${r.verdict}`, CHECK_PILL[r.verdict] || r.verdict));
    box.append(el("div", "check-headline", r.headline));
    if (!compact || r.verdict !== "passed") box.append(el("p", "", r.explainer || ""));
    if (r.note) box.append(el("p", "warn-text", r.note));
    for (const g of r.groups || []) {
      const item = el(compact ? "details" : "div", `check-group ${g.status}${compact ? " compact" : ""}`);
      if (compact && g.status !== "pass" && g.status !== "info") item.open = true;
      item.append(el(compact ? "summary" : "div", "check-q", g.question));
      item.append(el("p", "", g.answer || ""));
      if (g.todo) item.append(el("p", "check-todo", el("b", "", "What to do: "), g.todo));
      if (g.not_checked) item.append(el("p", "sub", `Not checked — ${g.not_checked.join("; ")}`));
      const detail = el("div", "check-rows");
      detail.hidden = true;
      for (const row of g.rows || []) {
        detail.append(el("div", `check-row r-${row.status.toLowerCase()}`,
          el("span", "check-status", row.status), el("span", "check-name", row.name),
          el("span", "sub", row.detail)));
      }
      const toggle = el("button", "link small", "Show the technical lines");
      toggle.type = "button";
      toggle.addEventListener("click", () => {
        detail.hidden = !detail.hidden;
        toggle.textContent = detail.hidden ? "Show the technical lines" : "Hide the technical lines";
      });
      item.append(toggle, detail);
      box.append(item);
    }
    box.append(el("p", "sub", `${r.checks} checks ran. ${r.repeat || "Anyone can repeat this without InferRoute's software: run verify_record.py inside the record's folder."}`));
  }

  // ── Anteriora units: the words both pages use (one place, so the home page, the matter page and the session page
  // never say different things). The rules are the account service's (site-product lib/anteriora/units.ts and
  // relay.ts): one unit per matter, covering its sessions for 30 days; one search per reading, for 6 hours; a search
  // unit covers up to 25 patent searches for a matter (the pricing page's promise; the enforced cap is at least that); a session that fails before it starts work
  // gives its unit back, up to 3 times in 30 days; bought units do not expire. A DISPLAY: what a session may use is
  // decided by the account service and the relay, never by these words.
  const UNIT_NAMES = { search: ["search", "searches"], name_check: ["name check", "name checks"] };
  const unitCount = (n, unit) => `${n} ${UNIT_NAMES[unit][Number(n) === 1 ? 0 : 1]}`;
  const unitDay = (iso) => {
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? "" : d.toLocaleDateString("en-GB", { day: "numeric", month: "short" });
  };
  const unitTime = (iso) => {
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? "" : d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
  };
  // How much of a unit in use is left, in words, never a number (as the account page says it).
  const unitLeftWords = (left) => (left === null || left === undefined) ? "" : left <= 0 ? "used up" : left < 0.2 ? "nearly used up" : "";

  function unitsSummary(u) {
    const n = (b) => Number((b || {}).left) || 0;
    const parts = [`${unitCount(n(u.search), "search")} · ${unitCount(n(u.name_check), "name_check")}`];
    const plan = [];
    if (u.search && u.search.plan_left != null) plan.push(unitCount(Number(u.search.plan_left) || 0, "search"));
    if (u.name_check && u.name_check.plan_left != null) plan.push(unitCount(Number(u.name_check.plan_left) || 0, "name_check"));
    if (plan.length) parts.push(`plan: ${plan.join(", ")} left this period`);
    return parts.join(" · ");
  }

  // The units in the top bar (Henry, 17 Nov: the line under the bar looked tacked on). One button: the counts in bold,
  // a few muted words after them (what is in use, or this session's unit), and it opens the dialog that says the rest.
  // A plan's units this period count as left here, as they do when a session starts; the dialog splits them out.
  // `only`: the one kind of unit a session page uses. Fills `btn` (an existing button) and returns it.
  function fillUnitsChip(btn, u, sub, only) {
    const n = (k) => (Number((u[k] || {}).left) || 0) + (Number((u[k] || {}).plan_left) || 0);
    const kinds = only ? [only] : ["search", "name_check"];
    clear(btn);
    const empty = kinds.every((k) => n(k) <= 0);
    btn.classList.toggle("units-chip-empty", empty);
    if (empty) btn.append(el("b", "", only ? `No ${UNIT_NAMES[only][1]} left` : "No units left"));
    // "left" once, after the last count: "29 searches left" can't be read as this session's searches (17 Nov).
    else kinds.forEach((k, i) => btn.append(i ? el("span", "units-sep", " · ") : "", el("b", "", String(n(k))),
      ` ${UNIT_NAMES[k][n(k) === 1 ? 0 : 1]}${i === kinds.length - 1 ? " left" : ""}`));
    if (sub) btn.append(el("span", "units-sub", ` · ${sub}`));
    btn.title = "Your units: what is left, what is in use, and what a unit gives you";
    btn.setAttribute("aria-label", `Units: ${btn.textContent}. Open for details.`);
    return btn;
  }

  // One line on what a matter's (or a reading's) unit is doing. `short`: the matter card's few words.
  function unitStateText(info, short) {
    if (!info) return "";
    const one = unitCount(1, info.unit);
    const reading = info.kind === "reading";
    const left = unitLeftWords(info.left);
    if (info.state === "none") return short ? `next session uses ${one}` : `The next session on this matter uses ${one}.`;
    if (info.state === "used_up") return short ? `unit used up · next session uses ${one}`
      : `This matter's unit is used up. The next session uses ${one}.`;
    if (info.state === "pending") {
      return short ? `${one} in use since ${unitDay(info.taken_at)}`
        : `${reading ? "This reading" : "This matter's first session"} took ${one} on ${unitDay(info.taken_at)} at ${unitTime(info.taken_at)}. `
          + `If ${reading ? "it" : "that session"} fails before it starts work, the unit is given back.`;
    }
    const until = reading ? `${unitTime(info.covers_until)}` : unitDay(info.covers_until);
    if (short) return left ? `unit ${left}` : `covered until ${until}`;
    return `${reading ? "This reading" : "This matter"} is covered by ${one} taken on ${unitDay(info.taken_at)}: `
      + `${reading ? "it runs" : "its sessions run"} without another unit until ${until}${left ? `. The unit is ${left}` : ""}.`;
  }

  // What the account has: left, then in use. The top of the units dialog.
  function unitsState(u, matterName) {
    const out = [];
    out.push(el("h3", "", "Left on this account"));
    out.push(el("p", "", unitsSummary(u)));
    out.push(el("h3", "", "In use now"));
    const open = u.open || [];
    if (!open.length) out.push(el("p", "sub", "No unit is in use right now."));
    else {
      out.push(el("ul", "", ...open.map((o) => {
        const what = o.matter ? (matterName ? matterName(o.matter) : o.matter)
          : o.kind === "reading" ? "A document or repository reading" : "A matter not found in this copy of Anteriora";
        const left = unitLeftWords(o.left);
        const when = left ? left : o.kind === "reading" ? `covered until ${unitTime(o.covers_until)}` : `covered until ${unitDay(o.covers_until)}`;
        return el("li", "", el("b", "", what), ` · ${unitCount(1, o.unit)} · ${when}`);
      })));
    }
    return out;
  }

  // What a unit gives, and what is in use now: the body of the "What units give you" dialog.
  function unitsExplained(u, matterName) {
    const out = [];
    if (u && u.billing === "units") out.push(...unitsState(u, matterName));
    out.push(el("h3", "", "What a unit gives you"));
    out.push(el("ul", "",
      // The count is the pricing page's promise (lead, 16 Nov): the enforced cap is at least that; a reading's has no count.
      el("li", "", el("b", "", "1 search"), ": one invention matter, with every session on it for 30 days and up to 25 patent searches. "
        + "Or one reading of a document or repository, within 6 hours."),
      el("li", "", el("b", "", "1 name check"), ": one name-check matter, with every session on it for 30 days."),
      el("li", "", "The first session on a matter takes its unit. Later sessions on it take nothing until the date shown under In use now."),
      // Not "Anteriora says so before": the app says it as the next session starts, after the unit is taken (lead, 16 Nov).
      el("li", "", "Each unit also has a limit on how much work it covers. If a matter reaches it, the next session takes another unit."),
      el("li", "", "A session that fails before it starts work gives its unit back, up to 3 times in 30 days."),
      el("li", "", u && u.plan ? "Units you buy do not expire. A plan's units start again each period and do not carry over."
        : "Units you buy do not expire.")));
    return out;
  }

  // "1 search in use", "2 name checks in use", or "3 in use" when both kinds are (lead, 16 Nov: it needs a noun).
  function inUseText(open) {
    const list = open || [];
    if (!list.length) return "";
    const kinds = new Set(list.map((o) => o.unit));
    return kinds.size === 1 ? `${unitCount(list.length, list[0].unit)} in use` : `${list.length} in use`;
  }

  // The patent-data credit, verbatim as Henry approved it (Telegram 5396) and as live on anteriora.inferroute.ai/legal
  // (20 Nov). EPO licence 10.2 wants it in the product; CC BY 4.0 wants it where the material is used. Shown
  // under every list of documents found and in the footer of the Matters and Help pages. Change it only with
  // /legal, and only on Henry's word: tests/test_patent_data_credit.py pins it.
  const PATENT_DATA_CREDIT = "Patent data in the app: USPTO open data; “Google Patents Public Data” by IFI CLAIMS Patent Services and Google, used under CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/), which we index, excerpt and rank; and EPO worldwide bibliographic data (DOCDB). This product contains data sourced from EPO databases, © European Patent Organisation.";

  // The trademark-data credit, verbatim as live on anteriora.inferroute.ai/legal (lead, 21 Nov). The default
  // register data is USPTO plus INPI's open-data copy (which also carries the EU and international marks);
  // opt-in registers (AU, IT) add their own licence line wherever they were searched. Shown in the name-check
  // report's data credits and the Matters/Help footer. Pinned by tests/test_patent_data_credit.py.
  const TRADEMARK_DATA_CREDIT = "Trademark data in the app: USPTO and INPI open data.";

  return { el, clear, inline, markdown, renderCheck, unitsSummary, unitStateText, unitsExplained, unitCount, inUseText, fillUnitsChip, PATENT_DATA_CREDIT, TRADEMARK_DATA_CREDIT };
})();
