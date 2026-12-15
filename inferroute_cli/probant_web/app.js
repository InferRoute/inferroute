// Anteriora, local browser page. Served by the session's own bridge on 127.0.0.1; talks only to it.
//
// One rule governs this file: it builds TEXT NODES. Nothing received — the assistant's words, a patent
// title, a dialog — is ever parsed as markup, turned into a link, or used as a resource address. The agent
// has no network; this page runs in a browser that does, so it must never become the agent's way out.
// tests/test_probant_web.py greps this file for the constructs that would break that rule.
"use strict";
// "Personal/cooling" shows as "cooling": there is no client for the user to choose (1 Nov 2026). A matter filed
// under another client before then keeps it, as "Acme · cooling".
function matterName(id) {
  const [c, ...m] = String(id || "").split("/");
  if (!m.length) return c;
  return c === "Personal" ? m.join("/") : `${c} · ${m.join("/")}`;
}

(() => {
  const KEY_STORE = "probant-session-key";
  const $ = (id) => document.getElementById(id);
  let auditResultsTarget = null, auditResultsSnapshot = "", auditResultsBusy = false, auditResultsPack = null, auditResultsDisconnected = false;

  // ── the session key: from the URL fragment (never sent to a server), then out of the address bar ──
  let key = "";
  const frag = new URLSearchParams(location.hash.slice(1));
  if (frag.get("k")) {
    key = frag.get("k");
    try { sessionStorage.setItem(KEY_STORE, key); } catch (_) { /* private mode: keep it in memory */ }
    history.replaceState(null, "", location.pathname);
  } else {
    try { key = sessionStorage.getItem(KEY_STORE) || ""; } catch (_) { key = ""; }
  }

  const { el, clear, markdown, renderCheck, unitStateText, unitsExplained, fillUnitsChip, PATENT_DATA_CREDIT } = window.ProbantUI;
  // ── the Asian list ──
  // On an index carrying the Asian layer, a search also returns its OWN list of CN/JP/KR/TW patent families with no
  // US/EP/WO member, ranked by dense similarity alone (not citation-expanded, not reranked). It is shown BELOW the
  // ranking, as its own section, and never interleaved with it: no rank numbers from the ranking, no marks, no
  // "also in", and nothing here enters the results panel or the document counts. On an older index the search
  // carries no `asia` and nothing here is drawn, so the page says nothing about Asia at all. Same sentences as
  // ir-attested.ts and probant_export.py (tests/test_asia_list.py). Text nodes only, like everything else here.
  const ASIA_HEADING = "Separate list: CN, JP, KR and TW patent families";
  const ASIA_SEPARATE = "A separate list, not part of the ranking above, and never merged into it.";
  const ASIA_SEPARATE_NO_MAIN = "A separate list; no US, EP or WO ranking ran in this search.";
  const ASIA_CLASS = "It holds patent families from CN, JP, KR and TW that have no US, EP or WO member, matched on their English title + abstract (some have a title only).";
  // A fact about index asia-2611 only (sealed-research's measurement): shown only when the answering index's identifier
  // names it, and omitted under any other.
  const ASIA_DATES = "Families are dated by their earliest CN/JP/KR/TW publication; the list is dense to August 2026, and September and October 2026 are almost absent (about 3% and under 2% of a normal month), as of index 2611.";
  const ASIA_DATES_INDEX = "asia-2611";
  const ASIA_NO_MARKS = "These rows cannot be marked or opened.";
  const ASIA_RANK = "Ranked by dense similarity alone: not citation-expanded and not reranked.";
  const ASIA_NOT_REQUESTED = "CN, JP, KR and TW families were not requested in this search, so this list was not searched.";
  const ASIA_UNLABELLED = "A separate list came back without the labels this page needs to describe it, so it is not shown.";
  const asiaListOf = (xs) => xs.length > 1 ? `${xs.slice(0, -1).join(", ")} and ${xs[xs.length - 1]}` : (xs[0] || "");
  const asiaCodes = (v) => (Array.isArray(v) ? v : []).map(String).filter((o) => /^[A-Z]{2}$/.test(o));
  const asiaSearched = (offices) => `Searched for this list: ${asiaListOf(offices)}.`;
  const asiaEmpty = (offices) =>
    `This list is empty for this search: ${asiaListOf(offices)} ${offices.length === 1 ? "was" : "were"} searched and no family came back. That is not evidence that none exists.`;
  const officesUnindexedLine = (offices) =>
    `Not in this index: ${asiaListOf(offices)}. Nothing from ${offices.length === 1 ? "this office" : "these offices"} was searched.`;
  const mainNotRunLine = (asked, asiaRan) =>
    `No US, EP or WO ranking ran: this search asked only for ${asiaListOf(asked)}.${asiaRan ? " Its results are in the separate list below." : ""}`;
  // A family row stands for its CN/JP/KR/TW publications; say how many (the members are in the tooltip, capped by the
  // engine, with the true count beside them). The engine counts those four offices' members only, so the words do too.
  function familyOf(doc) {
    const f = Array.isArray(doc && doc.family) ? doc.family.map(String) : [];
    const total = typeof (doc && doc.familyTotal) === "number" ? doc.familyTotal : f.length;
    if (total < 2) return null;
    const n = el("span", "year", `${total} CN/JP/KR/TW publications in this family`);
    n.title = f.join(", ") + (total > f.length ? ` and ${total - f.length} more` : "");
    return n;
  }
  // The note under a ranking that did not run (only non-US/EP/WO offices were asked for): 0 there is not "nothing".
  function mainNotRunNote(d) {
    const asked = asiaCodes(d && d.mainNotRun);
    if (!asked.length) return null;
    const ran = Boolean(d.asia && asiaCodes(d.asia.offices).length)
      || (Array.isArray(d.side) ? d.side : []).some((s) => s && sideWordsOf(s.name) && asiaCodes(s.offices).length);
    return el("div", "card-note", mainNotRunLine(asked, ran));
  }
  // Its bar is relative to THIS list only: the two lists are ranked by different scores and are never compared.
  function asiaBar(score, lo, hi) {
    const bar = relBar(score, lo, hi);
    if (bar.children && bar.children.length) {
      bar.title = "how strongly this matched, relative to the others in this separate list only";
      bar.setAttribute("aria-label", bar.title);
    }
    return bar;
  }
  // The section itself, or null when the search carried nothing about it (an older index).
  function asiaSection(d) {
    const unindexed = asiaCodes(d && d.officesUnindexed);
    if (!d || (!d.asia && !d.asiaUnlabelled && !unindexed.length)) return null;
    const sec = el("section", "asia-list");
    if (d.asiaUnlabelled) sec.append(el("div", "card-note warn", ASIA_UNLABELLED));
    if (d.asia) {
      const offices = asiaCodes(d.asia.offices);
      const docs = Array.isArray(d.asia.docs) ? d.asia.docs : [];
      sec.append(el("h4", "asia-head", ASIA_HEADING));
      if (!offices.length) {
        sec.append(el("div", "card-note", ASIA_NOT_REQUESTED));
      } else if (!docs.length) {
        sec.append(el("div", "card-note", asiaEmpty(offices)));
      } else {
        const separate = asiaCodes(d.mainNotRun).length ? ASIA_SEPARATE_NO_MAIN : ASIA_SEPARATE;
        const dated = String(d.index || "").includes(ASIA_DATES_INDEX) ? ` ${ASIA_DATES}` : "";
        sec.append(el("div", "card-note", `${separate} ${ASIA_CLASS}${dated} ${ASIA_RANK} ${asiaSearched(offices)}`));
        const list = el("ol", "docs");
        const [lo, hi] = scoreRange(docs);
        docs.forEach((doc, idx) => {
          const title = el("div", "dtitle", String(doc.title || ""));
          const row = el("li", "doc asia-doc",
            el("span", "rank", `A${idx + 1}`),
            asiaBar(doc.score, lo, hi),
            el("div", "", el("span", "key", String(doc.key || "")), doc.year ? el("span", "year", String(doc.year)) : null,
              familyOf(doc), title));
          title.addEventListener("click", () => row.classList.toggle("open"));
          list.append(row);
        });
        sec.append(list);
        sec.append(el("div", "card-note", ASIA_NO_MARKS));
      }
    }
    if (unindexed.length) sec.append(el("div", "card-note", officesUnindexedLine(unindexed)));
    return sec;
  }

  // ── side lists (FR first) ──
  // The root's other separate lists (`side_lists`, received in `d.side` from ir-attested.ts), each its own section
  // after the Asian one, by the Asian list's rules exactly: its own heading, "F1" numbers, no marks, never in the
  // ranking or the counts. Only a list with words here is drawn; any other (or one without its labels) is not shown,
  // with the unlabelled sentence. An older search carries no `side` and nothing here says anything about France.
  const FR_HEADING = "Separate list: French patent families";
  const FR_SEPARATE = ASIA_SEPARATE;
  const FR_CLASS = "It holds French patent families that have no US, EP or WO member, matched on the English title + abstract of a French publication.";
  // A fact about index fr-2611 only: shown only when the answering index's identifier names it, like ASIA_DATES.
  const FR_DATES = "Most were first published between 1970 and 2019, as of index fr-2611.";
  const FR_DATES_INDEX = "fr-2611";
  const FR_RANK = "Ranked by dense similarity alone, with every family in the list scored: not citation-expanded and not reranked.";
  const FR_NOT_REQUESTED = "French families were not requested in this search, so this list was not searched.";
  const FR_NO_MARKS = ASIA_NO_MARKS;
  const SIDE_WORDS = {
    fr: { heading: FR_HEADING, cls: FR_CLASS, dates: FR_DATES, datesIndex: FR_DATES_INDEX, rank: FR_RANK, notRequested: FR_NOT_REQUESTED, noMarks: FR_NO_MARKS,
          prefix: "F", badge: (n) => `${n} French publications in this family` },
  };
  const sideWordsOf = (name) => Object.prototype.hasOwnProperty.call(SIDE_WORDS, String(name)) ? SIDE_WORDS[String(name)] : null;
  function sideFamilyOf(doc, w) {
    const f = Array.isArray(doc && doc.family) ? doc.family.map(String) : [];
    const total = typeof (doc && doc.familyTotal) === "number" ? doc.familyTotal : f.length;
    if (total < 2) return null;
    const n = el("span", "year", w.badge(total));
    n.title = f.join(", ") + (total > f.length ? ` and ${total - f.length} more` : "");
    return n;
  }
  // The sections, in the order the search named them; [] when it carried no side list (an older index).
  function sideSections(d) {
    const out = [];
    if (!d) return out;
    if (d.sideUnlabelled && !d.asiaUnlabelled) {
      const sec = el("section", "asia-list side-list");
      sec.append(el("div", "card-note warn", ASIA_UNLABELLED));
      out.push(sec);
    }
    for (const s of Array.isArray(d.side) ? d.side : []) {
      const w = sideWordsOf(s && s.name);
      if (!w) continue;
      const offices = asiaCodes(s.offices);
      const docs = Array.isArray(s.docs) ? s.docs : [];
      const sec = el("section", "asia-list side-list");
      sec.append(el("h4", "asia-head", w.heading));
      if (!offices.length) {
        sec.append(el("div", "card-note", w.notRequested));
      } else if (!docs.length) {
        sec.append(el("div", "card-note", asiaEmpty(offices)));
      } else {
        const separate = asiaCodes(d.mainNotRun).length ? ASIA_SEPARATE_NO_MAIN : FR_SEPARATE;
        const dated = String(d.index || "").includes(w.datesIndex) ? ` ${w.dates}` : "";
        sec.append(el("div", "card-note", `${separate} ${w.cls}${dated} ${w.rank} ${asiaSearched(offices)}`));
        const list = el("ol", "docs");
        const [lo, hi] = scoreRange(docs);
        docs.forEach((doc, idx) => {
          const title = el("div", "dtitle", String(doc.title || ""));
          const row = el("li", "doc asia-doc",
            el("span", "rank", `${w.prefix}${idx + 1}`),
            asiaBar(doc.score, lo, hi),
            el("div", "", el("span", "key", String(doc.key || "")), doc.year ? el("span", "year", String(doc.year)) : null,
              sideFamilyOf(doc, w), title));
          title.addEventListener("click", () => row.classList.toggle("open"));
          list.append(row);
        });
        sec.append(list);
        sec.append(el("div", "card-note", w.noMarks));
      }
      out.push(sec);
    }
    return out;
  }
  // ── end Asian list ──

  // ── talking to the bridge ──
  async function api(path, body) {
    const res = await fetch(path, {
      method: body === undefined ? "GET" : "POST",
      headers: Object.assign({ authorization: `Bearer ${key}` }, body === undefined ? {} : { "content-type": "application/json" }),
      body: body === undefined ? undefined : JSON.stringify(body),
      cache: "no-store",
      credentials: "omit",
      referrerPolicy: "no-referrer",
    });
    let data = {};
    try { data = await res.json(); } catch (_) { data = {}; }
    if (!res.ok) throw new Error(data.error || `request failed (${res.status})`);
    return data;
  }

  const recentToasts = new Map();   // message → element, so a repeated notice is shown once
  // A notice is about NOW. Opening a session that already ran replays its whole history, and every notice in it
  // popped up again: "retrying…" and "your report is ready" over a finished session (rc 0.9.125, 17b, 17d). While
  // an event older than this page is being replayed, no toast is shown; the transcript itself carries the history.
  let replaying = false;
  let openedAt = 0;                 // the server's clock when this page loaded; older events are history
  function toast(message, level) {
    const text = String(message || "");
    if (replaying) return;
    if (recentToasts.has(text)) return;
    const t = el("div", `toast ${level || "info"}`, text);
    $("toasts").append(t);
    recentToasts.set(text, t);
    setTimeout(() => { t.remove(); recentToasts.delete(text); }, level === "error" ? 12000 : 7000);
  }

  // Back to the home page that started this session. Same rule as the home page's own opener: only an
  // address this computer made (a local page with its key), never anything from the conversation.
  const HOME_LINK = /^http:\/\/127\.0\.0\.1:\d{2,5}\/#k=[A-Za-z0-9_-]{20,}(&r=[A-Za-z0-9_%./-]*)?$/;
  let homeUrl = "";
  let matterId = "";
  let sessionSid = "";               // this session's record id, for Continue once it has ended
  let readingSession = false;
  let nameSession = false;          // a name matter: trademark search on this computer, no patent search
  let intakeId = "";
  let draftRefreshTimer = null;

  async function refreshIntakeDrafts() {
    if (!readingSession || !intakeId) return;
    const panel = $("intake-drafts");
    const list = $("intake-drafts-list");
    const error = $("intake-drafts-error");
    try {
      const data = await api("/api/intake/drafts");
      clear(list);
      error.hidden = true;
      for (const draft of data.drafts || []) {
        const open = el("button", "primary small", draft.needs_review ? "Review draft" : "Open matter");
        open.type = "button";
        open.addEventListener("click", () => goHome(matterRoute(draft.id)));
        list.append(el("div", "record-row", el("span", "", draft.title),
          el("span", "mono sub", draft.id),
          el("span", "sub", draft.needs_review ? "Needs review" : "Reviewed"), open));
      }
      panel.hidden = !(data.drafts || []).length;
    } catch (_) {
      panel.hidden = false;
      error.hidden = false;
      error.textContent = "Could not refresh the draft list. Reopen this document reading from Anteriora home.";
    }
  }
  // `route`: open the home page straight at a page of it (its own address, with its own key).
  function matterRoute(id) { return `/matter/${encodeURIComponent(id)}`; }
  function goHome(route) {
    const url = route ? `${homeUrl}&r=${encodeURIComponent(route)}` : homeUrl;
    if (!HOME_LINK.test(url)) { toast("This session was started from a terminal, so it has no home page to go back to. To see all your matters, run: anteriora home", "info"); return; }
    // This tab, not a new one: the home page is where this session came from, and the session keeps running
    // without the tab (reopening it replays the conversation). A new tab per click is what piled them up.
    window.open(url, "_self");
  }
  // Every way out of a finished session, in one place, so a session is never a dead end: back to the
  // matter (where another session is one click), back to home, or — with no home page — the command.
  function wayOut(parent) {
    const row = el("div", "row ended-actions");
    if (HOME_LINK.test(homeUrl)) {
      const again = el("button", "primary", readingSession ? "Review created matters" : "Start another session on this matter");
      const home = el("button", "ghost", "Anteriora home");
      again.type = home.type = "button";
      again.addEventListener("click", () => goHome(readingSession ? `/document/${intakeId}` : matterRoute(matterId)));
      home.addEventListener("click", () => goHome(""));
      row.append(again, home);
    } else {
      const cmd = readingSession ? "anteriora home" : `anteriora open ${matterId} --web`;
      const copy = el("button", "ghost small", "Copy the command");
      copy.type = "button";
      copy.addEventListener("click", () => navigator.clipboard.writeText(cmd).then(() => toast("Copied.", "info")).catch(() => {}));
      row.append(el("span", "sub", readingSession ? "Review the drafts with: " : "Start another session with: "), el("span", "mono", cmd), copy);
    }
    parent.append(row);
  }

  // ── trust panel ──
  const SYM = { ok: "✓", warn: "◐", fail: "✗", off: "○", info: "●" };
  const VERDICT_PILL = { private: "🔒 Connections checked", limited: "◐ Partly checked", blocked: "⛔ Not opened" };

  // Compact by default (Henry, 19 Sep: "make the private certifications section more compact so that the
  // beginning of your marks is visible without scrolling"). The verdict and one line per protection stay in
  // view; each protection's points and detail sit behind its own "More", and the explanation behind a
  // labelled toggle.
  const VERDICT_WORD = { private: "Connections checked", limited: "Partly checked", blocked: "Not opened" };
  const VERDICT_SEAL = { private: "✓", limited: "!", blocked: "✗" };
  const DOT = { ok: "✓", warn: "!", fail: "✗", off: "", info: "" };   // inside a filled dot, a plain mark reads best
  // Whether the latest check found the patent search machine offline (not reached at all). Used to say so
  // before a search is asked for, rather than after the assistant has tried (0.9.124 test).
  let searchIsOffline = false;
  function renderTrust(t) {
    searchIsOffline = (t.items || []).some((i) => i.key === "search" && i.offline);
    const body = $("trust-body");
    clear(body);
    const pill = $("verdict");
    pill.className = `pill pill-${t.verdict}`;
    pill.textContent = VERDICT_PILL[t.verdict] || t.verdict;
    // The verdict as a seal: one word, then the headline without repeating that word, then when it was proved.
    const word = VERDICT_WORD[t.verdict] || "";
    let line = String(t.headline || "");
    if (word && line.startsWith(word)) line = line.slice(word.length).replace(/^[:.]\s*/, "");
    if (line) line = line[0].toUpperCase() + line.slice(1);
    const at = t.checked_at ? new Date(t.checked_at) : null;
    const when = !at ? "" : at.toDateString() === new Date().toDateString()
      ? `today at ${at.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false })}`
      : at.toLocaleString([], { dateStyle: "medium", timeStyle: "short", hour12: false });
    body.append(el("div", `verdict ${t.verdict}`,
      el("span", "seal", el("span", "seal-mark", VERDICT_SEAL[t.verdict] || "·")),
      el("div", "verdict-text",
        el("div", "verdict-word", word || t.verdict),
        line ? el("div", "verdict-line", line) : null,
        when ? el("div", "checked", `Panel updated ${when}`) : null)));
    if (t.explainer) body.append(el("details", "fold", el("summary", "", "What these checks establish"), el("p", "explainer", t.explainer)));
    body.append(el("h2", "", "What was checked for this matter"));
    const chain = el("div", "chain");
    for (const it of t.items || []) {
      const head = el("div", "item-head",
        el("span", `sym ${it.state}`, DOT[it.state] ?? "", el("span", "sr", SYM[it.state] ? ` (${it.state})` : "")),
        el("span", "item-title", it.title),
        el("span", "item-summary", it.summary));
      const points = it.points && it.points.length ? it.points : [];
      const hasMore = points.length || (it.more && it.more.length) || (it.technical && it.technical.length);
      const item = el("div", `item ${it.state}`, head);
      if (hasMore) {
        const more = el("div", "more");
        more.hidden = true;
        if (points.length) more.append(el("ul", "item-points", ...points.map((p) => el("li", "", p))));
        for (const p of it.more || []) more.append(el("p", "", p));
        if (it.technical && it.technical.length) {
          const table = el("table", "tech");
          for (const r of it.technical) {
            table.append(el("tr", "", el("td", `sym ${r.ok ? "ok" : "fail"}`, r.ok ? "✓" : "✗"),
              el("td", "", el("div", "", r.label), el("div", "v", r.value))));
          }
          more.append(el("p", "tech-title", `Technical detail (${it.technical.length})`), table);
        }
        // The whole row opens its detail; the chevron is the visible, focusable handle.
        const toggle = el("button", "more-toggle", "More");
        toggle.type = "button";
        toggle.setAttribute("aria-expanded", "false");
        const flip = () => {
          more.hidden = !more.hidden;
          toggle.textContent = more.hidden ? "More" : "Less";
          toggle.setAttribute("aria-expanded", String(!more.hidden));
          item.classList.toggle("open", !more.hidden);
        };
        toggle.addEventListener("click", (e) => { e.stopPropagation(); flip(); });
        head.addEventListener("click", (e) => { if (!e.target.closest("a, button")) flip(); });
        item.classList.add("expandable");
        head.append(toggle, more);
      }
      chain.append(item);
    }
    body.append(chain);
    if (t.control_note) body.append(el("p", "control-note", t.control_note));
    // The limits are not repeated here (Henry, 19 Sep: "not needed or even relevant here"). They are said
    // where they matter, in the exported record the professional hands on, and in the terminal card.
  }


  // ── conversation ──
  const log = $("log");
  let current = null;       // the assistant message being streamed: {node, text}
  let renderQueued = false;
  const cards = new Map();  // ev.call (the bridge's wire name for a tool call) → card elements
  const marks = new Map();  // publication number → mark value
  const docRows = new Map(); // publication number → [row button groups]
  let busy = false;
  let ended = false;
  let stalled = false;
  let toolRunning = "";
  let tmSearches = 0;               // trademark searches started in this session (name checks)
  let reportCall = "";              // the tool call writing name-check.md, if one is under way
  let reportWritten = false;        // name-check.md was written in this turn; announced when the turn has ended
  let reportStep = null;            // the "Wrote name-check.md" line of the write under way

  // One way out that always works, wherever it is offered from. The bridge escalates on its side; here the
  // button must never sit on "Ending…" for ever, so a failure is said out loud.
  async function endSession(button) {
    if (button) { button.disabled = true; button.textContent = "Ending…"; }
    try {
      await api("/api/end", {});
    } catch (e) {
      toast(`Could not end the session: ${e.message}`, "error");
      if (button) { button.disabled = false; button.textContent = "End session"; }
    }
  }

  auditOffer($("audit"));            // standing offer in the panel, not a step hidden behind the export

  function stick() {
    const nearBottom = log.scrollHeight - log.scrollTop - log.clientHeight < 160;
    return () => { if (nearBottom) log.scrollTop = log.scrollHeight; };
  }
  function hideWelcome() {
    if ($("empty").hidden) return;
    $("empty").hidden = true;
    renderMarkSteps();            // the welcome's offers are gone: the bar takes over, or the box is empty
  }

  // ── a question waits OUTSIDE the transcript until it is taken up ───────────────────────────────
  //
  // Henry, 2026-10-01: "when many instructions are given in a short time all the questions display and
  // then all the answers display in that order. it would be better if the unprocessed questions remain
  // unanchored in the chat until they are processed so that it can look like actual conversation".
  //
  // The server publishes a `user` event the moment it RECEIVES the message, and while the agent is busy
  // the message is only queued (streamingBehavior: followUp). So three quick questions anchored
  // themselves above the first answer and the transcript read Q Q Q A A A — an order that never happened
  // and that nobody could follow afterwards.
  //
  // A queued question is now held in a waiting area below the conversation and moved INTO the transcript
  // when its turn begins, so the record reads Q A Q A. Nothing is hidden: the waiting area shows the
  // questions, in order, and says they have not been taken up.
  const waiting = [];                      // [{text, node}] oldest first

  function addUser(text) {
    hideWelcome();
    clearNext();
    // Busy means the agent is mid-answer and this one is queued behind it. The FIRST message of a turn
    // arrives before busy is set, which is right: it is the one about to be answered.
    if (busy) { holdQuestion(text); return; }
    anchorQuestion(text);
  }

  function anchorQuestion(text) {
    outstanding.delete(text);
    const s = stick();
    const node = el("div", "msg msg-user", text);
    log.append(node);
    const short = String(text).replace(/\s+/g, " ").trim();
    outlineAdd({ kind: "you", el: node, label: "You asked", detail: short.length > 110 ? `${short.slice(0, 110)}…` : short });
    s();
    return node;
  }

  function holdQuestion(text) {
    const entry = { text, node: null };
    const cancel = el("button", "ghost small cancel-queued", "Cancel");
    cancel.type = "button";
    cancel.title = "Take this question back before it is sent";
    cancel.addEventListener("click", () => cancelQueued(entry, cancel));
    const node = el("div", "msg msg-user msg-waiting", el("span", "queued-text", text), cancel);
    entry.node = node;
    waiting.push(entry);
    const s = stick();
    waitRoom().append(node);
    s();
    renderWaiting();
  }

  // Take a waiting question back. The server decides: it cancels only a question still held, and says so if
  // the assistant has already taken it up (the queue can shift between the click and the request).
  async function cancelQueued(entry, button) {
    const index = waiting.indexOf(entry);
    if (index < 0) return;
    button.disabled = true;
    try {
      await api("/api/prompt/cancel", { index, text: entry.text });
      dropWaiting(entry.text, index);
    } catch (e) {
      button.disabled = false;
      toast(e.message, "error");
    }
  }

  // Remove one waiting question from the page. Idempotent, because the same cancel arrives twice: as the
  // answer to the click, and as an event (to other tabs on this session, and when a reload replays history).
  function dropWaiting(text, index) {
    let i = waiting[index] && waiting[index].text === text ? index : waiting.findIndex((w) => w.text === text);
    if (i < 0) return;
    const [gone] = waiting.splice(i, 1);
    gone.node.remove();
    outstanding.delete(text);
    renderWaiting();
  }

  function waitRoom() { return $("waiting"); }        // declared in the page, not conjured by it

  function renderWaiting() {
    const w = waitRoom();
    let note = w.querySelector(".waiting-note");
    if (!waiting.length) { if (note) note.remove(); w.hidden = true; return; }
    w.hidden = false;
    if (!note) { note = el("div", "waiting-note"); w.prepend(note); }
    note.textContent = waiting.length === 1
      ? "Waiting — this is delivered when the assistant finishes."
      : `Waiting — ${waiting.length} questions, delivered in turn as the assistant finishes.`;
  }

  // The oldest waiting question is the one this turn is answering: move it into the transcript, where it
  // now sits directly above its own answer.
  function takeUpQuestion() {
    const next = waiting.shift();
    renderWaiting();
    if (!next) return;
    outstanding.delete(next.text);           // it is being answered now; asking it again is legitimate
    next.node.remove();
    anchorQuestion(next.text);
  }

  // ── "still working", in the flow where the reader is actually looking ───────────────────────────
  //
  // Henry, 2026-10-01, on a screenshot of a finished deep-search card above ~450px of blank page: "it
  // would be nice to add animated ... right below the deep search just to remove doubt within the user
  // that the more text is working and the model is still working".
  //
  // The page already said it — "The assistant is working… 33 s" — but pinned to the bottom bar, far below
  // the card the eye is on, where it reads as chrome rather than as this conversation still producing. The
  // bar keeps its job (elapsed time, the stop button); this is the same fact placed where the next words
  // will appear, so the gap between a finished tool and the first token is occupied rather than empty.
  //
  // It is removed by the FIRST token, not by assistant_start: the prose that follows is its own proof, and
  // two indicators at once would be the page hedging.
  let thinkingNode = null;
  function showThinking() {
    if (ended || !busy) return;
    if (current) return;                       // text is already streaming; it speaks for itself
    if (thinkingNode && thinkingNode.isConnected) { log.append(thinkingNode); return; }
    const n = el("div", "thinking");
    n.setAttribute("aria-label", "The assistant is still working");
    for (let i = 0; i < 3; i++) n.append(el("span", "dot"));
    thinkingNode = n;
    const s = stick();
    log.append(n);
    s();
  }
  function hideThinking() {
    if (thinkingNode && thinkingNode.isConnected) thinkingNode.remove();
    thinkingNode = null;
  }

  function assistantStart() {
    hideWelcome();
    const node = el("div", "msg msg-assistant");
    log.append(node);
    current = { node, text: "" };
  }
  function renderCurrent() {
    renderQueued = false;
    if (!current) return;
    const s = stick();
    clear(current.node);
    current.node.append(markdown(current.text));
    s();
  }
  function assistantDelta(text) {
    hideThinking();                            // the words themselves now show the work
    if (!current) assistantStart();
    current.text += text;
    if (!renderQueued) { renderQueued = true; requestAnimationFrame(renderCurrent); }
  }
  // While the model reasons or writes a tool call there are no words to show, only how much it has produced:
  // an integer per event, composed into words here. Replaced by the first real words.
  function assistantProgress(what, n) {
    if (!current) assistantStart();
    if (current.text) return;
    hideThinking();
    const p = current.progress || (current.progress = { thinking: 0, tool: 0, node: null, label: null });
    p[what === "tool" ? "tool" : "thinking"] += Math.max(0, Number(n) || 0);
    if (!p.node || !p.node.isConnected) {
      p.label = el("span", "progress-label", "");
      p.node = el("div", "thinking", el("span", "dot"), el("span", "dot"), el("span", "dot"), p.label);
      const s = stick();
      current.node.append(p.node);
      s();
    }
    // A name check speaks in its own steps (UX review, 22 Oct: "Thinking · 4,290 characters" is engineer-facing).
    // The character count stays one hover away for whoever wants it.
    p.label.title = `${p.thinking.toLocaleString()} characters of reasoning, ${p.tool.toLocaleString()} of tool input`;
    p.label.textContent = nameSession
      ? (tmSearches ? "Writing your report from the searches…" : "Reading your names and choosing the trademark classes…")
      : p.tool
      ? `Preparing the next step · ${p.tool.toLocaleString()} characters written`
      : `Thinking · ${p.thinking.toLocaleString()} characters`;
  }
  let lastCut = null;
  // Pi retries a reply cut by a transient error from the start, and the model writes the whole answer again.
  // The cut copy stays readable, folded under one line, so the page does not show a paragraph that stops
  // mid-sentence followed by the same paragraph again (23 Oct).
  function replyRedone() {
    const node = lastCut;
    lastCut = null;
    if (!node || !node.isConnected) return;
    const fold = el("details", "cut-reply", el("summary", "", "A reply was cut off by a connection problem and is written again below."));
    node.replaceWith(fold);
    fold.append(node);
  }
  function assistantEnd(ev) {
    if (!current) assistantStart();
    current.text = ev.text || "";
    if (!ev.stopped && current.text.trim()) {
      failedTries = 0;
      resolveErrors();
      // An answer got through, so the hiccup is over: clear the muted line and give the NEXT one a
      // full budget. Without this reset a single bad minute would leave every later blip loud.
      autoTries = 0;
      if (quietNode && quietNode.isConnected) { quietNode.remove(); quietNode = null; }
    }
    hideThinking();
    renderCurrent();
    // On END only, not per delta: a streaming paragraph can split a publication number across two chunks,
    // and linkifying a half-written one would make "US-20151" a button to nothing.
    linkifyPubNos(current.node);
    if (!current.text.trim()) current.node.remove();
    // A reply cut by an error that Pi is about to write again (reply_redone) is folded away then; any other
    // reply clears it, so only the reply just cut can be folded.
    lastCut = ev.stopped === "error" && current.node.isConnected ? current.node : null;
    if (ev.stopped === "error") showError(ev.error || "");
    if (ev.stopped === "aborted") log.append(el("div", "step", "Stopped."));
    current = null;
  }

  // An error from the AI's side, said plainly, with the raw detail one click away. The same error repeated
  // (the agent retries) updates one line instead of stacking.
  let lastError = null;
  // EVERY FAILURE THE LANE CAN REPORT, matched on OUR OWN sanitised phrases rather than on status
  // numbers. The lane never passes an upstream body through (a 402 body once reached a user carrying a
  // crypto wallet address), so what arrives is one of a bounded set of sentences this product writes —
  // and matching those is exact, where matching "502" catches any sentence that happens to contain it.
  //
  // Before this, five of the ten provider statuses fell through to "didn't answer this request", the
  // blandest sentence here, including 402 — the one status that tells you the actual problem. And
  // 401/403 ("our credentials were refused") matched /refus/ and were reported as a VERIFICATION
  // failure: a billing problem shown as a broken trust chain. Henry saw the fallthrough four times.
  //
  // Order is by specificity. Each entry is [test, sentence]; the first match wins.
  const MODEL_ERROR_CASES = [
    // ── lane-internal: our own conditions, most specific first ────────────────────────────────
    [(d) => d.includes("no verified alternative") || d.includes("instance is gone") || d.includes("no-eligible-instance"),
     "No verified AI machine was free just then, so nothing was sent in the clear. That is a capacity limit, not a failed check — the session tries another verified machine by itself."],
    [(d) => /not verified|not be verified|unverified|verification failed|refusing to continue/.test(d),
     "The AI machine could not be verified, so nothing was sent to it."],
    // A nonce rejected TWICE, one of them from a fresh pool, is not an expiry — we already did the thing
    // the expiry message tells the reader to wait for. Checked before the ordinary nonce case.
    [(d) => d.includes("nonce twice") || d.includes("rejected our request nonce twice"),
     "The AI machine rejected this session's one-time keys twice, including a fresh one, so nothing was sent. Retrying will not clear it — start a fresh session on this matter."],
    [(d) => d.includes("nonce"),
     "The AI machine turned this request away because its one-time key had expired. Try again; a fresh key is fetched automatically."],
    // ── MID-STREAM: after the reply has started. These four were invisible to this list until
    // 2026-09-30, because every earlier case describes a failure to SEND. Once the enclave is already
    // answering, the lane's retry-on-another-instance is behind us — _send_sealed has returned — so these
    // cannot be recovered by it, which is why `upstream_retries` read 0 across 26 sessions including one
    // with 28 errors. They are still safe to retry from the page: nothing went out in the clear either way.
    // ── PI'S OWN conditions. The detail is Pi's `message.errorMessage`, NOT a sentence this lane wrote
    // — a premise the comment above got wrong. Pi carries 338 distinct error strings, so most of what
    // arrives here is unmatchable by construction, and that is the real reason the unnamed sentence was
    // common. These two are the ones worth naming because retrying them is WORSE than showing them.
    [(d) => d.includes("context overflow") || d.includes("reducing context") || d.includes("larger-context"),
     "This conversation has grown too long for the AI machine to hold. Nothing was sent in the clear. "
     + "Start a fresh session on this matter — your searches, marks and this conversation stay with it."],
    [(d) => d.includes("compaction failed"),
     "The AI machine could not shorten this conversation to make room, so nothing was sent. "
     + "Start a fresh session on this matter; nothing is lost."],
    [(d) => d.includes("ended part-way") || d.includes("without finishing the answer"),
     "The AI machine's answer stopped part-way through, so nothing was sent in the clear. Continuing picks up where it left off."],
    [(d) => d.includes("mid-reply"),
     "The connection to the AI machine dropped while it was answering. Nothing was sent in the clear; continuing resumes it."],
    [(d) => d.includes("could not open the enclave"),
     "This machine could not open the AI machine's reply, so the answer was discarded rather than shown unverified. Nothing was sent in the clear."],
    [(d) => d.includes("relay is unreachable") || d.includes("could not seal") || d.includes("could not be sent"),
     "The AI machine couldn't be reached. Nothing was sent in the clear; try again in a minute."],
    // ── the provider's own outcome, via UPSTREAM_PUBLIC in the lane ───────────────────────────
    [(d) => d.includes("out of capacity"),
     "The sealed AI lane is out of capacity right now, so nothing was sent. This is an account limit rather than a fault: another model is tried automatically, and if you keep seeing this the lane needs topping up."],
    [(d) => d.includes("credentials were refused"),
     "The AI provider refused our credentials, so nothing was sent. That is a problem at our end, not with your matter or your machine."],
    [(d) => d.includes("rate-limited") || d.includes("429"),
     "The AI machine is busy right now. Wait a moment and try again."],
    [(d) => d.includes("temporarily unavailable") || d.includes("provider failed") || d.includes("provider timed out") || d.includes("timed out"),
     "The AI provider is having trouble right now, so nothing was sent. Another machine is tried automatically; if it persists, wait a few minutes."],
    [(d) => d.includes("model or route was not found"),
     "That model is not available on the sealed lane right now, so nothing was sent. Another one is tried automatically."],
    [(d) => d.includes("rejected as malformed"),
     "The AI provider rejected the request as malformed, so nothing was sent. This is a fault at our end; starting a fresh session usually clears it."],
    // The agent's HTTP client could not reach this machine's own verifying proxy: its request never got
    // as far as being sealed. LAST in the list on purpose — it is the least specific wording any client
    // can produce, so an earlier case that knows more must win. Named rather than left unnamed because
    // the honest thing to say about it is stronger than the generic sentence: nothing was sent because
    // nothing was ever SENT, and this one really does clear by itself.
    [(d) => d.includes("connection error") || d.includes("econnreset") || d.includes("socket hang up")
            || d.includes("fetch failed") || d.includes("epipe"),
     "This machine's own connection to the checking step dropped before the request left it, so nothing "
     + "was sent in the clear and the AI machine never saw it. Continuing retries it."],
  ];

  // The sentence for a failure this page could not name. Named so isTransient can ASK whether we
  // recognised the failure, instead of keeping a second token list that can disagree with this one.
  const UNNAMED_FAILURE = "The AI machine did not complete this request, and nothing was sent in the clear.";

  function plainModelError(detail) {
    const d = String(detail || "").toLowerCase();
    for (const [test, sentence] of MODEL_ERROR_CASES) if (test(d)) return sentence;
    // Anything unanticipated stays honest rather than being guessed at, and says nothing left the machine.
    return UNNAMED_FAILURE;
  }

  const RETRY_TEXT = "Continue where you left off";
  let failedTries = 0;                  // failed answers in a row; an answer that gets through resets it

  // TRANSIENT vs SUBSTANTIVE. A transport hiccup where NOTHING left this machine is not news: the honest
  // response is to try again, not to hand the professional a red block and a button. Henry, 30 Sep: "we get
  // this too often, it's not looking good — maybe more discreet or even silent."
  //
  // What is NEVER transient: a machine that could not be VERIFIED. That refusal is the product working, and
  // quietly retrying it would train someone to ignore the one message that must always be read. It is
  // excluded here explicitly rather than by omission, so a later edit to the list cannot swallow it.
  // Failures no retry can clear. Kept separate from MODEL_ERROR_CASES because the question "can this
  // clear?" is not the question "what do we call it?" — a failure can be unnameable and still terminal.
  const TERMINAL = [
    /nonce twice|rejected our request nonce twice/,      // already tried a fresh pool; it said so
    /context overflow|reducing context|larger-context/,  // retrying adds to the context that overflowed
    /compaction failed/,                                  // the room-making step is what failed
  ];
  function isTerminal(detail) {
    const d = String(detail || "").toLowerCase();
    return TERMINAL.some((re) => re.test(d));
  }

  function isTransient(detail) {
    const d = String(detail || "").toLowerCase();
    // Verification named explicitly, not by the bare token "refus". A behavioural sim caught that
    // "connection refused" — an ordinary socket error — was being read as a verification refusal and shown
    // loudly, while the tokens below would have called it transient. The two senses of "refused" are
    // different events and the check has to tell them apart.
    if (/not verified|unverified|could not be verified|verification failed|refused to seal/.test(d)) return false;
    // Any OTHER refusal is a decision, not a hiccup: it stays loud. A socket refusal is exempted by name.
    if (d.includes("refus") && !/connection refused|econnrefused/.test(d)) return false;
    // TERMINAL: the condition cannot clear by trying again, and its own words usually say so. Retrying
    // these is not merely wasted — for a context overflow each retry ADDS a message to the context that
    // just overflowed, and hides the one sentence telling the reader what to do.
    //
    // This generalises a case found on 2026-09-30 rather than repeating it: a nonce rejected TWICE, one
    // from a fresh pool, was falling into the bare "nonce" token below and being quietly retried against
    // the advice it was about to print. That was an instance of this class, not a special case.
    if (isTerminal(d)) return false;
    // A REPLY THAT WILL NOT OPEN IS NEVER QUIET. It is an authentication failure against the key the
    // hardware quote committed to — indistinguishable from a substituted key or machine, and the only
    // runtime sign that the claim "no relay could substitute the key or the hardware without failing a
    // check on this device" is being tested. I made this one quiet earlier tonight while fixing the
    // mid-stream classes; retrying it silently and averaging it into a health score turns the one
    // tripwire this product has into a metric.
    if (d.includes("could not open the enclave")) return false;
    if (d.includes("unreachable") || d.includes("502") || d.includes("503")
        || d.includes("504") || d.includes("timeout") || d.includes("timed out")
        || d.includes("429") || d.includes("rate") || d.includes("nonce")
        || d.includes("connection") || d.includes("econn")) return true;
    // TRANSPORT BETWEEN THE AGENT AND THIS MACHINE. Listed by name rather than left to the default
    // below, because NAMING a failure takes away its quiet retry: the default is "we could not name it",
    // so the moment wording was added for these they became loud. A sim caught that the same edit that
    // made the sentence honest made the page shout it.
    if (d.includes("socket hang up") || d.includes("fetch failed") || d.includes("epipe")
        || d.includes("broken pipe")) return true;
    // Mid-stream: the reply started and did not finish. Retrying is the right move and nothing left the
    // machine in the clear either way.
    if (d.includes("ended part-way") || d.includes("without finishing the answer")
        || d.includes("mid-reply")) return true;
    // UNRECOGNISED IS NOT EVIDENCE OF SUBSTANTIVE. Henry, 30 Sep, on seeing the unnamed sentence in a
    // session that then continued normally: "really i guess that message should not have been displayed".
    //
    // The default was backwards. A failure this page could NOT name was shown loudly and permanently,
    // while every failure it could name got a considered verdict — so the case where we know least
    // produced the most alarming output. Not recognising a sentence says something about this list, not
    // about the severity of what happened.
    //
    // The verification and refusal exclusions above run FIRST and are unaffected: a machine that could not
    // be verified is never quiet, whether or not we have wording for it. And this is a retry BUDGET, not
    // silence — AUTO_RETRIES exhausted still escalates to the block, so a failure that does not clear is
    // still reported.
    return plainModelError(detail) === UNNAMED_FAILURE;
  }
  const AUTO_RETRIES = 2;               // then stop and say so: silence that never resolves is worse
  let autoTries = 0;
  let quietNode = null;                 // the one muted line, reused; removed when an answer arrives
  function quietRetry(detail) {
    autoTries += 1;
    // Say WHICH attempt from the first one. A bare ellipsis that might be the last thing this session
    // ever says is worse than a line that shows where it is in a bounded budget: the reader can see the
    // page is still trying, and how much trying is left, without being handed a red block.
    const line = `Reconnecting… nothing was sent in the clear. (${autoTries} of ${AUTO_RETRIES})`;
    if (!quietNode || !quietNode.isConnected) {
      quietNode = el("div", "step quiet-retry", line);
      log.append(quietNode);
    } else {
      quietNode.textContent = line;
    }
    s();
    setTimeout(() => { if (!ended) send(RETRY_TEXT); }, 1500 * autoTries);
  }

  // AN ANSWER GOT THROUGH, so the failures before it are over. Their "keeps failing… start a fresh session" hint
  // and buttons stayed on screen above a reading that then succeeded (rc 0.9.125, shot 33): the advice was no
  // longer true. Each earlier failure keeps its sentence and detail, and says it was followed by an answer.
  let openErrors = [];
  function resolveErrors() {
    for (const node of openErrors) {
      if (!node.isConnected) continue;
      for (const n of Array.from(node.querySelectorAll(".err-actions, .err-hint"))) n.remove();
      node.classList.add("resolved");
      node.append(el("div", "sub", "The assistant answered after this, so it needs nothing from you."));
    }
    openErrors = [];
  }

  function showError(detail) {
    // Counted BEFORE the quiet path can return: a failure shown discreetly is still a failure, so going
    // quiet must not push the "this session is stuck / start a fresh one" offer further away. Display and
    // tally are separate decisions.
    failedTries += 1;
    // Quiet path, while there are tries left. Escalates to the block below once they run out, so a failure
    // that does not clear is still reported rather than hidden behind an ellipsis forever.
    if (isTransient(detail) && autoTries < AUTO_RETRIES && !ended) { quietRetry(detail); return; }
    if (quietNode && quietNode.isConnected) { quietNode.remove(); quietNode = null; }
    const plain = plainModelError(detail);
    if (lastError && lastError.plain === plain && lastError.node.isConnected && log.lastElementChild === lastError.node) {
      lastError.count += 1;
      lastError.counter.textContent = ` (${lastError.count} times)`;
      return;
    }
    const counter = el("span", "count", "");
    const more = el("details", "err-detail", el("summary", "", "Technical detail"), el("div", "mono", detail));
    // A way on, not just a report (Henry, 19 Sep: "I don't even have a button to retry"). It asks the assistant
    // to CONTINUE rather than resending the question: a failure after searches had already run would otherwise
    // redo them. Like every button here, it sends exactly its words.
    const again = el("button", "ghost small", RETRY_TEXT);
    again.type = "button";
    again.addEventListener("click", () => { again.disabled = true; send(RETRY_TEXT); });
    // Offered for anything that might clear; withheld when it cannot. A button that is certain to fail
    // is not a way on, it is a second way to be told no.
    const actions = el("div", "row err-actions", isTerminal(detail) ? null : again);
    // The same failure on the NEXT try too means this session is stuck, and continuing only repeats it.
    // A fresh session re-checks the AI machine from scratch — the way out of stale state, and the only way
    // out of a session started on older code (19 Sep: two sessions from before a fix kept failing while every
    // new one would have worked). Nothing is lost: searches, marks and the conversation stay with the matter.
    let hint = null;
    // A TERMINAL condition offers the way out on the FIRST failure, not the second. Waiting for a second
    // is right when we are hoping a hiccup clears; it is wrong when the condition cannot clear, because
    // it asks the reader to watch the same failure twice before showing them the door. And the hint has
    // to say the right thing: "keeps failing to reach the AI machine" is false for a conversation that
    // simply grew too long, and sends someone to check their network over a full context.
    const terminal = isTerminal(detail);
    if (failedTries >= 2 || terminal) {
      hint = el("p", "sub err-hint", terminal
        ? "Trying again will not clear this one. A fresh session starts with an empty conversation; "
          + "your searches, marks and this conversation stay with the matter."
        : "This session keeps failing to reach the AI machine. A fresh session checks it again "
        + "from scratch; your searches, marks and this conversation stay with the matter.");
      if (HOME_LINK.test(homeUrl)) {
        const fresh = el("button", "primary small", "Start a fresh session on this matter");
        fresh.type = "button";
        fresh.addEventListener("click", () => goHome(matterRoute(matterId)));
        actions.prepend(fresh);
      }
    }
    const node = el("div", "msg-error", el("div", "", plain, counter), detail ? more : null, hint, actions);
    log.append(node);
    openErrors.push(node);
    lastError = { plain, node, counter, count: 1 };
  }

  // A reading session names what it reads ("the code of x (8 files)"); its staging file is not the person's word.
  let readingLabel = "";
  const STEP_TEXT = {
    create_draft_matter: (a) => `Create draft: ${a.title || "invention"}`,
    read: (a) => {
      const name = String(a.path || "").split("/").pop();
      if (readingLabel && name === "document.txt") return a.offset ? `Read further into ${readingLabel}` : `Read ${readingLabel}`;
      return `Read ${name || "a file"}`;
    },
    ls: () => "Looked at the matter folder",
    find: () => "Searched the matter folder for files",
    grep: (a) => `Searched the matter folder for “${a.pattern || ""}”`,
    edit: (a) => `Edited ${String(a.path || "").split("/").pop()}`,
    matter_marks: () => "Read your relevance marks",
    write: (a) => `Wrote ${String(a.path || "").split("/").pop()}`,
    // The assistant's other tools, in words (21 Oct audit: "Used read_matter_file" was what a founder saw).
    read_matter_file: (a) => `Read ${String(a.path || a.name || "a file in the matter").split("/").pop()}`,
    read_patent: (a) => `Read ${String(a.key || a.id || "a patent").toUpperCase()}`,
    trademark_search: (a) => `Searched the trademark registers for “${a.name || a.query || ""}”${Array.isArray(a.classes) && a.classes.length ? ` in class${a.classes.length > 1 ? "es" : ""} ${a.classes.join(", ")}` : ""}`,
    propose_matter: (a) => `Proposed a matter: ${a.title || "an invention"}`,
    record_findings: () => "Recorded what it found",
  };
  const NICE_TOOL = (name) => String(name || "a tool").replace(/_/g, " ");

  // Once something in a card is marked relevant, offer the obvious next move in one click.
  // Every button sends exactly the words it shows.
  // Clicking a publication number OPENS it, by asking the assistant to read it in the sealed session.
  // Deliberately routed through the conversation rather than a side fetch: the read then happens inside the
  // attested session and lands in the record like any other operation, instead of being a lookup nothing
  // attests. Henry, 30 Sep: "if when we clicked on a patent mentioned in the text it opened".
  const OPEN_DOC = (k) => `Open ${k}: read that document and show me what it discloses`;

  const DEEPER = "Look deeper at the ones I marked relevant: search their features one at a time and find documents like them";
  const LEAVE_OUT = "Continue the survey, leaving out what I marked not relevant";
  // ONE definition of "a publication number you can click", used by result rows, the results panel and the
  // assistant's prose alike. Two renderings of the same affordance would drift, and the professional would
  // learn that some numbers are clickable and others are not.
  const PUBNO = /\b([A-Z]{2}-[0-9A-Z]{2,}(?:-[0-9A-Z]{1,3})?)\b/g;
  function docLink(keyNo) {
    const a = el("button", "key key-link", keyNo);
    a.type = "button";
    a.title = `Open ${keyNo}`;
    // WHICH OF THE TWO IT WILL DO, decided at the moment of the hover rather than when the button was
    // built: a document can become "already read" at any point in the session, and a label fixed at build
    // time would promise the wrong one.
    a.addEventListener("pointerenter", () => {
      a.title = haveDocument(keyNo)
        ? `Show ${keyNo} — already read on this matter, nothing new is sent`
        : outstanding.has(OPEN_DOC(keyNo))
          ? `${keyNo} is already waiting — the assistant reads it when it finishes`
          : `Ask the assistant to read ${keyNo}`;
    });
    a.addEventListener("click", (e) => {
      e.stopPropagation();
      if (ended) return;
      // ALREADY READ? SHOW IT. Henry, 2026-10-01: "i just clicked a second time on the same patent and
      // instead of opening the popup for that patent that was already just computed/loaded it redid the
      // processing and conversation processing". Re-reading costs a sealed request, spends a turn of the
      // conversation on something already answered, and buries the first reading further up the log — all
      // to produce the same text, which is already on this computer in the matter's own record.
      if (haveDocument(keyNo)) { showDocument(keyNo); return; }
      send(OPEN_DOC(keyNo));
    });
    return a;
  }

  // Turn publication numbers in a finished paragraph into the same clickable. Builds TEXT NODES and buttons
  // rather than assigning innerHTML: this runs over model output, and innerHTML here would make any sentence
  // it produced into markup this page executes.
  function linkifyPubNos(root) {
    if (!root) return;
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, null);
    const todo = [];
    while (walker.nextNode()) {
      const n = walker.currentNode;
      if (n.parentElement && n.parentElement.closest(".key-link, .mono, code, pre")) continue;
      if (PUBNO.test(n.nodeValue || "")) todo.push(n);
      PUBNO.lastIndex = 0;
    }
    for (const n of todo) {
      const frag = document.createDocumentFragment();
      let last = 0;
      const text = n.nodeValue || "";
      text.replace(PUBNO, (m, k, off) => {
        if (off > last) frag.append(document.createTextNode(text.slice(last, off)));
        frag.append(docLink(k));
        last = off + m.length;
        return m;
      });
      if (last < text.length) frag.append(document.createTextNode(text.slice(last)));
      if (last > 0) n.parentNode.replaceChild(frag, n);
    }
  }

  // HOW STRONGLY THIS SEARCH MATCHED, relative to the others IN THE SAME SEARCH. A fixed k means the last
  // results are simply the weakest the pool had, not ten equally-relevant documents — measured on a real
  // search, rank 1 scored about ten times rank 12 and eight of twenty fell below zero, while the page
  // showed all twenty identically. Henry, 2026-09-30: "as if they all [have] the same-level relevance".
  //
  // NO NUMBER IS SHOWN, and there is no bar in the cross-search panel. The engine's score is a LambdaRank
  // output: an ordering signal, not a calibrated probability. It is comparable within ONE query and NOT
  // across two, so printing it would invent a precision it does not have, and comparing it between
  // searches would be simply wrong. A bar normalised inside its own search says exactly what the number
  // supports and nothing more.
  function relBar(score, lo, hi) {
    // ALWAYS A NODE, never null. The row is a four-column grid and a missing child shifts every later
    // column left by one — which is how the mark buttons ended up clipped in the 26px rank column. An
    // empty track holds the place and shows nothing.
    if (typeof score !== "number" || !isFinite(score) || !(hi > lo)) return el("span", "relbar relbar-none");
    const frac = Math.max(0.04, Math.min(1, (score - lo) / (hi - lo)));   // floor: never an invisible bar
    const bar = el("span", "relbar");
    const fill = el("span", "relbar-fill");
    fill.style.width = `${(frac * 100).toFixed(1)}%`;
    bar.append(fill);
    bar.title = "how strongly this matched, relative to the other results of this same search";
    bar.setAttribute("aria-label", bar.title);
    return bar;
  }

  function scoreRange(docs) {
    const xs = (docs || []).map((d) => d && d.score).filter((x) => typeof x === "number" && isFinite(x));
    return xs.length >= 2 ? [Math.min(...xs), Math.max(...xs)] : [NaN, NaN];
  }

  function offerDeeper(card) {
    if (!card || card.querySelector(".deeper") || ended) return;
    // One such button on the page, under the newest card (21 Oct audit: it was repeated under seven cards,
    // each one click from a multi-minute search).
    for (const old of document.querySelectorAll(".deeper")) old.closest(".card-actions")?.remove();
    const b = el("button", "deeper", DEEPER);
    b.type = "button";
    b.addEventListener("click", () => { b.remove(); send(DEEPER); });
    card.append(el("div", "card-actions", b));
  }

  // "From your marks": next steps built here, from the marks alone, so they change the moment a mark does.
  // No call to the assistant and nothing hidden in the conversation; the assistant's own suggestions sit
  // in the conversation, these sit above the message box.
  const markOrder = [];                     // publication numbers, most recently marked first
  function noteMarked(keyNo) {
    const i = markOrder.indexOf(keyNo);
    if (i >= 0) markOrder.splice(i, 1);
    markOrder.unshift(keyNo);
  }
  // ── Next steps: ONE panel above the message box ────────────────────────────────────────────────
  //
  // Henry, 19 Sep: "we have NEXT STEPS and FROM YOUR MARKS … polish the double to look more together and adapt
  // counts in a smart way", and "leverage our agent harness to improve, select and/or augment it through the
  // LLM without extra requests". So:
  //
  // - The ASSISTANT's list comes first. It has already seen your marks: the extension hands them over with
  //   your message (no extra model request) together with these same candidate steps, and the assistant
  //   keeps, rewords, merges or drops them. A deliberate drop is respected — the page does not add back what
  //   the assistant chose to leave out.
  // - The page adds steps only for marks you made AFTER the assistant took up your message — it could not
  //   have seen those — and only when its list does not already cover them.
  // - With no list from the assistant (before its first answer, or when it offered none) the steps come from
  //   all your marks; with no marks either, and once the conversation has started, plain ideas.
  // - Five buttons at most in all; marks made since the answer always keep at least one place.
  //
  // Every button shows exactly the message it sends.
  const SUMMARISE_IDEA = "Summarise what the searches have surfaced so far";
  const SURVEY = "Run a prior-art survey of the disclosure";       // worded as the extension words it
  // The deep search, worded identically in ir-attested.ts (a test holds the two together). It is drawn
  // apart from the others because it is the one button that puts SEVERAL sealed queries in one press —
  // minutes rather than seconds — and a person should be able to tell that before pressing, not after.
  const DEEP = "Search deeply: put the whole disclosure, its features, and my marks to the search machine";
  // Once a press has run, the same row asks for the follow-up shape instead. Henry, 25 Sep: after
  // marking, "it still shows this message instead of the updated one". Worded identically to the
  // extension's STEP_DEEP_FOCUSED, because the button SENDS this sentence and the assistant has to
  // recognise it as the step it offered.
  const DEEP_FOCUSED = "Search deeply again, leading with the documents I marked: read them against the disclosure and find more like them";
  // Whether this session has a search machine at all. A session without one registers no search tools, so
  // the deep button would send a sentence the assistant has no way to act on — offering an action that
  // cannot work, to someone who has not yet been told why. The welcome suggestions already gate on this;
  // the guaranteed row must too. It is the first thing a client installed without search would meet.
  let searchOffered = false;
  // The relevant marks as they stood when the last deep search completed, or null if none has. The press is
  // deterministic — the same description and the same marks put the same queries — so offering it again over
  // unchanged inputs invites the professional to pay for questions the enclave has already answered.
  // Henry, 25 Sep: "this recommendation is still showing right after i just did the deep search and changed
  // nothing". The extension already declined to suggest it; the page was adding it back unconditionally one
  // line below, which is the whole bug — each side was checked and the seam between them was not.
  let deepMarksAtLastPress = null;
  // Worded to match deepMarksKey() in ir-attested.ts. Order is not a change, so it sorts.
  const deepMarksKeyHere = () => relevantOrdered().slice().sort().join("\u0000");
  const IDEAS = [SURVEY,
                 "Search one feature of the disclosure on its own",
                 SUMMARISE_IDEA];
  // A name session has no patent search and no marks: its ideas are about names.
  const NAME_IDEAS = ["Check one more name", "Search these names in more classes",
                      "Suggest a few invented names and check each one"];
  const STEPS_MAX = 5;
  let assistantSteps = [];             // the suggestions that came with the latest answer
  let marksAtTurn = null;              // your marks when the assistant took up the current message

  function relevantOrdered() {
    const out = markOrder.filter((k) => marks.get(k) === "relevant");
    for (const k of Array.from(marks.keys())) if (marks.get(k) === "relevant" && !out.includes(k)) out.push(k);
    return out;                        // most recently marked first
  }
  // Candidate steps from marks — worded exactly as the extension words them (ir-attested.ts; a test checks).
  // `onlyNew`: from marks changed since the assistant took up the message, newest and most specific first.
  function markCandidates(onlyNew) {
    const isNew = (k) => !onlyNew || !marksAtTurn || marksAtTurn.get(k) !== marks.get(k);
    const relevant = relevantOrdered().filter(isNew);
    const excluded = Array.from(marks.keys()).some((k) => isNew(k) && marks.get(k) === "not-relevant");
    const like = relevant.slice(0, 2).map((k) => `Find documents like ${k}`);
    // "CONTINUE the survey" presupposes one. Marks belong to the MATTER and outlive a sitting, so a fresh
    // session opens holding every mark the professional ever made and was offering to continue a survey
    // that had not started — Henry, 25 Sep: "now im seeing this while the session is still fully empty".
    // That fix narrowed one step's WORDING and left the others, reasoning that "find documents like US-X" is
    // a new search rather than a continuation and so reads fine on an empty session. Henry corrected that on
    // 1 Oct: none of them belong there, because the welcome panel's own buttons already are. renderSteps now
    // shows nothing before the first message, so this check is only about the wording when it does show.
    const canContinue = excluded && cards.size > 0;
    if (onlyNew) return [...like.slice(0, 1), ...(relevant.length ? [DEEPER] : []), ...like.slice(1), ...(canContinue ? [LEAVE_OUT] : [])];
    return [...(relevant.length ? [DEEPER] : []), ...like, ...(canContinue ? [LEAVE_OUT] : [])];
  }
  // Does the assistant's list already offer this, perhaps in its own words? A publication number named anywhere
  // in it covers "find documents like" that document.
  function covered(step, list) {
    if (list.includes(step)) return true;
    const low = list.map((t) => t.toLowerCase());
    const like = /^Find documents like (\S+)$/.exec(step);
    if (like) return low.some((t) => t.includes(like[1].toLowerCase()));
    if (step === DEEPER) return low.some((t) => /\b(look|dig|go) deeper\b|\buse my marks\b|\bsteer\b/.test(t));
    if (step === LEAVE_OUT) return low.some((t) => /\bleav(e|ing) out\b|\bexclud|\bset(ting)? aside\b/.test(t));
    return false;
  }

  // WITH PATENT SEARCH OFFLINE, NO SEARCH IS SUGGESTED (rc 0.9.125, D9, shot 43): the bar still offered "Search
  // deeply…" and "Summarise what the searches have surfaced so far" beside a search that could not run. A step
  // that asks for a search, or reads what searches found, is left out until search is back.
  function offerableWhileOffline(step) {
    const t = String(step || "");
    return !(asksForSearch(t) || t === SUMMARISE_IDEA || /^(search|look deeper|find (more )?documents)\b/i.test(t)
      || /\bsearch(es)? (have|has) (surfaced|found)\b/i.test(t));
  }

  function renderSteps() {
    const bar = $("mark-steps");
    const list = $("mark-steps-list");
    clear(list);
    if (readingSession) { bar.hidden = true; return; }
    const started = $("empty").hidden;
    // NOTHING BEFORE THE FIRST MESSAGE. The welcome panel is on screen with its own recommendation buttons,
    // so a second panel of suggestions below it offers the same decision twice in two voices.
    //
    // Henry, 1 Oct: "on an empty session right now it was showing next steps while it shouldnt because we
    // already have the initial recommendation buttons". The cause was one branch gated and its sibling not —
    // "Ideas" waited for a conversation and said so in a comment, while "From your marks" beside it did not,
    // so any matter carrying marks from an earlier session showed the bar on a session with no messages at
    // all. Gated ONCE here instead of per branch, so a branch added later cannot be the next one to miss it.
    if (!started) { bar.hidden = true; return; }
    const groups = [];
    if (nameSession) {
      // Survey, deep search and steps from marks are patent actions (the audit, 21 Oct, saw "Run a prior-art
      // survey of the disclosure" offered after a name check). The assistant's own list, else name ideas.
      groups.push(assistantSteps.length ? { title: "", steps: assistantSteps.slice(0, 4) }
                                        : { title: "Ideas", steps: NAME_IDEAS });
      if (busy || ended) { bar.hidden = true; return; }
      if (log.lastElementChild !== bar) { const keep = stick(); log.append(bar); keep(); }
      for (const g of groups) {
        if (g.title) list.append(el("div", "steps-sub", g.title));
        const row = el("div", "steps-row");
        for (const step of g.steps) {
          const b = el("button", "step-btn", step);
          b.type = "button";
          b.addEventListener("click", () => send(step));
          row.append(b);
        }
        list.append(row);
      }
      bar.hidden = false;
      return;
    }
    const mine = assistantSteps.slice(0, 4);
    if (mine.length) {
      groups.push({ title: "", steps: mine });
      const fresh = markCandidates(true).filter((st) => !covered(st, mine));
      const room = Math.max(1, STEPS_MAX - mine.length);
      if (fresh.length) groups.push({ title: "From marks you made since", steps: fresh.slice(0, room) });
    } else {
      const fromMarks = markCandidates(false);
      // A new session is its own sitting (Henry, 19 Sep): what earlier marks suggest is worth offering, but
      // until THIS session has run a search, running one comes first. Before the first message the welcome
      // already offers it.
      const survey = cards.size === 0 && fromMarks.length ? [SURVEY] : [];
      if (survey.length) groups.push({ title: "", steps: survey });
      if (fromMarks.length) groups.push({ title: "From your marks", steps: fromMarks.slice(0, STEPS_MAX - survey.length) });
      // Nothing presumes what has not happened: no summary before a search.
      else groups.push({ title: "Ideas", steps: IDEAS.filter((i) => i !== SUMMARISE_IDEA || cards.size > 0) });
    }
    // The deep search is offered on its own row and does not compete for the five places. It is the one
    // action the page guarantees is reachable: leaving it to the assistant to remember would make the
    // headline feature of this client appear or not depending on how an answer happened to end.
    // ...unless pressing it now would put exactly the queries the last press put. The page can see the marks
    // but NOT the disclosure text — nothing here reads the matter's files — so it decides the half it can,
    // and the tool itself refuses an identical press on the other half. Editing the description therefore
    // still leaves this hidden; the assistant can always be asked, and the tool will run it.
    const deepWouldRepeat = deepMarksAtLastPress !== null && deepMarksAtLastPress === deepMarksKeyHere();
    // After a press, the row asks for the follow-up rather than repeating the first press's own words.
    const deepStep = deepMarksAtLastPress === null ? DEEP : DEEP_FOCUSED;
    if (searchOffered && !deepWouldRepeat
        && !groups.some((g) => g.steps.includes(DEEP) || g.steps.includes(DEEP_FOCUSED))) {
      groups.push({ title: "", steps: [deepStep] });
    }
    if (searchIsOffline) {
      for (const g of groups) g.steps = g.steps.filter(offerableWhileOffline);
      for (let i = groups.length - 1; i >= 0; i--) if (!groups[i].steps.length) groups.splice(i, 1);
    }
    // While the assistant works on a message, its steps for it are not written yet: an old list would be stale.
    if (!groups.length || busy || ended) { bar.hidden = true; return; }
    // In the conversation, right after the latest answer — part of what the assistant said, not page furniture
    // (Henry, 19 Sep: "maybe we should blend the buttons into the chat"). Re-appending moves it to the end.
    if (log.lastElementChild !== bar) {
      const keep = stick();
      log.append(bar);
      keep();
    }
    for (const g of groups) {
      if (g.title) list.append(el("div", "steps-sub", g.title));
      const row = el("div", "steps-row");
      for (const step of g.steps) {
        const b = el("button", (step === DEEP || step === DEEP_FOCUSED) ? "step-btn deep" : "step-btn", step);
        b.type = "button";
        b.addEventListener("click", () => send(step));
        row.append(b);
      }
      list.append(row);
    }
    bar.hidden = false;
  }
  // The names the rest of the page already calls.
  function renderMarkSteps() { renderSteps(); }       // declarations, not consts: callable from anywhere
  function renderNext() { renderSteps(); }
  // On sending: the steps belonged to the previous answer. Hidden at once — re-rendering here would briefly put
  // them back above the message being sent; the next answer brings its own.
  function clearNext() { assistantSteps = []; $("mark-steps").hidden = true; }

  function markButtons(keyNo, card, register = true) {
    const wrap = el("div", "marks");
    // TWO JUDGEMENTS, NOT THREE. Henry, 2026-10-01: "either something is relevant or not, even if it
    // was already known". "Known" also did the same thing as Relevant in the engine — MARK_CONFIRM is
    // ("relevant", "known"), both enter the teleport set, neither prunes — so it was a third button that
    // bought a distinction the search could not act on. The value stays legal server-side, so a mark made
    // before this still means what it meant.
    const opts = [["relevant", "Relevant"], ["not-relevant", "Not relevant"],
                  // Taking the mark back off. Henry, 25 Sep: "there is no way to just remove the selection
                  // and not keep something selected". Whichever of the three you pressed first, the
                  // document stayed marked as SOMETHING, and "not relevant" is a judgement, not the
                  // absence of one — so there was no way to say "I have no opinion on this after all".
                  // Not a delete: the store is append-only because a changed mind is signal, so this
                  // appends a human row saying the opinion was withdrawn, and the record keeps both.
                  ["cleared", "Clear"]];
    const buttons = opts.map(([value, label]) => {
      const clearing = value === "cleared";
      const b = el("button", `m-${value}`, label);
      b.type = "button";
      b.setAttribute("aria-pressed", String(!clearing && marks.get(keyNo) === value));
      b.title = clearing
        ? `Remove your mark on ${keyNo} — the matter keeps that you made one and then took it off`
        : `Mark ${keyNo} as ${label.toLowerCase()} (your judgement, kept with the matter)`;
      // Nothing to clear when nothing is marked: an always-present Clear reads as a fourth judgement.
      if (clearing) b.hidden = !marks.get(keyNo);
      b.addEventListener("click", async () => {
        try {
          await api("/api/mark", { key: keyNo, mark: value });
          if (clearing) marks.delete(keyNo); else marks.set(keyNo, value);
          noteMarked(keyNo);
          refreshMarks(keyNo);
          renderMarkSteps();
          renderMarksPanel();
      renderResultsPanel();
          for (const e of cards.values()) if (e.keys && e.keys.includes(keyNo)) refreshCardSummary(e);
          toast(clearing ? `Cleared: ${keyNo} is no longer marked.`
                         : `Saved: ${keyNo} marked ${label.toLowerCase()}.`, "info");
          if (value === "relevant") offerDeeper(card);
        } catch (e) { toast(`Couldn't record the mark: ${e.message}`, "error"); }
      });
      wrap.append(b);
      return [value, b];
    });
    if (register) {
      if (!docRows.has(keyNo)) docRows.set(keyNo, []);
      docRows.get(keyNo).push(buttons);
    }
    return wrap;
  }
  // ── Your marks: every mark on this matter, in one place, and editable ─────────────────────────────
  //
  // Henry, 19 Sep: "maybe even we should have something to see which are set as relevant, or even the ones set
  // as not relevant, with a possibility to edit those". Marks belong to the MATTER, across sessions, but could
  // only be seen on a search card that happened to be on screen. Each row carries the same three buttons as a
  // card — changing a mark here updates the cards, the folded heads and the next steps, and the other way
  // round. What a document is about comes from every search recorded on the matter (/api/marks titles).
  // A mark can be changed, not removed: the matter keeps each mark's history, and the store takes no "none".
  const markTitles = new Map();          // publication number → title
  const MARK_GROUPS = [["relevant", "Relevant"], ["not-relevant", "Not relevant"]];
  // A value this version no longer offers must still be SHOWN if a matter already carries one —
  // dropping it from the panel would make a judgement the professional recorded disappear.
  const RETIRED_MARKS = { known: "Known (no longer offered)" };
  function renderMarksPanel() {
    const panel = $("marks-panel");
    const groups = $("marks-groups");
    clear(groups);
    const shownGroups = MARK_GROUPS.concat(
      Object.entries(RETIRED_MARKS).filter(([v]) => Array.from(marks.values()).includes(v)));
    const byValue = new Map(shownGroups.map(([v]) => [v, []]));
    for (const [k, v] of marks) if (byValue.has(v)) byValue.get(v).push(k);
    const total = Array.from(byValue.values()).reduce((t, l) => t + l.length, 0);
    panel.hidden = total === 0;
    if (!total) return;
    $("marks-count").textContent = shownGroups.map(([v, label]) => `${byValue.get(v).length} ${label.toLowerCase()}`)
      .filter((t) => !t.startsWith("0 ")).join(" · ");
    for (const [v, label] of shownGroups) {
      const keys = byValue.get(v).sort();
      if (!keys.length) continue;
      const list = el("ul", "marks-list");
      for (const k of keys) {
        const title = markTitles.get(k) || docTitleOnPage(k) || "";
        const row = el("li", "mark-row", el("div", "mark-doc", el("span", "key", k), title ? el("span", "mark-title", title) : null),
          markButtons(k, null, false));
        list.append(row);
      }
      groups.append(el("div", "marks-group", el("div", "steps-sub", `${label} (${keys.length})`), list));
    }
  }
  // EVERY document the searches on screen returned, most relevant first, each one clickable. It appears only
  // once a DEEP search has completed, because that is the point at which the list is worth reading rather than
  // a restatement of one card. Henry, 30 Sep: "a second tab that appears when a deep search was done, with the
  // relevance sorted list of patents that can be clicked as well for opening".
  //
  // The ordering is stated in the panel rather than implied. A document's position is the BEST rank it reached
  // in any single search (rank 1 in one search beats rank 4 in three), tie-broken by how many searches returned
  // it. The search machine signs a per-search order; it does not sign a combined one, so presenting this as a
  // relevance SCORE would be inventing a number nothing attests.
  function renderResultsPanel() {
    const panel = $("results-panel");
    if (!panel) return;
    const best = new Map();              // key → {rank, seen, title}
    for (const e of cards.values()) {
      const keys = e.keys || [];
      keys.forEach((k, i) => {
        if (!k) return;
        const prev = best.get(k);
        const title = (e.titles && e.titles.get(k)) || (prev && prev.title) || "";
        if (!prev) best.set(k, { rank: i + 1, seen: 1, title });
        else { prev.rank = Math.min(prev.rank, i + 1); prev.seen += 1; if (!prev.title) prev.title = title; }
      });
    }
    // Hidden only while there is nothing to list. It WAS gated on a deep search having completed, from a
    // literal reading of "a second tab that appears when a deep search was done" — which made it invisible
    // after an ordinary search and read as not built at all (Henry, 2026-09-30: "did you implement...").
    // The list is worth reading as soon as any search has returned documents.
    panel.hidden = best.size === 0;
    if (panel.hidden) return;
    const rows = Array.from(best.entries())
      .sort((a, b) => a[1].rank - b[1].rank || b[1].seen - a[1].seen || a[0].localeCompare(b[0]));
    $("results-count").textContent = `${rows.length} document${rows.length === 1 ? "" : "s"} across `
      + `${cards.size} search${cards.size === 1 ? "" : "es"}`;
    const list = el("ol", "results-list-ol");
    for (const [k, info] of rows) {
      const meta = info.seen > 1 ? el("span", "year", `in ${info.seen} searches`) : null;
      list.append(el("li", "result-row",
        el("div", "mark-doc", docLink(k), meta, info.title ? el("span", "mark-title", info.title) : null),
        markButtons(k, null, false)));
    }
    const holder = $("results-list");
    clear(holder);
    holder.append(list);
    // The credit for the data these documents come from, once under the list (EPO licence 10.2, CC BY 4.0).
    $("results-credit").textContent = PATENT_DATA_CREDIT;
  }

  // A title from a search card on this page, for a document marked in this session.
  function docTitleOnPage(k) {
    for (const e of cards.values()) if (e.titles && e.titles.has(k)) return e.titles.get(k);
    return "";
  }


  // ── documents you've opened ─────────────────────────────────────────────────────────────────────
  //
  // Henry, 2026-10-01: "im not seeing any popup or list of opened patents we can come back to". Two
  // documents he had opened were buried in a 2,774-event transcript with no way back to them.
  //
  // The list comes from the RECORDED ARCHIVE, not from this page's memory, which is what makes it worth
  // having: it holds documents opened in earlier sessions on this matter, it survives a reload, and showing
  // one again spends no sealed request because the text is already on this computer.
  let docsCache = { documents: [], readings: {} };
  // Read on this matter ALREADY — in this session or an earlier one, since the list comes from the record
  // rather than from this page's memory.
  function haveDocument(key) {
    return docsCache.documents.some((d) => d.key === key);
  }

  async function refreshDocuments() {
    let got;
    try {
      got = await api("/api/documents");
    } catch {
      return;                                     // a list that cannot load must not break the session
    }
    docsCache = { documents: got.documents || [], readings: got.readings || {} };
    const panel = $("docs-panel");
    const list = $("docs-list");
    list.textContent = "";
    if (!docsCache.documents.length) { panel.hidden = true; return; }
    for (const d of docsCache.documents) {
      const b = el("button", "", el("span", "dkey", d.key + (yearOf(d) ? ` (${yearOf(d)})` : "")));
      b.append(el("span", "dtitle", titleOf(d)));
      b.type = "button";
      b.addEventListener("click", () => showDocument(d.key));
      list.append(el("li", "", b));
    }
    $("docs-note").textContent = docsCache.documents.length === 1
      ? "Opening it again costs nothing — it is read from this computer."
      : "Opening one again costs nothing — they are read from this computer.";
    panel.hidden = false;
  }

  function yearOf(d) {
    const p = String(d.published ?? "");
    return /^\d{8}$/.test(p) ? p.slice(0, 4) : "";
  }

  // The corpus is "Title. Abstract", so the first sentence is the title.
  function titleOf(d) {
    const t = String(d.text || "").replace(/\s+/g, " ").trim();
    const stop = t.indexOf(". ");
    return (stop > 0 ? t.slice(0, stop) : t).slice(0, 140);
  }

  const COVER_WORDS = { held: "in full", truncated: "truncated", claim_1: "first claim only", not_held: "not in this index" };

  function showDocument(key) {
    const d = docsCache.documents.find((x) => x.key === key);
    if (!d) return;
    $("docview-title").textContent = `${d.key}${yearOf(d) ? ` · published ${yearOf(d)}` : ""}`;
    // JUDGE IT WHERE YOU READ IT. Reading a document is exactly when an opinion forms, and the controls were
    // a panel away — Henry, 2026-10-01: "that popup view should include the relevant, non relevant selectors".
    // markButtons() is the card's own builder, so a mark made here shows on every card, the folded heads, the
    // marks panel and the next steps at once, and no second opinion about what this document is marked can
    // exist. register=false: this row is rebuilt each time the popup opens, so it must not accumulate in the
    // registry that refreshMarks() walks.
    const marksBox = $("docview-marks");
    clear(marksBox);
    marksBox.append(markButtons(d.key, null, false));
    // WHAT WAS READ AND WHAT WAS NOT, before the text — the same order the assistant is given it in, and for
    // the same reason: a reader handed a short text without its scope takes it for the document.
    const cov = d.coverage || {};
    const parts = ["abstract", "claims", "description"]
      .filter((k) => cov[k] !== undefined)
      .map((k) => `${k} ${COVER_WORDS[cov[k]] || cov[k]}`);
    const absent = ["claims", "description"].filter((k) => cov[k] === "not_held");
    $("docview-scope").textContent = parts.length
      ? `What the sealed index holds: ${parts.join(" · ")}.`
        + (absent.length ? ` The ${absent.join(" and ")} ${absent.length > 1 ? "were" : "was"} not read — nothing here describes ${absent.length > 1 ? "them" : "it"}.` : "")
      : "";
    $("docview-text").textContent = String(d.text || "");
    const said = $("docview-said");
    said.textContent = "";
    const reading = docsCache.readings[d.key];
    if (reading) {
      said.append(el("p", "sub", "What the assistant said about it in this session:"));
      // markdown(), the same renderer the conversation uses. Printing the raw source put "**bold**",
      // "> *quote*" and "- item" on screen as literal characters in a single unbroken wall — Henry,
      // 2026-10-01: "the assistant side formatting could be made more readable". The assistant writes
      // markdown because the log renders it; a second surface showing the same text must render it too,
      // or the page is asking the reader to parse what it chose not to.
      said.append(markdown(reading));
    } else {
      said.append(el("p", "sub",
        "The assistant has not written about this document yet. Ask it about this number and its answer appears here."));
    }
    const prov = [];
    if (d.index) prov.push(`index ${d.index}`);
    if (d.measurement) prov.push(`sealed machine ${String(d.measurement).slice(0, 12)}…`);
    if (d.at) prov.push(`read ${d.at}`);
    $("docview-prov").textContent = prov.join(" · ");
    $("docview").hidden = false;
  }

  function hideDocument() { $("docview").hidden = true; }
  $("docview-close").addEventListener("click", hideDocument);
  $("docview").addEventListener("click", (e) => { if (e.target === $("docview")) hideDocument(); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !$("docview").hidden) hideDocument(); });

  function refreshMarks(keyNo) {
    const now = marks.get(keyNo);
    for (const group of docRows.get(keyNo) || []) {
      for (const [value, b] of group) {
        // Clear is an action on an existing mark, never a fourth judgement: it is never "pressed", and it
        // is absent while there is nothing to clear. Every row for this document is updated, so the same
        // document in two cards and in the marks panel never disagrees about what it is marked.
        if (value === "cleared") { b.setAttribute("aria-pressed", "false"); b.hidden = !now; continue; }
        b.setAttribute("aria-pressed", String(now === value));
      }
    }
  }

  // ── folding searches, and the index down the left ──────────────────────────────────────────────
  //
  // Henry, 18 Sep: by the third search the trace is too expanded to read. A results card is 25 documents
  // long, so the feed becomes a wall and the conversation above it is lost. Two halves of one answer: a
  // search folds to its one-line summary, and an index on the left says where everything is.
  //
  // The rule for folding is "the one you are looking at stays open": a new search folds the finished ones.
  // A card you opened or closed yourself is never folded by us afterwards — the moment we override a
  // deliberate click, the control stops being trustworthy.

  function setCollapsed(entry, on, byUser) {
    if (!entry || !entry.body) return;
    entry.collapsed = !!on;
    if (byUser) entry.byUser = true;
    entry.body.hidden = entry.collapsed;
    entry.card.classList.toggle("collapsed", entry.collapsed);
    entry.toggle.textContent = entry.collapsed ? "▸" : "▾";
    entry.toggle.setAttribute("aria-expanded", String(!entry.collapsed));
    entry.toggle.setAttribute("aria-label", entry.collapsed ? "Expand this search" : "Collapse this search");
    refreshCardSummary(entry);
  }

  function autoCollapse() {
    for (const e of cards.values()) {
      if (!e.byUser && !e.failed && !e.collapsed) setCollapsed(e, true);
    }
  }

  // What the head says when the body is folded away. The document count alone is not enough to fold
  // safely — what you would lose sight of is your own marking, so that goes in the summary.
  function refreshCardSummary(entry) {
    if (!entry || entry.n === undefined) return;
    const marked = entry.keys.filter((k) => marks.get(k)).length;
    const relevant = entry.keys.filter((k) => marks.get(k) === "relevant").length;
    const n = entry.n;
    const fresh = entry.fresh === undefined ? n : entry.fresh;
    entry.sub.textContent = `${n} document${n === 1 ? "" : "s"}${fresh < n ? ` · ${fresh} new` : ""}`;
    // How these results overlap the earlier searches, named by what those searches were about; the two
    // largest overlaps in words, the rest counted. Then your marking, which a fold must never hide.
    const notes = [];
    const overlap = Array.from((entry.overlap || new Map()).entries()).sort((x, y) => y[1] - x[1]);
    for (const [no, c] of overlap.slice(0, 2)) notes.push(`${c} also in ${shortAbout(no)}`);
    if (overlap.length > 2) {
      const more = overlap.slice(2).reduce((t, [, c]) => t + c, 0);
      notes.push(`${more} in ${overlap.length - 2} other search${overlap.length - 2 === 1 ? "" : "es"}`);
    }
    if (marked) notes.push(`${marked} marked${relevant ? `, ${relevant} relevant` : ""}`);
    if (entry.notes) { entry.notes.textContent = notes.join(" · "); entry.notes.hidden = !notes.length; }
    if (entry.outline) outlineUpdate(entry, relevant ? `${relevant} relevant` : marked ? `${marked} marked` : "");
  }

  // The index. One row per landmark — what you asked, and each search — so a long session stays navigable.
  const outlineRows = [];
  // The index is a list of TURNS, not a flat list of events. What you ask is what you navigate by — you
  // hold the session in your head as "the thing I asked about X" — so each question is a heading and the
  // searches it caused hang under it, smaller and indented. A turn can be folded away entirely.
  let currentTurn = null;

  function outlineAdd(item) {
    const row = el("li", `o-${item.kind}`);
    const link = el("button", "o-link");
    link.type = "button";
    // Two parts, always: a kicker that says WHICH this is, and the description, which is the only thing
    // that tells them apart. "Search 7 · 50 documents" is a row that says nothing — a count is not a
    // description, and it was overwriting the one useful line.
    const kicker = el("span", "o-kicker");
    const which = el("span", "o-which", item.label);
    const note = el("span", "o-note", "");
    note.hidden = true;
    kicker.append(which, note);
    const text = el("span", "o-text", item.detail || "");
    link.append(kicker, text);
    link.addEventListener("click", () => {
      // Jumping to a folded search opens it: being sent to a closed box is not arriving.
      if (item.entry && item.entry.collapsed) setCollapsed(item.entry, false, true);
      // ...and anything folded INSIDE the card it lives in. A deep survey's legs fold on their own.
      if (item.open) item.open();
      item.el.scrollIntoView({ behavior: "smooth", block: "start" });
      for (const r of outlineRows) r.row.classList.toggle("here", r === rec);
    });
    const rec = { row, item, which, note, text };
    if (item.kind === "you") {
      const kids = el("ol", "o-children");
      const fold = el("button", "o-fold", "▾");
      fold.type = "button";
      fold.hidden = true;                       // nothing under it yet; an empty control is a puzzle
      fold.setAttribute("aria-expanded", "true");
      fold.setAttribute("aria-label", "Hide the searches from this question");
      fold.addEventListener("click", (e) => {
        e.stopPropagation();
        const hide = !kids.hidden;
        kids.hidden = hide;
        fold.textContent = hide ? "▸" : "▾";
        fold.setAttribute("aria-expanded", String(!hide));
        fold.setAttribute("aria-label", hide ? "Show the searches from this question" : "Hide the searches from this question");
      });
      // The fold and the link are separate cells of one flex row, never stacked on each other: an absolutely
      // positioned control over text is how a click lands on the wrong thing and how the text gets clipped.
      row.append(el("div", "o-row", fold, link), kids);
      $("outline-list").append(row);
      currentTurn = { kids, fold, n: 0 };
      rec.turn = currentTurn;
    } else {
      row.append(link);
      // A search belongs to the question that caused it. Before any question (a replayed session can start
      // mid-flight), it stands on its own rather than being invented a parent.
      (currentTurn ? currentTurn.kids : $("outline-list")).append(row);
      if (currentTurn) {
        rec.parent = currentTurn;
        currentTurn.n += 1;
        currentTurn.fold.hidden = false;
      }
    }
    $("outline-empty").hidden = true;
    outlineRows.push(rec);
    if (item.entry) item.entry.outline = rec;
    return rec;
  }

  function outlineDrop(entry) {
    const rec = entry && entry.outline;
    if (!rec) return;
    rec.row.remove();
    const i = outlineRows.indexOf(rec);
    if (i >= 0) outlineRows.splice(i, 1);
    if (rec.parent) {
      rec.parent.n -= 1;
      if (rec.parent.n <= 0) rec.parent.fold.hidden = true;
    }
    entry.outline = null;
    if (!outlineRows.length) $("outline-empty").hidden = false;
  }

  // Only the parts that actually change: which search this became, and your marking. The description of
  // what was searched is written once and never overwritten by a count.
  function outlineUpdate(entry, note) {
    const rec = entry && entry.outline;
    if (!rec) return;
    if (entry.shown) rec.which.textContent = `Search ${entry.shown}`;
    rec.note.textContent = note || "";
    rec.note.hidden = !note;
  }

  // ── how long a search is taking, and which step it is on ──────────────────────────────────────
  //
  // Henry, 19 Sep: "where we have 'checking the search machine…', could we have some sort of progress
  // indicator, or at least a timer, maybe the expected wait?" Measured on 18 Sep: a sealed search, including
  // the full re-check of the machine, takes 0.7–0.9 s. So normally this flashes by; it earns its place when
  // something is slow or stuck, and then the step matters more than the seconds. The clock counts only the
  // MACHINE's time: seconds you spend reading the approval prompt are yours, and counting them would turn
  // "slower than usual" into "you were reading".
  // Expectations come from what this computer has measured (probant_timing): per step, per depth — a broad
  // search takes about four times as long as a quick one — and each number says what it measures. Before
  // there is enough data for a step, the view says so rather than inventing a figure.
  let searchTiming = null;
  let clockSkew = 0;                    // server clock minus this page's; the stamps are the server's
  const serverNow = () => Date.now() + clockSkew;
  const PHASE_TEXT = { verifying: "checking the search machine", approval: "waiting for your approval",
                       searching: "searching the sealed index" };
  const DEPTH_K = { quick: 10, standard: 25, broad: 50 };
  const bucketOf = (args) => {
    const k = Number(args && args.k) || DEPTH_K[(args && args.depth) || "quick"] || 10;
    return k > 25 ? "broad" : "quick";
  };

  function machineMs(entry, now) {
    const pending = entry.phase === "approval" ? now - entry.phaseAt : 0;
    return now - entry.startedAt - entry.approvalMs - pending;
  }
  function fmtSeconds(ms) {
    const s = ms / 1000;
    if (s < 10) return `${s.toFixed(1)} s`;
    const r = Math.round(s);
    return r < 60 ? `${r} s` : `${Math.floor(r / 60)} min ${r % 60} s`;
  }
  // What to expect for the step in progress. `null` when nothing measured yet.
  function expectation(entry) {
    const t = searchTiming || {};
    if (entry.phase === "verifying") return t.verifying ? { ...t.verifying, what: "usually" } : null;
    if (entry.phase === "searching") {
      const s = (t.searching || {})[entry.bucket];
      if (!s) return null;
      return { ...s, what: s.source === "machine" ? "the machine itself usually takes" : "usually" };
    }
    return null;
  }
  function paintProgress(entry) {
    if (!entry || entry.done) return;
    if (entry.phase === "approval") {
      entry.sub.textContent = "waiting for your approval";
      entry.sub.classList.remove("slow");
      return;
    }
    const now = serverNow();
    const inStep = now - entry.phaseAt;
    const x = expectation(entry);
    const depth = entry.phase === "searching" ? ` for a ${entry.bucket} search` : "";
    // Slower than usual: past twice the 90th percentile of this step, never under three seconds. With no data,
    // only a generous fixed line — a stall notice is the watchdog's job, not a guess made here.
    const limit = x ? Math.max(3000, 2 * x.p90_ms) : 15000;
    const slow = inStep >= limit;
    let hint;
    if (slow) hint = x ? `slower than usual (${x.what} ${fmtSeconds(x.median_ms)}${depth})` : "taking a while";
    else if (x) hint = `${x.what} ${fmtSeconds(x.median_ms)}${depth} · ${x.n} searches`;
    else hint = "no timings on this computer yet";
    entry.sub.textContent = `${PHASE_TEXT[entry.phase] || PHASE_TEXT.verifying}… ${fmtSeconds(machineMs(entry, now))} · ${hint}`;
    entry.sub.classList.toggle("slow", slow);
  }
  function setPhase(entry, phase, at) {
    if (!entry || entry.done || !PHASE_TEXT[phase]) return;
    const when = at || serverNow();
    // A REPEAT of the current phase is a heartbeat, not a transition. The clock for "slower than usual"
    // runs from when the step began, so restarting it on every heartbeat would hide exactly the slow
    // search the indicator exists to show — a liveness signal must not overwrite a duration.
    const same = entry.phase === phase;
    if (entry.phase === "approval" && !same) entry.approvalMs += when - entry.phaseAt;
    entry.phase = phase;
    if (!same) entry.phaseAt = when;
    toolRunning = phase === "approval" ? "Waiting for your approval…" : `${PHASE_TEXT[phase][0].toUpperCase()}${PHASE_TEXT[phase].slice(1)}…`;
    updateActivity();
    paintProgress(entry);
  }
  // One clock for every running search, rather than a timer each that could outlive its card.
  setInterval(() => {
    for (const e of cards.values()) if (!e.done && e.startedAt) paintProgress(e);
    paintActivityTime();
  }, 500);

  // ── search numbers, in the order the searches appear on the page ──
  //
  // The extension numbers a search when it COMPLETES, so parallel searches came back numbered "4, 5, 3, 7, 6" down
  // the page and in the index, and a running one read plain "Search" (21 Oct audit). The page numbers what it
  // shows, in the order it shows it: each card from the moment it appears, a survey's queries when the survey
  // returns them, and a search that was not sent gives its number back. The extension's number stays the key that
  // "also in" references use; `shownNo` turns it into the number on screen.
  const shownByNo = new Map();          // the extension's search number → the number shown
  const shownNo = (no) => shownByNo.get(no) || no;
  function renumber() {
    let n = 0;
    shownByNo.clear();
    for (const e of cards.values()) {
      if (e.deep) {
        for (const leg of e.legs || []) {
          if (!leg.searchNo) continue;
          leg.shown = ++n;
          shownByNo.set(leg.searchNo, n);
          leg.paint();
        }
        continue;
      }
      e.shown = e.failed ? 0 : ++n;
      if (e.searchNo && e.shown) shownByNo.set(e.searchNo, e.shown);
      e.title.textContent = e.shown ? `🔍 Sealed patent search ${e.shown}` : "🔍 Sealed patent search";
      if (e.outline) e.outline.which.textContent = e.shown ? `Search ${e.shown}` : "Search";
    }
  }

  // "Also in" names the earlier search by what it was about, not by a number you would have to go and look up.
  // A number is what is left only when the earlier search is not on this page.
  const searchesByNo = new Map();       // search number → its card entry
  function shortAbout(no, max = 42) {
    const e = searchesByNo.get(no);
    const about = e && e.about ? e.about : "";
    if (!about) return `search ${shownNo(no)}`;
    return `‘${about.length > max ? `${about.slice(0, max - 1).trimEnd()}…` : about}’`;
  }
  // Where the press did NOT reach, said plainly, from facts the record already holds. This is the
  // deliberate alternative to a second autonomous turn: ruled with sealed-research on 24 Sep, an adaptive
  // turn is gated on counsel AND on a change in the shape of the approval — a press-time approval cannot
  // cover queries that do not exist yet. Reporting the gap makes the professional the second turn, so no
  // query is ever sent that they could not see coming.
  function deepCoverage(d) {
    const legs = d.legs || [];
    const empty = legs.filter((l) => l.status === "empty");
    // "Added nothing new", NOT "one family": collapsing siblings needs the family map, which lives on the
    // search side. Guessing family from publication numbers misses the cross-jurisdiction siblings that are
    // most of the duplication, so claim the weaker thing that is actually computed.
    const spent = legs.filter((l) => l.status === "ok" && l.added === 0);
    if (!empty.length && !spent.length) return null;
    const box = el("div", "deep-coverage");
    if (empty.length) {
      box.append(el("div", "", `${empty.length} ${empty.length === 1 ? "query" : "queries"} found nothing: `
        + empty.map((l) => l.feature).join("; ") + "."));
    }
    if (spent.length) {
      box.append(el("div", "", `${spent.length} found only documents the other queries had already returned: `
        + spent.map((l) => l.feature).join("; ")
        + " — that part of the description is covered by what you already have, not unsearched."));
    }
    box.append(el("div", "sub", "Marking a document relevant makes the next deep search walk outward from "
      + "it, so pressing again after marking searches differently rather than repeating this."));
    return box;
  }

  function seenIn(no) {
    const e = searchesByNo.get(no);
    const tag = el("span", "seen", `also in ${shortAbout(no)}`);
    if (e && e.about) tag.title = `Also returned by search ${shownNo(no)}: ${e.about}`;
    return tag;
  }

  function toolStart(ev) {
    hideWelcome();
    const s = stick();
    if (ev.tool === "suggest_next_steps") {
      return;
    }
    if (ev.tool === "deep_prior_art_search") {
      // One press, several sealed searches. Built like a search card and NOT a special case: it folds, it
      // is keyed the way the bridge keys events, and it goes in the outline. The first version keyed it on
      // `ev.toolCallId`, which the bridge does not send — so the card was stored under `undefined`, never
      // found again, and sat on "planning the queries…" while six queries ran and finished behind it.
      const a = ev.args || {};
      const card = el("div", "card");
      const sub = el("span", "sub", "planning the queries…");
      const title = el("span", "title", "🔍 Deep prior-art survey");
      const qline = String(a.text || "").replace(/\s+/g, " ").trim();
      // Named by WHAT IT SEARCHED, the parts of the description its queries covered, once it says; until then by
      // what it is doing. Quoting the opening of the disclosure made every survey's head and index row read the
      // same (21 Oct audit). The description it was given stays in the body.
      const what = el("span", "what", "");
      what.hidden = true;
      const notes = el("span", "notes", "");
      notes.hidden = true;
      const toggle = el("button", "card-toggle", "▾");
      toggle.type = "button";
      toggle.setAttribute("aria-expanded", "true");
      toggle.setAttribute("aria-label", "Collapse this survey");
      const head = el("div", "card-head", toggle, title, what, sub, notes);
      card.append(head);
      const body = el("div", "card-body");
      if (qline) body.append(el("div", "card-query", qline.length > 320 ? `${qline.slice(0, 320)}…` : qline));
      card.append(body);
      const t0 = ev.at || serverNow();
      const entry = { card, sub, title, what, body, toggle, head, notes, keys: [], collapsed: false, byUser: false,
                      startedAt: t0, phase: "verifying", phaseAt: t0, approvalMs: 0, done: false, deep: true, legs: [] };
      const flip = (e) => { if (e) e.stopPropagation(); setCollapsed(entry, !entry.collapsed, true); };
      toggle.addEventListener("click", flip);
      head.addEventListener("click", (e) => {
        const sel = window.getSelection && window.getSelection();
        if (sel && !sel.isCollapsed && head.contains(sel.anchorNode)) return;
        flip(e);
      });
      autoCollapse();
      log.append(card);
      cards.set(ev.call, entry);
      setCollapsed(entry, true);
      entry.about = "deep survey";
      outlineAdd({ kind: "search", el: card, label: "Deep survey", detail: "choosing what to search…", entry });
      return;
    }
    if (ev.tool === "prior_art_search") {
      const a = ev.args || {};
      const card = el("div", "card");
      const sub = el("span", "sub", "checking the search machine…");
      const title = el("span", "title", "🔍 Sealed patent search");
      // The head is what you read, since a card now starts folded: it always says what was searched — a search
      // with no feature name used to show nothing here — and has a line of notes for the results.
      const qline = String(a.text || "").replace(/\s+/g, " ").trim();
      const what = el("span", "what", a.feature ? `feature: ${a.feature}`
        : a.like ? `documents like ${String(a.like).toUpperCase()}`
        : `“${qline.length > 110 ? `${qline.slice(0, 109).trimEnd()}…` : qline}”`);
      const notes = el("span", "notes", "");
      notes.hidden = true;
      // A real button carries the state for a screen reader and the keyboard; the whole head is also a
      // click target, because a 12px chevron is not one.
      const toggle = el("button", "card-toggle", "▾");
      toggle.type = "button";
      toggle.setAttribute("aria-expanded", "true");
      toggle.setAttribute("aria-label", "Collapse this search");
      const head = el("div", "card-head", toggle, title, what, sub, notes);
      card.append(head);
      const body = el("div", "card-body");
      const q = String(a.text || "");
      if (q) body.append(el("div", "card-query", q.length > 320 ? `${q.slice(0, 320)}…` : q));
      card.append(body);
      // Timed from the SERVER's stamp on the event: a reload replays history, and a clock started on receipt
      // would restart every running search at zero.
      const t0 = ev.at || serverNow();
      const entry = { card, sub, title, body, toggle, head, notes, keys: [], collapsed: false, byUser: false,
                      startedAt: t0, phase: "verifying", phaseAt: t0, approvalMs: 0, done: false,
                      bucket: bucketOf(a) };
      const flip = (e) => { if (e) e.stopPropagation(); setCollapsed(entry, !entry.collapsed, true); };
      toggle.addEventListener("click", flip);
      // Clicking the head also folds — but NOT when you were selecting its text. Dragging across the
      // query to copy it ended with the card slamming shut, which is the same click doing two jobs.
      head.addEventListener("click", (e) => {
        const sel = window.getSelection && window.getSelection();
        if (sel && !sel.isCollapsed && head.contains(sel.anchorNode)) return;
        flip(e);
      });
      // Folded from the start (Henry, 19 Sep: "by default, could you not even expand the search results frames,
      // just update within the compacted view what needs to be"). The head carries the progress, what was
      // searched, the counts and how the results overlap earlier searches; you open a card to read or mark its
      // documents. Two exceptions stand: a refusal opens itself, and a card you opened stays open.
      autoCollapse();
      log.append(card);
      cards.set(ev.call, entry);
      setCollapsed(entry, true);
      // What this search was ABOUT, in the words it was run with — how it is named everywhere else on the
      // page (Henry, 19 Sep: "instead of 'also in search 2' let's say also in 'Routing by permission'").
      entry.about = a.feature ? String(a.feature) : a.like ? `documents like ${String(a.like).toUpperCase()}` : q.replace(/\s+/g, " ").trim();
      outlineAdd({ kind: "search", el: card, label: "Search", detail: a.feature ? `feature: ${a.feature}` : a.like ? `like ${String(a.like).toUpperCase()}` : q.slice(0, 60), entry });
      renumber();                          // numbered from the moment it appears, in page order
      toolRunning = "Searching the patent database in its sealed machine…";
    } else {
      const fn = STEP_TEXT[ev.tool];
      const step = el("div", "step", el("span", "step-dot", "·"), el("span", "", fn ? fn(ev.args || {}) : `Used ${NICE_TOOL(ev.tool)}`));
      log.append(step);
      toolRunning = fn ? `${fn(ev.args || {})}…` : "Working…";
      const args = ev.args || {};
      if (ev.tool === "trademark_search") {
        tmSearches += 1;
        toolRunning = `Searching the trademark registers for “${args.name || ""}” (search ${tmSearches})…`;
      }
      if ((ev.tool === "write" || ev.tool === "edit") && /(^|\/)name-check[^/]*\.md$/.test(String(args.path || ""))) {
        reportCall = String(ev.call || "");
        reportStep = step;
        toolRunning = "Writing your report…";
      }
    }
    updateActivity();
    s();
  }

  // A CONNECTION failure must not be shown as a VERIFICATION failure. Henry, 30 Sep: a reaped test
  // enclave produced "the search enclave did not verify (… no valid offer (URLError))" — a trust verdict
  // about a machine that was not there. The composed text still carries the "did not verify" prefix, so
  // these branches REPLACE it rather than appending to it; the raw text stays one click away as detail.
  //
  // Ordering matters: "nothing answered" is checked BEFORE the verification branch, because the composed
  // string contains both and the first match wins. The verifier now says which of the two happened.
  // AN OUTAGE IS NOT A REFUSAL (0.9.124 test): the machine was not reached, so the card is neutral, not red.
  // The first two phrases are the extension's own line for it, the last two the verifier's.
  function searchWasOffline(text) {
    const t = String(text || "").toLowerCase();
    return t.includes("offline right now") || t.includes("nothing answered") || t.includes("no connection");
  }
  function plainRefusal(text) {
    const t = String(text || "").toLowerCase();
    if (t.includes("declined")) return "You didn't allow this search, so nothing was sent.";
    if (searchWasOffline(t))
      return "Patent search is offline right now, so this search was not sent to the search machine. Try again when it is back.";
    if (t.includes("did not answer") || t.includes("unreachable") || t.includes("timed out"))
      return "The search machine isn't answering, so nothing was sent. It may not be running right now.";
    // Something WAS listening and its answer was not a usable offer — that is trust-relevant, and the
    // wording says so rather than blaming the connection.
    if (t.includes("not with an offer") || t.includes("not with a usable offer"))
      return "Something answered at that address but it is not a sealed search machine, so nothing was sent.";
    if (t.includes("did not verify"))
      return "The search machine could not be verified, so nothing was sent.";
    return `The search was not sent: ${text}`;
  }

  // Parallel requests slip together: one line with a count, not a column of identical lines (19 Sep: ten in a
  // row). A card's slip joins a slip line in the same run of search cards, looking both ways: parallel searches
  // each put their card in first and their answers come back in any order, so the slip line can sit several
  // cards away. The run ends at anything that is not a card or a slip — a message is a new moment.
  function recordSlip(card) {
    const inRun = (n) => n && n.classList && (n.classList.contains("card") || n.classList.contains("slip"));
    let near = null;
    for (const step of ["previousElementSibling", "nextElementSibling"]) {
      for (let n = card[step]; !near && inRun(n); n = n[step]) if (n.classList.contains("slip")) near = n;
    }
    if (near) {
      near.slipCount = (near.slipCount || 1) + 1;
      near.querySelector(".slip-count").textContent = ` (${near.slipCount} requests)`;
      card.remove();
      return near;
    }
    const line = el("div", "step slip", el("span", "step-dot", "·"),
      el("span", "", "The assistant's search request was malformed, so nothing was sent."), el("span", "slip-count", ""));
    card.replaceWith(line);
    return line;
  }

  // The report is on the matter page, which the founder left to come here: say it is ready and take them there
  // (UX review, 22 Oct: the session said "saved to name-check.md" with no way to it).
  // On a name check the founder's screen is the conversation: the panel shows its verdict card and opens on
  // request (UX review, 22 Oct: it took a third of the screen during the whole wait).
  function foldTrust() {
    const t = $("trust");
    if (!t || t.querySelector(".trust-unfold")) return;
    t.classList.add("folded");
    const b = el("button", "link small trust-unfold", "Details: what was checked");
    b.type = "button";
    b.addEventListener("click", () => {
      const folded = t.classList.toggle("folded");
      b.textContent = folded ? "Details: what was checked" : "Hide the details";
    });
    $("trust-body").after(b);
  }

  function reportReady() {
    if (document.querySelector(".report-ready")) return;
    const open = el("button", "primary", "Open the report");
    open.type = "button";
    open.addEventListener("click", () => goHome(matterRoute(matterId)));
    const card = el("div", "report-ready card-note",
      el("b", "", "Your report is ready. "),
      "It lists the registered marks that resemble each name, and the questions to take to a trademark professional. ",
      open);
    log.append(card);
    // Bring it into view (video team, 22 Oct: on a phone it landed below the fold and nothing scrolled to it), and
    // say it where the eye already is.
    try { card.scrollIntoView({ block: "center", behavior: "smooth" }); } catch (_) { /* not essential */ }
    toast("Your name-check report is ready.", "info");
  }

  // THE REPORT IS READY WHEN THE TURN IS OVER, not when the file is first written. rc 0.9.125 (shot 16): the card
  // said "the report itself is complete" over a first draft the assistant then rewrote. A write only notes that
  // the report exists; the card comes when the assistant has settled with nothing left running.
  function reportWriteEnded(ok) {
    if (ok) reportWritten = true;
  }
  function reportTurnSettled() {
    if (!reportWritten || toolRunning || reportCall) return;
    reportWritten = false;
    reportReady();
  }

  function toolEnd(ev) {
    toolRunning = "";
    updateActivity();
    if (reportCall && ev.call === reportCall) {
      reportCall = "";
      reportWriteEnded(ev.ok !== false);
      // A draft the app refused because it did not match the searches (rc 0.9.125, D2) was never written: the line
      // says what happened, in neutral words, and the corrected write that follows says "Wrote".
      if (ev.ok === false && reportStep && reportStep.lastChild) reportStep.lastChild.textContent = "Checked the report against the searches";
      reportStep = null;
    }
    if (ev.tool === "suggest_next_steps") {
      const steps = ev.ok && ev.details && Array.isArray(ev.details.steps) ? ev.details.steps : [];
      assistantSteps = steps.map(String).filter((t) => t && !/^[\/!]/.test(t)).slice(0, 4);
      renderSteps();
      return;
    }
    if (ev.tool === "deep_prior_art_search") {
      const e = cards.get(ev.call);
      if (!e) return;
      e.done = true;
      e.sub.classList.remove("slow");
      const d = ev.details || {};
      // Remember what this press was made from, so the guaranteed row below stops offering a press that
      // would put the same queries. A press that FAILED, or that the tool refused as an identical repeat,
      // must not arm this: the first did not cover these marks, and the second did not happen at all.
      if (ev.ok && !d.repeat && d.sent) deepMarksAtLastPress = deepMarksKeyHere();
      renderResultsPanel();        // the deep search just finished: the list is now worth showing
      const keep = stick();
      // The head carries what you read while it is FOLDED; the body carries what you open it for. Putting
      // the whole result in `sub` — which lives in the head — meant a folded card either said nothing or
      // spilled the lot into its own title bar.
      if (!ev.ok) {
        // An outage is not a failure, and the tool's text for it is addressed to the MODEL ("Do not search
        // again: tell the user…", 0.9.125 re-test): show the plain line instead, in the neutral style.
        const offline = searchWasOffline(ev.text);
        e.sub.textContent = offline ? "patent search is offline" : "the survey did not complete";
        e.sub.classList.add(offline ? "off" : "warn");
        if (e.outline) e.outline.text.textContent = offline ? "offline" : "did not complete";
        clear(e.body);
        e.body.append(offline ? el("div", "card-note off", plainRefusal(ev.text))
          : el("div", "warn", String(ev.text || "the deep survey did not complete")));
        setCollapsed(e, false, false);          // a refusal opens itself, as a search's does
      } else {
        e.sub.textContent = "";
        e.notes.hidden = false;
        e.notes.textContent = `${d.sent}/${d.planned} queries · ${d.documents} documents`;
        // WHICH ROUND. A second press that looks identical to the first is how an autonomous survey reads
        // as a repeat; the round, and the reason the assistant gave for it, are what make it legible.
        e.title.textContent = d.generation > 1
          ? `🔍 Deep prior-art survey · round ${d.generation} of ${d.of || d.generation}`
          : `🔍 Deep prior-art survey`;
        clear(e.body);
        // `.card-body` carries no padding of its own — in an ordinary search card every child brings its
        // own (`.card-query`, `.doc`, `.card-foot`). Bare divs appended here sat flush against the border.
        e.body.append(el("div", "deep-summary",
          el("div", "", `${d.sent} of ${d.planned} sealed queries completed — ${d.documents} distinct documents.`),
          // WHY it was this size: the count alone reads as the search having given up, and the reasons are
          // the part the professional can act on.
          el("div", "sub", `It put ${d.planned} of a possible ${d.cap}. ${(d.notes || []).join("; ")}.`),
          // The assistant's own reason for a composed round, shown to the professional rather than kept in
          // the record: these are the queries nobody read before they were sent, so the one thing owed is
          // an account of why they were.
          d.because ? el("div", "deep-because", `Why this round: ${d.because}`) : null,
          deepCoverage(d)));
        for (const leg of d.legs || []) {
          const mark = leg.status === "ok" ? "·" : leg.status === "empty" || leg.status === "asia_only" ? "–" : "✗";
          // A leg that returns ten documents the other legs already returned looks like the strongest leg
          // in the press when only the hit count is shown. What it ADDED is the number that says whether
          // this part of the description was reached by anything else.
          const added = leg.added;
          const contributed = typeof added === "number"
            ? (added === 0 ? ", none new" : ` (${added} new)`) : "";
          const count = leg.status === "ok" ? `${leg.hits} document(s)${contributed}`
            : leg.status === "empty" ? "nothing returned"
            // no US/EP/WO ranking ran for this leg, and its separate list has rows: it did not find nothing
            : leg.status === "asia_only" ? "no US/EP/WO ranking ran; see its separate list"
            : (leg.why || "did not complete");
          // A press puts up to eight searches, each with ten documents and its own marking controls. Opened
          // all at once that is most of a screen per leg and the SHAPE of the survey — which parts of the
          // description were reached, and by what — is somewhere inside it. So a leg folds, and starts
          // folded: the card opens as a readable list of what was put, and a leg opens when it is asked
          // for. Henry, 25 Sep: "they should stay collapsed in the beginning and only expand when clicked".
          const block = el("div", `deep-leg ${leg.status} folded`);
          const legBody = el("div", "deep-leg-body");
          const head = el("button", "deep-leg-head", "");
          head.type = "button";
          // Its number is the one renumber() gives it, in page order; the extension's is only the key.
          const shownLeg = { searchNo: leg.searchNo, shown: 0, rec: null, paint: () => {
            head.textContent = `${mark} ${shownLeg.shown ? `Search ${shownLeg.shown} · ` : ""}${leg.feature} — ${count}`;
            if (shownLeg.rec) shownLeg.rec.which.textContent = shownLeg.shown ? `Search ${shownLeg.shown}` : "Search";
          } };
          e.legs.push(shownLeg);
          shownLeg.paint();
          if (leg.searchNo) searchesByNo.set(leg.searchNo, { about: leg.feature || leg.about || "" });
          head.setAttribute("aria-expanded", "false");
          const setLeg = (open) => {
            block.classList.toggle("folded", !open);
            head.setAttribute("aria-expanded", String(open));
          };
          head.addEventListener("click", () => setLeg(block.classList.contains("folded")));
          block.append(head, legBody);
          if (leg.about) legBody.append(el("div", "deep-leg-about", `“${leg.about}”`));
          // A leg IS an ordinary sealed search, so it gets what one gets: its documents, and the controls
          // to mark them. Listing a count and calling that a trace gave the outline nowhere to arrive.
          const docs = leg.docs || [];
          if (docs.length) {
            const list = el("ol", "docs");
            const [_llo, _lhi] = scoreRange(docs);
            docs.forEach((doc, idx) => {
              const keyNo = String(doc.key || "");
              const title = el("div", "dtitle", String(doc.title || ""));
              const row = el("li", "doc",
                el("span", "rank", String(idx + 1)),
                relBar(doc.score, _llo, _lhi),
                el("div", "", docLink(keyNo), doc.year ? el("span", "year", String(doc.year)) : null,
                  doc.alsoIn ? seenIn(doc.alsoIn) : null, title),
                markButtons(keyNo, e.card));
              title.addEventListener("click", () => row.classList.toggle("open"));
              list.append(row);
            });
            legBody.append(list);
          }
          // The leg's own Asian list, under its documents and apart from them (nothing on an older index).
          const legNotRun = mainNotRunNote(leg);
          if (legNotRun) legBody.append(legNotRun);
          const legAsia = asiaSection(leg);
          if (legAsia) legBody.append(legAsia);
          for (const legSide of sideSections(leg)) legBody.append(legSide);
          e.body.append(block);
          // The outline points at THIS leg, not at the card: being sent to the top of a six-search card is
          // not arriving at search 5.
          if (leg.about) {
            // The outline must OPEN the leg, not only scroll to it. Being sent to a folded block is the
            // same nothing-happened as being sent to a folded card, which this already handles one level
            // up — and Henry reported exactly that symptom on 24 Sep, before legs could fold at all.
            const own = e.outline;            // a leg's row must not take over the survey's own
            shownLeg.rec = outlineAdd({ kind: "search", el: block, entry: e, open: () => setLeg(true), label: "Search",
                         detail: `${leg.about.slice(0, 54)}${leg.about.length > 54 ? "…" : ""}` });
            e.outline = own;
          }
        }
        // What it searched: the parts of the description its queries covered, in the head and the index row.
        const covered = (d.legs || []).map((l) => String(l.feature || "")).filter(Boolean);
        if (covered.length) {
          const line = `${covered.length} ${covered.length === 1 ? "query" : "queries"}: ${covered.join("; ")}`;
          e.what.textContent = line.length > 110 ? `${line.slice(0, 109).trimEnd()}…` : line;
          e.what.hidden = false;
          if (e.outline) e.outline.text.textContent = line.length > 60 ? `${line.slice(0, 59).trimEnd()}…` : line;
        }
        renumber();
        e.body.append(el("div", "card-foot", "These are the combined results of separate queries, not a "
          + "merged ranking: the same invention can appear more than once under different publication "
          + "numbers. Mark what matters — the next deep search walks outward from what you marked."));
      }
      // The guaranteed deep row is decided from what the last press was made from, which has just changed.
      // Without this the flag moves and nothing repaints: the row would keep offering a repeat until some
      // unrelated event happened to redraw it, which is how this looked correct in the code and wrong on
      // the screen.
      renderSteps();
      keep();
      return;
    }
    if (ev.tool !== "prior_art_search") return;
    const entry = cards.get(ev.call);
    if (!entry) return;
    const { card, sub, title, body } = entry;
    entry.done = true;                  // the clock stops; the bridge records the wait for the statistics
    sub.classList.remove("slow");
    if (ev.details && ev.details.searchNo) {
      entry.searchNo = ev.details.searchNo;
      searchesByNo.set(entry.searchNo, entry);
    }
    const d = ev.details || {};
    const s = stick();
    // The assistant's own parameter slip (no text, or `like` on a document it never got back): nothing was
    // verified or sent, and it retries. Say so quietly instead of showing a red refusal the professional
    // might read as a problem with the search machine. Any other failure keeps the red card.
    const slip = /needs a self-contained description|was not returned by (a|any) search|Validation failed for tool/.test(String(ev.text || ""));
    if (!ev.ok && slip) {
      recordSlip(card);
      cards.delete(ev.call);
      outlineDrop(entry);          // the card is gone; an index row pointing at a detached node goes nowhere
      renumber();                  // …and so is its number
      return;
    }
    if (!ev.ok || !d.ok) {
      sub.textContent = "not sent";
      body.append(el("div", `card-note ${searchWasOffline(ev.text || d.refusal) ? "off" : "bad"}`, plainRefusal(ev.text || d.refusal)));
      setCollapsed(entry, false);                 // a refusal is short and worth reading; never fold it away
      entry.failed = true;
      renumber();                                 // not sent, so not a search: its number goes to the next one
      outlineUpdate(entry, "not sent");
      s();
      return;
    }
    const docs = Array.isArray(d.docs) ? d.docs : [];
    const again = docs.filter((d) => d.alsoIn).length;
    entry.fresh = docs.length - again;
    entry.overlap = new Map();                       // earlier search number → how many of these it returned too
    for (const doc of docs) if (doc.alsoIn) entry.overlap.set(doc.alsoIn, (entry.overlap.get(doc.alsoIn) || 0) + 1);
    if (d.testRoots) body.append(el("div", "card-note warn", "TEST machine: checked against test keys, not a real verification."));
    else body.append(el("div", "card-note", `🔒 ${d.ours ? "InferRoute's sealed search machine" : "Sealed search machine"}, checked just before the search. Only that machine could read the query.`));
    const list = el("ol", "docs");
    const [_lo, _hi] = scoreRange(docs);
    docs.forEach((doc, idx) => {
      const keyNo = String(doc.key || "");
      const title = el("div", "dtitle", String(doc.title || ""));
      const keyEl = docLink(keyNo);
      const row = el("li", "doc",
        el("span", "rank", String(idx + 1)),
        relBar(doc.score, _lo, _hi),
        el("div", "", keyEl, doc.year ? el("span", "year", String(doc.year)) : null,
          doc.alsoIn ? seenIn(doc.alsoIn) : null, title),
        markButtons(keyNo, card));
      title.addEventListener("click", () => row.classList.toggle("open"));
      list.append(row);
    });
    body.append(list);
    body.append(el("div", "card-foot", "Mark what matters: saved as you click, kept with the matter. The assistant can read your marks to steer its next searches, but can't make or change them. A search finds related documents; it doesn't prove novelty. The bar shows how strongly each one matched RELATIVE TO THE OTHERS IN THIS SEARCH — a search returns the best it found, not only the ones worth reading, so a short bar means this one was among the weakest here, not that it is irrelevant."));
    // After the ranking and its footnote, never inside it: the Asian list, and what the search could not reach (asia index only).
    const notRun = mainNotRunNote(d);
    if (notRun) body.append(notRun);
    const asia = asiaSection(d);
    if (asia) body.append(asia);
    for (const side of sideSections(d)) body.append(side);
    if (docs.some((d) => marks.get(String(d.key)) === "relevant")) offerDeeper(card);
    entry.keys = docs.map((doc) => String(doc.key || ""));
    entry.titles = new Map(docs.map((doc) => [String(doc.key || ""), String(doc.title || "")]));
    entry.n = docs.length;
    renumber();                          // the extension's number is known now: "also in" references can be shown
    renderResultsPanel();                // a search's documents just landed; the panel is keyed off cards
    refreshCardSummary(entry);
    outlineUpdate(entry, "");            // the description stays; the count lives in the card head
    renderMarkSteps();                   // a search now exists, so "summarise what they surfaced" makes sense
    s();
  }

  // Two clocks on the activity bar (Henry, 19 Sep: "a timer, so we know when it started processing something
  // new"): how long the CURRENT step has run — it restarts whenever the assistant moves on to something new,
  // thinking, a search, a prompt for you — and, once that differs, how long since you asked. Both from the
  // server's stamps on the events, so a reload shows the true times instead of starting again at zero.
  let turnAt = null;                    // when the assistant took up your message
  let stepAt = null;                    // when the step now on the bar began
  let stepText = "";
  let lastEventAt = null;               // the stamp of the event being handled
  function fmtWhole(ms) {
    const s = Math.max(0, Math.floor(ms / 1000));
    return s < 60 ? `${s} s` : `${Math.floor(s / 60)} min ${String(s % 60).padStart(2, "0")} s`;
  }
  function paintActivityTime() {
    const t = $("activity-time");
    if ($("activity").hidden || stepAt === null) { t.textContent = ""; return; }
    const now = serverNow();
    const whole = turnAt !== null && stepAt - turnAt > 1000 ? ` · ${fmtWhole(now - turnAt)} since you asked` : "";
    t.textContent = `${fmtWhole(now - stepAt)}${whole}`;
  }
  function updateActivity() {
    const a = $("activity");
    a.hidden = !(busy || toolRunning) || ended || stalled;
    const text = toolRunning || "The assistant is working…";
    if (text !== stepText) { stepText = text; stepAt = lastEventAt || serverNow(); }
    $("activity-text").textContent = text;
    paintActivityTime();
    $("input").placeholder = stalled ? "Stop the current attempt before sending anything else."
      : busy ? "The assistant is working. Anything you send now is delivered when it finishes."
      : "Ask the assistant about this matter…";
    $("stop").hidden = !busy || ended || stalled;
  }

  // The assistant has said nothing at all for two minutes, mid-answer. Say that plainly — a spinner that
  // never stops is a worse answer than bad news — and give both real ways forward. Nothing here is lost:
  // every search and mark is already recorded with the matter on this computer.
  function showStalled(on, seconds) {
    stalled = on;
    const box = $("stalled");
    box.hidden = !on || ended;
    clear(box);
    updateActivity();
    if (!on || ended) return;
    const mins = Math.max(1, Math.round((Number(seconds) || 120) / 60));
    box.append(el("div", "stalled-title", "The assistant has stopped answering."));
    box.append(el("p", "", `Nothing has come back from the sealed AI machine for ${mins} minute${mins === 1 ? "" : "s"}, `
      + "part-way through an answer. This is a fault on our side, not something you did."));
    box.append(el("p", "sub", "Your searches and your marks are already saved with the matter, and the record can "
      + "still be exported. Starting again costs you the last answer only."));
    const row = el("div", "row");
    const stop = el("button", "primary", "Stop this attempt and carry on");
    const finish = el("button", "ghost", "End the session and keep the record");
    stop.type = finish.type = "button";
    stop.addEventListener("click", async () => {
      stop.disabled = true;
      stop.textContent = "Stopping…";
      let settled = false;
      try { settled = (await api("/api/abort", {})).settled === true; } catch (_) { settled = false; }
      if (settled) { showStalled(false); toast("Stopped. You can ask again.", "info"); return; }
      stop.hidden = true;
      box.append(el("p", "warn", "It would not stop. Ending the session is the way out — the matter keeps "
        + "everything, and you can start another session on it straight away."));
    });
    finish.addEventListener("click", () => endSession(finish));
    row.append(stop, finish);
    box.append(row);
  }

  // Write the invention without leaving the session: the file lives in the matter's folder on this computer,
  // and being told a path to go and edit is not an answer when the assistant is waiting for it.
  // ── a name check without "what the product is" ─────────────────────────────────────────────────────────
  // The notes are written by the home page in three headed blocks (home.js composeNameNotes); these heads are the
  // same strings. Notes written some other way are left alone: the page cannot tell what is missing from them.
  const NOTE_HEADS = { product: "The product, in one or two sentences:", markets: "Where you will sell it (for example France, the EU, the US):" };
  const ASKS_CLASSES = /\b(which|what)\s+(nice\s+|trade ?mark\s+)?class/i;
  let productMissing = false;
  function productBlock(text) {
    const t = String(text || "");
    const a = t.indexOf(NOTE_HEADS.product);
    if (a < 0) return null;
    const b = t.indexOf(NOTE_HEADS.markets, a);
    return { start: a + NOTE_HEADS.product.length, end: b < 0 ? t.length : b, value: t.slice(a + NOTE_HEADS.product.length, b < 0 ? undefined : b).trim() };
  }
  async function readProductMissing() {
    try { const blk = productBlock((await api("/api/disclosure")).text); return Boolean(blk && !blk.value); }
    catch (_) { return false; }
  }
  // Starting words, not answers: each puts the beginning of a sentence in the box for the person to finish.
  const PRODUCT_STARTS = [["An app", "An app that "], ["Online software or a website", "Online software that "],
    ["A physical product", "A physical product: "], ["A service", "A service that "]];
  async function productDialog(thenSend) {
    let current = "";
    try { current = (await api("/api/disclosure")).text; } catch (e) { toast(e.message, "error"); return; }
    const box = document.createElement("textarea");
    box.rows = 3;
    box.placeholder = "A reusable water bottle with a built-in filter and a hydration-tracking app.";
    const starts = el("div", "row product-starts");
    for (const [label, words] of PRODUCT_STARTS) {
      const b = el("button", "ghost small", label);
      b.type = "button";
      b.addEventListener("click", () => {
        if (!box.value.trim() || PRODUCT_STARTS.some(([, w]) => box.value === w)) box.value = words;
        box.focus(); box.setSelectionRange(box.value.length, box.value.length);
      });
      starts.append(b);
    }
    const err = el("p", "form-error");
    const save = el("button", "primary", thenSend ? "Save and ask" : "Save");
    const cancel = el("button", "ghost", "Cancel");
    save.type = cancel.type = "button";
    cancel.addEventListener("click", () => { $("dialog").hidden = true; showNextDialog(); });
    save.addEventListener("click", async () => {
      const v = box.value.trim();
      if (!v || PRODUCT_STARTS.some(([, w]) => v === w.trim())) { err.textContent = "Say in a sentence what the product is or does."; box.focus(); return; }
      const blk = productBlock(current);
      const text = blk ? `${current.slice(0, blk.start)}\n${v}\n\n${current.slice(blk.end)}`
        : `${current.replace(/\s*$/, "")}\n\n${NOTE_HEADS.product}\n${v}\n`;
      try {
        await api("/api/disclosure", { text });
        productMissing = false;
        $("dialog").hidden = true;
        showNextDialog();
        const line = $("disclosure-line");
        line.classList.remove("warn");
        line.textContent = "The assistant reads your names and what the product is, then searches each name on this computer and writes your report.";
        for (const n of Array.from(document.querySelectorAll(".disclosure-actions"))) n.remove();
        if (thenSend) send(thenSend); else toast("Saved to your notes. Ask which classes it falls in when you are ready.", "info");
      } catch (e) { err.textContent = e.message; }
    });
    $("dialog-title").textContent = "What the product is";
    const body = $("dialog-body");
    clear(body);
    body.append(el("p", "", "Trademark classes follow what the product is and what it does, so this is needed to choose them. One or two sentences; it is saved in your notes on this computer."),
      starts, box, err);
    const actions = $("dialog-actions");
    clear(actions);
    actions.append(cancel, save);
    $("dialog").hidden = false;
    setTimeout(() => box.focus(), 0);
  }

  async function disclosureDialog() {
    let current = "";
    try { current = (await api("/api/disclosure")).text; } catch (e) { toast(e.message, "error"); return; }
    const box = document.createElement("textarea");
    box.rows = 14;
    box.value = current;
    box.placeholder = "Describe the invention in plain technical terms.";
    const err = el("p", "form-error");
    const save = el("button", "primary", "Save");
    const cancel = el("button", "ghost", "Cancel");
    save.type = cancel.type = "button";
    cancel.addEventListener("click", () => { $("dialog").hidden = true; showNextDialog(); });
    save.addEventListener("click", async () => {
      try {
        const r = await api("/api/disclosure", { text: box.value });
        $("dialog").hidden = true;
        showNextDialog();
        toast(`Disclosure saved (${r.words} words). Ask for a prior-art survey when you are ready.`, "info");
        const line = $("disclosure-line");
        line.classList.remove("warn");
        line.textContent = `The disclosure is in the matter folder: disclosure.md, ${r.words} words.`;
        for (const n of Array.from(document.querySelectorAll(".disclosure-actions"))) n.remove();
      } catch (e) { err.textContent = e.message; }
    });
    $("dialog-title").textContent = "Disclosure";
    const body = $("dialog-body");
    clear(body);
    body.append(el("p", "", "The invention, as the assistant will read it. It is kept on this computer; what the assistant sends is sealed to the verified machine it goes to."), box, err);
    const actions = $("dialog-actions");
    clear(actions);
    actions.append(cancel, save);
    $("dialog").hidden = false;
    setTimeout(() => box.focus(), 0);
  }

  // ── dialogs (the approval before a search) ──
  let openDialog = null;
  // Prompts from the assistant wait in line. The page has ONE dialog, and a second prompt used to REPLACE the
  // first on screen — and a prompt nobody can see is a search that waits for ever. 19 Sep, caught by the
  // event recorder: five parallel searches raised five approval prompts within 10 ms; the last was answered
  // and ran at once; the other four hung at "waiting for your approval" with nothing left to click. The same
  // shape was the unexplained stall of 18 Sep.
  const dialogQueue = [];
  function queueDialog(ev) {
    if ((openDialog && openDialog.id === ev.id) || dialogQueue.some((d) => d.id === ev.id)) return;
    dialogQueue.push(ev);
    showNextDialog();
  }
  function showNextDialog() {
    // One at a time — and not over the disclosure editor, which borrows the same dialog.
    if (openDialog || !$("dialog").hidden || ended) return;
    const next = dialogQueue.shift();
    if (next) showDialog(next);
  }
  function dropDialog(id) {
    const i = dialogQueue.findIndex((d) => d.id === id);
    if (i >= 0) dialogQueue.splice(i, 1);
    if (openDialog && openDialog.id === id) { $("dialog").hidden = true; openDialog = null; showNextDialog(); }
  }
  function showDialog(ev) {
    openDialog = ev;
    $("dialog-title").textContent = ev.title || "The assistant needs your answer";
    const body = $("dialog-body");
    clear(body);
    // The approval message is plain text from this computer's extension. Show the quoted search text as a
    // quote and the technical line small; everything else as paragraphs.
    const lines = String(ev.message || "").split("\n");
    let para = [];
    const flush = () => { if (para.length) { body.append(el("p", "", para.join(" "))); para = []; } };
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      if (!line) { flush(); continue; }
      // The quoted text is the exact text to be sent, in full and on as many lines as it has (21 Oct audit: it was
      // cut with "…" although Help promises the exact text). It ends at a line closing the quote that is followed by
      // a blank line, as the extension writes it, so a quote mark inside the text does not end it early. It goes in
      // a box that scrolls, so a long one cannot push the buttons off the screen.
      if (/^"/.test(line)) {
        const closes = (k) => (k === i ? line.length > 1 && /"$/.test(line) : /"\s*$/.test(lines[k])) && !(lines[k + 1] || "").trim();
        let end = i;
        while (end < lines.length && !closes(end)) end++;
        if (end < lines.length) {
          flush();
          const quoted = [line.slice(1), ...lines.slice(i + 1, end + 1)].join("\n").replace(/"\s*$/, "");
          const q = el("blockquote", "approval-query", quoted);
          q.tabIndex = 0;                         // scrollable by keyboard too
          body.append(q);
          i = end;
          continue;
        }
      }
      if (line.startsWith("(technical:")) { flush(); body.append(el("p", "tech-line", line)); continue; }
      para.push(line);
    }
    flush();
    const actions = $("dialog-actions");
    clear(actions);
    if (dialogQueue.length) {
      body.append(el("p", "sub", `${dialogQueue.length} more ${dialogQueue.length === 1 ? "question" : "questions"} from the assistant after this one.`));
    }
    const answer = async (payload) => {
      $("dialog").hidden = true;
      openDialog = null;
      try { await api("/api/dialog", Object.assign({ id: ev.id }, payload)); } catch (e) { toast(e.message, "error"); }
      showNextDialog();
    };
    if (ev.method === "confirm") {
      const no = el("button", "ghost", "Don't allow");
      const yes = el("button", "primary", "Allow");
      no.type = yes.type = "button";
      no.addEventListener("click", () => answer({ confirmed: false }));
      yes.addEventListener("click", () => answer({ confirmed: true }));
      actions.append(no, yes);
      setTimeout(() => yes.focus(), 0);
    } else if (ev.method === "select") {
      for (const opt of ev.options || []) {
        const b = el("button", "", String(opt));
        b.type = "button";
        b.addEventListener("click", () => answer({ value: String(opt) }));
        actions.append(b);
      }
      const cancel = el("button", "ghost", "Cancel");
      cancel.type = "button";
      cancel.addEventListener("click", () => answer({ cancelled: true }));
      actions.append(cancel);
    } else {
      const input = document.createElement("input");
      input.type = "text";
      const ok = el("button", "primary", "OK");
      const cancel = el("button", "ghost", "Cancel");
      ok.type = cancel.type = "button";
      ok.addEventListener("click", () => answer({ value: input.value }));
      cancel.addEventListener("click", () => answer({ cancelled: true }));
      actions.append(input, cancel, ok);
      setTimeout(() => input.focus(), 0);
    }
    $("dialog").hidden = false;
  }
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && openDialog) {
      const ev = openDialog;
      if (ev.local) { ev.cancel(); return; }      // the page's own question: nothing to tell the assistant
      $("dialog").hidden = true;
      openDialog = null;
      api("/api/dialog", ev.method === "confirm" ? { id: ev.id, confirmed: false } : { id: ev.id, cancelled: true }).catch(() => {});
      showNextDialog();
    }
  });

  // ── status bar ──
  const statuses = new Map();
  function renderStatus() {
    const bar = $("statusbar");
    clear(bar);
    for (const k of ["ir-model-enclave", "ir-search-enclave", "ir-enclave-lifecycle"]) {
      if (statuses.get(k)) bar.append(el("span", "", statuses.get(k)));
    }
    bar.hidden = !bar.firstChild;
  }

  // Nothing has happened for a while (probant_web.IDLE_MINUTES): the session ends in a few minutes unless the person
  // says to keep it open. Ended, it can be continued from home, so this is a reminder, not an alarm.
  function showIdle(on, endsAt) {
    const box = $("idle");
    clear(box);
    box.hidden = !on || ended;
    if (!on || ended) return;
    const mins = Math.max(1, Math.round(((Number(endsAt) || 0) - serverNow()) / 60000)) || 5;
    box.append(el("p", "", `This session ends in ${mins} minute${mins === 1 ? "" : "s"} unless you keep it open.`));
    const keep = el("button", "primary", "Keep it open");
    keep.type = "button";
    keep.addEventListener("click", async () => {
      keep.disabled = true;
      try { await api("/api/keep-open", {}); showIdle(false); }
      catch (e) { toast(e.message, "error"); keep.disabled = false; }
    });
    box.append(el("div", "row", keep));
  }

  function showEnded(summary) {
    ended = true;
    busy = false;
    stalled = false;
    $("stalled").hidden = true;
    $("idle").hidden = true;
    updateActivity();
    const box = $("ended");
    clear(box);
    const kb = (n) => `${Math.round((Number(n) || 0) / 1024)} KB`;
    const did = Number(summary.requests) > 0;
    if (summary.failed) {
      // The assistant program stopped by itself (it crashed as it started, or mid-session). Said as a failure,
      // with its cause and what to do, never as a quiet "Session closed. Nothing was asked".
      box.className = "ended failed";
      box.append(el("div", "", el("b", "", "The session didn't run. "), summary.failed.message || "The assistant stopped by itself."));
      if (did) box.append(el("div", "", `${summary.requests} request${summary.requests === 1 ? "" : "s"} reached the AI machine before it stopped. Export the record to keep what was done.`));
      wayOut(box);
      box.hidden = false;
      $("composer").hidden = true;
      $("end").hidden = true;
      $("mark-steps").hidden = true;
      return;
    }
    if (summary.reason === "idle") {
      // Ended for inactivity: one plain line, and Continue, which starts a new session from this one on the home page.
      const n = Math.round(Number(summary.idle_minutes) || 30);
      box.append(el("div", "", `This session ended after ${n} minute${n === 1 ? "" : "s"} with no activity. You can continue from it.`));
      if (HOME_LINK.test(homeUrl) && sessionSid) {
        const cont = el("button", "primary", "Continue");
        cont.type = "button";
        cont.addEventListener("click", () => goHome(`/continue/${encodeURIComponent(matterId)}/${encodeURIComponent(sessionSid)}`));
        box.append(el("div", "row ended-actions", cont));
      }
    }
    box.append(el("div", "", el("b", "", "Session closed. "),
      // Counts only, and what they mean (claims-v3, rc 0.9.125 D10): the old "plaintext that left … : 0 bytes"
      // was a hard-coded zero dressed as a measurement, and an absolute claim the product does not make.
      did ? `${summary.requests} request${summary.requests === 1 ? "" : "s"} to the AI machine · ${kb(summary.sealed_bytes)} sealed on this computer, each to the machine it checked first.`
          : "Nothing was asked in this session, so there is nothing to export."));
    // Ended for inactivity, this page's server stops a moment later (as for the home page's End): export is on the
    // matter's page in Anteriora home then, so the line pointing at the button here is left out.
    if (summary.reason !== "idle") box.append(el("div", "", did ? "Export the record to keep it (button on the right), then close this tab."
                                 : "Start another session when you are ready — a session is just a sitting, and the matter keeps everything."));
    wayOut(box);
    box.hidden = false;
    $("composer").hidden = true;
    $("end").hidden = true;
    $("mark-steps").hidden = true;
  }

  function handle(ev) {
    replaying = Boolean(openedAt && ev.at && ev.at < openedAt - 1000);
    try { handleEvent(ev); } finally { replaying = false; }
  }
  function handleEvent(ev) {
    if (ev.at) lastEventAt = ev.at;
    switch (ev.kind) {
      case "user": addUser(ev.text); break;
      case "queue_cancel": dropWaiting(ev.text, ev.index); break;
      case "busy":
        if (ev.value && !busy) takeUpQuestion();   // a new turn begins: anchor the question it answers
        busy = ev.value;
        turnAt = busy ? (ev.at || serverNow()) : null;
        if (busy) stepText = "";          // a new turn is new work, even if the bar's words are the same
        // What the assistant is shown of your marks is fixed when it takes up your message; marks after that
        // are ones it has not seen.
        if (busy) marksAtTurn = new Map(marks);
        if (busy) showThinking(); else hideThinking();
        updateActivity();
        renderSteps();
        if (!busy) reportTurnSettled();
        break;
      case "stall": showStalled(ev.value === true, ev.seconds); break;
      case "idle": if (!replaying) showIdle(ev.value === true, ev.ends_at); break;
      case "conversation_kept": $("kept-note").hidden = false; break;
      case "assistant_start": assistantStart(); break;
      case "assistant_delta": assistantDelta(ev.text); break;
      case "assistant_progress": assistantProgress(ev.what, ev.n); break;
      case "reply_redone": replyRedone(); break;
      case "reading": readingLabel = String(ev.label || ""); break;
      case "assistant_end":
        assistantEnd(ev);
        // The assistant's words about a document are attached when the turn ends, so a popup opened after
        // this shows them instead of "has not written about this document yet".
        if (docsCache.documents.length) refreshDocuments();
        break;
      case "tool_start": toolStart(ev); break;
      case "tool_end":
        toolEnd(ev);
        showThinking();                        // the gap after a card is where the doubt lives

        // A read just landed: the archive has it now, so the list can show it.
        if (ev.tool === "read_patent") refreshDocuments();
        if (ev.tool === "create_draft_matter") refreshIntakeDrafts();
        break;
      case "tool_progress": {
        const e = cards.get(ev.call);
        // A survey's position, so a press that runs for minutes shows movement rather than the same three
        // phase names. The page composes the words; only integers crossed.
        if (e && e.deep && Number.isInteger(ev.steps) && Number.isInteger(ev.step)) {
          e.step = ev.step;
          e.steps = ev.steps;
          if (!e.done) e.sub.textContent = `search ${ev.step} of ${ev.steps} — ${PHASE_TEXT[ev.phase] || "working"}…`;
        }
        setPhase(e, ev.phase, ev.at);
        break;
      }
      case "search_timing": searchTiming = ev.stats || null; break;
      case "dialog": queueDialog(ev); break;
      case "dialog_closed": dropDialog(ev.id); break;
      case "notify": toast(ev.message, ev.level); break;
      case "status": statuses.set(ev.key, ev.text); renderStatus(); break;
      case "trust": renderTrust(ev.trust); break;
      case "ended": reportTurnSettled(); showEnded(ev.summary); break;
      default: break;
    }
  }

  // ── the event stream (NDJSON over fetch, so the key rides in a header, never in a URL) ──
  let lastSeq = 0;
  async function stream() {
    while (!ended) {
      try {
        const res = await fetch(`/api/events?after=${lastSeq}`, {
          headers: { authorization: `Bearer ${key}` }, cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer",
        });
        if (res.status === 401) { showNoKey(); return; }
        const reader = res.body.getReader();
        const dec = new TextDecoder();
        let buf = "";
        for (;;) {
          const { value, done } = await reader.read();
          if (done) break;
          buf += dec.decode(value, { stream: true });
          let nl;
          while ((nl = buf.indexOf("\n")) >= 0) {
            const line = buf.slice(0, nl);
            buf = buf.slice(nl + 1);
            if (!line.trim()) continue;
            let ev;
            try { ev = JSON.parse(line); } catch (_) { continue; }
            if (ev.kind === "ping") continue;
            if (typeof ev.seq === "number") { if (ev.seq <= lastSeq) continue; lastSeq = ev.seq; }
            handle(ev);
          }
        }
      } catch (_) { /* the session may be restarting the stream; retry */ }
      if (!ended) await new Promise((r) => setTimeout(r, 1200));
    }
  }

  function showNoKey() {
    $("nokey").hidden = false;
    $("matter").hidden = true;
    $("layout").hidden = true;
    $("verdict").hidden = true;
    $("end").hidden = true;
  }

  // ── composer ──
  // Questions sent but not yet taken up. Checked BEFORE the POST, because deduplicating only the display
  // would leave the agent holding the copies and answering each one in turn.
  const outstanding = new Set();

  // A message that asks for a patent search: the page's own search buttons, or a typed request for a survey.
  function asksForSearch(t) {
    return [SURVEY, DEEP, DEEP_FOCUSED, DEEPER, LEAVE_OUT, IDEAS[1]].includes(t) || /^Find documents like /.test(t)
      || /\bprior[- ]art (survey|search)/i.test(t);
  }
  // Said BEFORE the request goes, and the person chooses: the assistant can still talk about the disclosure.
  function offlineChoice() {
    return new Promise((resolve) => {
      if (!$("dialog").hidden || openDialog) { resolve(true); return; }      // never over another question
      openDialog = { id: "search-offline", local: true, cancel: () => done(false) };
      $("dialog-title").textContent = "Patent search is offline right now";
      const body = $("dialog-body");
      clear(body);
      body.append(el("p", "", "The assistant can't search until it is back. You can still send this: the assistant "
        + "will work with what it has and tell you it could not search. Nothing is sent to the search machine while it is offline."));
      const actions = $("dialog-actions");
      clear(actions);
      const done = (v) => { $("dialog").hidden = true; openDialog = null; resolve(v); showNextDialog(); };
      const no = el("button", "ghost", "Not now");
      const yes = el("button", "primary", "Send it anyway");
      no.type = yes.type = "button";
      no.addEventListener("click", () => done(false));
      yes.addEventListener("click", () => done(true));
      actions.append(no, yes);
      $("dialog").hidden = false;
      setTimeout(() => no.focus(), 0);
    });
  }

  async function sendAuto(text) {
    if (ended) return;
    try { await api("/api/prompt", { text, auto: true }); } catch (_) { /* the person can still ask by hand */ }
  }

  async function send(text) {
    const t = String(text || "").trim();
    if (!t || ended) return;
    if (searchIsOffline && !nameSession && !readingSession && asksForSearch(t) && !(await offlineChoice())) return;
    // Which classes cannot be answered without the product, and that needs no AI to say (Henry, 15 Nov: the assistant
    // spent a turn asking for the line the notes left blank). The page asks for it here, then sends the question.
    // Re-read first: the assistant may have saved the founder's answer into the notes since the page loaded.
    if (nameSession && productMissing && ASKS_CLASSES.test(t) && (productMissing = await readProductMissing())) { productDialog(t); return; }
    // ASK ONCE. Henry, 2026-10-01, with nine queued questions of which seven were identical: clicking a
    // patent that is not yet read queues "Open <key>…", and nothing visibly happens until the assistant
    // gets to it — so the natural response is to click again. Each click was a real sealed request and a
    // real turn. The repeat is not refused silently: the copy already waiting is pointed at.
    if (outstanding.has(t)) {
      flashWaiting(t);
      toast("That one is already waiting — it is delivered when the assistant finishes.", "info");
      $("input").value = "";
      autosize();
      return;
    }
    clearNext();
    $("input").value = "";
    autosize();
    outstanding.add(t);
    try {
      await api("/api/prompt", { text: t });
    } catch (e) {
      outstanding.delete(t);
      toast(`Not sent: ${e.message}`, "error");
      $("input").value = t;
    }
  }

  function flashWaiting(text) {
    const hit = waiting.find((w) => w.text === text);
    if (!hit) return;
    hit.node.classList.add("msg-waiting-flash");
    setTimeout(() => hit.node.classList.remove("msg-waiting-flash"), 1200);
    try { hit.node.scrollIntoView({ block: "nearest" }); } catch { /* not essential */ }
  }
  function autosize() {
    const i = $("input");
    i.style.height = "auto";
    i.style.height = `${Math.min(i.scrollHeight, window.innerHeight * 0.4)}px`;
  }

  // ── This session's unit and the account's units: a button in the top bar, shown only while billing is on
  // (Henry, 17 Nov: in the bar, not a line under it). It names the kind of unit this session uses and how many are left,
  // then this matter's state in muted words; it opens the dialog with the whole story.
  // A display (probant_home.unit_info): the account service and the relay decide what a session may use.
  let sessionUnits = null, sessionUnit = null, chipWired = false;
  function explainSessionUnits() {
    $("dialog-title").textContent = "Your units";
    const body = $("dialog-body");
    clear(body);
    const long = sessionUnit && ["pending", "covered", "used_up"].includes(sessionUnit.state) ? unitStateText(sessionUnit, false) : "";
    if (long) body.append(el("h3", "", "This session"), el("p", "", long));
    for (const n of unitsExplained(sessionUnits)) body.append(n);
    body.append(el("p", "sub", "To buy units, use Buy units on the Matters page, or go to anteriora.inferroute.ai/account/buy."));
    const actions = $("dialog-actions");
    clear(actions);
    const close = document.createElement("button");
    close.type = "button"; close.className = "primary"; close.textContent = "Close";
    close.addEventListener("click", () => { $("dialog").hidden = true; showNextDialog(); });
    actions.append(close);
    $("dialog").hidden = false;
  }
  async function paintSessionUnits() {
    let got;
    try { got = await api("/api/unit"); } catch (_) { return; }
    sessionUnits = got && got.units;
    sessionUnit = got && got.unit;
    const chip = $("units-chip");
    if (!chipWired) { chip.addEventListener("click", explainSessionUnits); chipWired = true; }
    if (!sessionUnits || sessionUnits.billing !== "units") { chip.hidden = true; return; }
    const kind = (sessionUnit && sessionUnit.unit) || (nameSession ? "name_check" : "search");
    const sub = sessionUnit && ["pending", "covered", "used_up"].includes(sessionUnit.state) ? unitStateText(sessionUnit, true) : "";
    fillUnitsChip(chip, sessionUnits, sub, kind);
    chip.hidden = false;
  }

  async function init() {
    if (!key) { showNoKey(); return; }
    let s;
    try { s = await api("/api/session"); } catch (e) { showNoKey(); return; }
    clockSkew = (Number(s.now) || Date.now()) - Date.now();
    openedAt = Number(s.now) || 0;
    searchTiming = s.search_timing || null;
    searchOffered = Boolean(s.search);
    readingSession = s.mode === "intake";
    nameSession = s.mode === "names";
    if (nameSession) {
      // A name check's record holds trademark searches run on this computer: nothing outside it signed them, so
      // the panel says what its check can show rather than promising a signed record and a verifier.
      const intro = document.querySelector(".prove > p.sub");
      if (intro) intro.textContent = "Export the record: your notes, the report and every trademark search, with a "
        + "check that its files are unchanged. The searches ran on this computer, so nothing outside it signed them.";
    }
    const scope = $("audit").querySelector("#audit-scope");      // made by auditOffer, not in the HTML
    if (scope) scope.textContent = auditScope();
    intakeId = String(s.intake_id || "");
    $("layout").hidden = false;
    document.title = `Anteriora · ${s.matter}`;
    $("matter").textContent = matterName(s.matter);
    if (s.date_bound) { $("bound").textContent = s.date_bound; $("bound-wrap").hidden = false; }
    renderTrust(s.trust);
    paintSessionUnits();
    setInterval(paintSessionUnits, 120000);            // the unit settles at the end; the account answer is kept a minute
    // A continuation: the home page wrote a first message from the earlier session. It goes in the box for the
    // person to read and edit — nothing is sent until they press Send.
    // A name check started from the dialog: the app sends its first message itself, once, so the founder lands
    // on a check already running. "Once" is decided by the SESSION, not this tab: s.autosend is true only while
    // it was never sent, and the send itself is marked auto so the server refuses a second one from any tab
    // (rc 0.9.125: a new tab's sessionStorage was empty and the whole check ran again).
    // Only ever this one fixed sentence: a continuation's draft (an earlier session's notes) is never sent for you.
    // "Suggest names for me" (15 Nov) starts with the suggestion this page offers below, word for word: still one of
    // two fixed sentences, never a draft's text.
    const NAMES_FIRST = "Check the names in my notes";
    const NAMES_SUGGEST = "Suggest a few names and check each one";
    const autoFirst = [NAMES_FIRST, NAMES_SUGGEST].find((t) => t === String(s.draft));
    if (nameSession && s.autosend && autoFirst && !s.busy) {
      setTimeout(() => sendAuto(autoFirst), 800);
    } else if (s.draft && !s.draft_auto && !$("input").value) {
      const box = $("input");
      box.value = String(s.draft);
      box.rows = Math.min(14, String(s.draft).split("\n").length + 1);
      box.focus();
      toast("Continuing an earlier session: the message below is ready to edit. Nothing is sent until you press Send.", "info");
    }
    // Documents opened in EARLIER sessions on this matter, present from the first paint. That is the point of
    // reading them from the archive rather than from this page's own history.
    refreshDocuments();
    homeUrl = String(s.home || "");
    matterId = String(s.matter || "");
    sessionSid = String(s.sid || "");
    if (HOME_LINK.test(homeUrl)) {
      const back = $("back");
      back.hidden = false;
      back.addEventListener("click", () => goHome(readingSession ? `/document/${intakeId}` : matterRoute(matterId)));
    }
    const d = s.disclosure || {};
    $("welcome-title").textContent = `Ready to work on ${matterName(s.matter)}`;
    const line = $("disclosure-line");
    if (readingSession) {
      $("welcome-title").textContent = "Reading your document";
      line.textContent = "Draft matters appear below as they are created. Review them before starting searches.";
      $("empty").querySelector(".hint").textContent = "Text is sealed on this computer to the AI's verified machine. This reading session has no patent-search tool.";
      $("input").placeholder = "Ask about the document or draft matters…";
      $("trust").querySelector(".prove").hidden = true;
      refreshIntakeDrafts();
      draftRefreshTimer = setInterval(refreshIntakeDrafts, 5000);
      window.addEventListener("pagehide", () => clearInterval(draftRefreshTimer));
    } else if (nameSession && d.disclosure_words > 0) {
      line.textContent = "The assistant reads your names and what the product is, then searches each name on this computer and writes your report.";
      productMissing = await readProductMissing();
      if (productMissing) {
        line.classList.add("warn");
        line.textContent = "Your notes don't say what the product is, so the trademark classes can't be chosen yet. The names are still searched, in all classes.";
        const add = el("button", "primary", "Add what the product is");
        add.type = "button";
        add.addEventListener("click", () => productDialog(""));
        $("empty").insertBefore(el("div", "row disclosure-actions", add), $("suggestions"));
      }
      $("empty").querySelector(".hint").textContent = "Everything you type is sealed on this computer to the AI's verified machine before it is sent. "
        + "The search runs on this computer; the assistant searches straight away and asks you to confirm the classes afterwards.";
      foldTrust();
      $("input").placeholder = "Ask about your names, or add one to check…";
    } else if (d.disclosure_words > 0) {
      line.textContent = `The disclosure is in the matter folder: disclosure.md, ${d.disclosure_words} words.`;
    } else {
      line.classList.add("warn");
      line.textContent = "This matter has no disclosure yet — the assistant has nothing to survey.";
      const write = el("button", "primary", "Write the disclosure");
      write.type = "button";
      write.addEventListener("click", disclosureDialog);
      $("empty").insertBefore(el("div", "row disclosure-actions", write), $("suggestions"));
    }
    const sugg = $("suggestions");
    const ideas = readingSession ? [] : nameSession
      ? [NAMES_FIRST, "Which trademark classes does my product fall in?", NAMES_SUGGEST]
      : s.search
      ? ["Run a prior-art survey of the disclosure", "Summarise the disclosure's key technical features", "Which features are most likely to have prior art?"]
      : ["Summarise the disclosure's key technical features", "What would a prior-art search need to cover?"];
    for (const idea of ideas) {
      const b = el("button", "", idea);
      b.type = "button";
      b.addEventListener("click", () => send(idea));
      sugg.append(b);
    }
    try {
      const m = await api("/api/marks");
      for (const [k, v] of Object.entries(m.marks || {})) marks.set(k, v);
      for (const [k, t] of Object.entries(m.titles || {})) markTitles.set(k, t);
      renderMarksPanel();
      renderResultsPanel();
      renderMarkSteps();
    } catch (_) { /* no search in this session */ }
    renderMarkSteps();
    if (s.idle && s.idle.warn) showIdle(true, s.idle.ends_at);
    if (s.ended) showEnded(s.ended);
    stream();
  }

  $("composer").addEventListener("submit", (e) => { e.preventDefault(); send($("input").value); });
  $("input").addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); send($("input").value); }
  });
  $("input").addEventListener("input", autosize);
  $("brand").addEventListener("click", () => goHome(""));
  $("stop").addEventListener("click", async () => {
    const b = $("stop");
    b.disabled = true;
    try {
      const r = await api("/api/abort", {});
      // `settled: false` means the assistant was told to stop and did not. Saying "Stopped." then would be
      // the same small lie as the spinner: let the stall notice appear instead, or say it plainly now.
      if (r.settled === false && !stalled) toast("It hasn't stopped yet. Give it a moment — if nothing happens, end the session.", "warning");
    } catch (e) { toast(e.message, "error"); }
    finally { b.disabled = false; }
  });
  $("verdict").addEventListener("click", () => $("trust").scrollIntoView({ behavior: "smooth", block: "start" }));
  $("recheck").addEventListener("click", async () => {
    const b = $("recheck");
    b.disabled = true;
    b.textContent = "Checking…";
    try { const r = await api("/api/recheck", {}); renderTrust(r.trust); toast("Checked again just now.", "info"); }
    catch (e) { toast(`Couldn't check: ${e.message}`, "error"); }
    finally { b.disabled = false; b.textContent = "Check the machines again"; }
  });
  // A second opinion that is not ours: the professional's own AI audits an evidence-only copy — the machines,
  // the signatures and the identity, with none of the invention's words. Their Claude subscription, or the
  // generic `ir` agent when they have none.
  function renderAuditResults(box, data) {
    clear(box);
    if (!data.prepared && !(data.rejected || []).length) return;
    if (data.record) box.append(el("p", "sub", `Audit of saved record: ${data.record}`));
    const reports = data.results || [];
    const rejected = data.rejected || [];
    if (!reports.length) box.append(el("p", rejected.length ? "warn-text" : "sub",
      rejected.length ? "Audit result received — its file needs correction." : "Awaiting a completed audit result."));
    for (const [index, report] of reports.entries()) {
      const counts = {};
      for (const claim of report.claims) counts[claim.verdict] = (counts[claim.verdict] || 0) + 1;
      const labels = { VERIFIED: "verified", "VERIFIED IN PART": "partial", "NOT VERIFIED": "not verified", "COULD NOT CHECK": "not checked" };
      const tally = Object.entries(counts).map(([v, n]) => `${n} ${labels[v]}`).join(" · ");
      const heading = `${report.auditor.model} · ${report.completed_at.slice(0, 10)} · ${tally}`;
      const group = el("details", "audit-report", el("summary", "", heading),
        el("p", "sub", `Reported by ${report.auditor.name}. These are the auditor's conclusions.`),
        el("p", "audit-conclusion", report.verified_statement));
      group.open = index === 0;
      for (const claim of report.claims) {
        const state = { VERIFIED: "verified", "VERIFIED IN PART": "partial", "NOT VERIFIED": "failed", "COULD NOT CHECK": "unchecked" }[claim.verdict];
        const row = el("details", `audit-claim ${state}`,
          el("summary", "", el("span", "audit-dot", "●"),
            el("span", "", `${claim.id}. ${claim.title}`), el("span", "audit-verdict", labels[claim.verdict])));
        if (claim.verified_statement) row.append(el("p", "", claim.verified_statement));
        row.append(el("p", "sub", claim.evidence),
          el("p", "sub", `Coverage: tool ${claim.coverage.tool}/${claim.coverage.total} · independently recomputed ${claim.coverage.independent}/${claim.coverage.total}.`));
        if (claim.coverage.unchecked) row.append(el("p", "sub", `Unchecked: ${claim.coverage.unchecked}`));
        for (const limit of claim.limitations) row.append(el("p", "sub", limit));
        group.append(row);
      }
      group.append(el("div", "audit-limits", el("b", "", "Limits"),
        ...report.limitations.map(limit => el("p", "sub", limit))));
      box.append(group);
    }
    for (const item of rejected) box.append(el("details", "fold",
      el("summary", "", "Why this result could not be loaded"),
      el("p", "sub", item.reason), el("p", "sub", item.file),
      el("p", "sub", "Ask the audit agent to correct this file. The panel checks again automatically.")));
  }

  async function refreshAuditResults() {
    if (!key || !auditResultsTarget || auditResultsBusy) return;
    auditResultsBusy = true;
    const target = auditResultsTarget;
    try {
      const data = await api("/api/audit-results");
      if (auditResultsDisconnected) { auditResultsSnapshot = ""; auditResultsDisconnected = false; }
      if (target !== auditResultsTarget || (data.prepared && auditResultsPack &&
          JSON.stringify(data.pack) !== JSON.stringify(auditResultsPack))) return;
      const snapshot = JSON.stringify(data);
      if (snapshot !== auditResultsSnapshot) {
        renderAuditResults(auditResultsTarget, data);
        auditResultsSnapshot = snapshot;
      }
    } catch (_) {
      if (target === auditResultsTarget && !auditResultsDisconnected) {
        target.append(el("p", "warn-text", "Audit updates disconnected. Reopen this matter to load its saved audit."));
        auditResultsDisconnected = true;
      }
    }
    finally { auditResultsBusy = false; }
  }
  // WHAT THIS RECORD LICENSES US TO SAY, computed by the same code the auditor will run, shown BEFORE they run
  // it. Henry, 2 Oct: "should we clearly display the statement we think the audit will pass".
  //
  // Lifted verbatim from the verifier's own output rather than written beside it. A sentence maintained by this
  // page would be a claim about a record that no code checks, and the two would drift — which is the shape of
  // every bad hour of 1-2 Oct. The posture of a record changes this text because it is the same bytes.
  //
  // Displaying it is a commitment, not an advertisement: we say what we think an independent reader will
  // conclude, before they look, so that a difference between the two is a finding rather than a surprise. That
  // is why the audit button sits directly under it and why the words say this is our own machine's account of
  // itself.
  function statementBlock(plain) {
    if (!plain || !plain.length) return null;
    const box = el("div", "licensed");
    box.append(el("div", "licensed-title", "Record check"),
      el("p", "licensed-para", plain[0]),
      el("p", "sub", "Computed locally. Independent audit below."));
    const details = el("details", "fold", el("summary", "", "Full verifier statement"));
    for (const para of plain) details.append(el("p", "licensed-para", para));
    box.append(details);
    return box;
  }

  // The panel is drawn before the session says what kind it is; the session state rewrites this one line.
  // A declaration, not a const: auditOffer first runs near the top of this file, before this line is reached.
  function auditScope() {
    return nameSession
      ? "Check hardware, signatures and identity without sharing your product notes, your names or the searches."
      : "Check hardware, signatures and identity without sharing your disclosure, queries or patent text.";
  }
  function auditOffer(box, plain) {
    clear(box);
    box.className = "audit-offer";        // its own block: the panel's container carries no styling of its own
    const said = statementBlock(plain);
    if (said) box.append(said);
    const go = el("button", "ghost", "Have your own AI audit it");
    go.type = "button";
    const scope = el("p", "sub", auditScope());
    scope.id = "audit-scope";
    box.append(el("div", "audit-title", "Independent audit"), scope, go);
    const results = el("div", "audit-results");
    auditResultsTarget = results;
    auditResultsSnapshot = "";
    auditResultsPack = null;
    auditResultsDisconnected = false;
    box.append(results);
    go.addEventListener("click", async () => {
      go.disabled = true;
      go.textContent = "Preparing the audit pack…";
      try {
        const r = await api("/api/audit-pack", {});
        auditResultsPack = r.pack_identity;
        clear(box);
        box.className = "audit-offer ready";
        const choice = el("select", "audit-agent");
        choice.setAttribute("aria-label", "Audit with");
        for (const [agent, label] of [["claude", "Claude"], ["codex", "Codex"], ["ir", "InferRoute"]]) {
          if (!r[agent]) continue;             // no command: this key cannot run it (audit_ir_allowed)
          const option = el("option", "", label);
          option.value = agent;
          choice.append(option);
        }
        const commands = { claude: r.claude, codex: r.codex, ir: r.ir };
        const shellQuote = (value) => "'" + String(value).replace(/'/g, "'\\''") + "'";
        const fullCommand = () => `cd ${shellQuote(r.path)} && ${commands[choice.value]}`;
        const shownCommand = el("code", "mono", fullCommand());
        const copy = el("button", "small", "Copy command");
        copy.type = "button";
        copy.addEventListener("click", () => navigator.clipboard.writeText(fullCommand())
          .then(() => toast("Copied.", "info")).catch(() => toast("Couldn't copy the command.", "error")));
        let runButton = null;
        choice.addEventListener("change", () => {
          shownCommand.textContent = fullCommand();
          if (runButton) { runButton.disabled = false; runButton.textContent = "Run audit"; }
        });
        const launch = () => {
          const b = el("button", "small primary", "Run audit");
          b.type = "button";
          b.addEventListener("click", async () => {
            b.disabled = true;
            choice.disabled = true;
            const was = b.textContent;
            b.textContent = "Opening a terminal…";
            try {
              const got = await api("/api/audit-launch", { agent: choice.value });
              toast(`Opened in ${got.terminal}. The audit runs there and keeps going if you close this page.`, "info");
              b.textContent = "Opened";
            } catch (e) {
              b.disabled = false;
              b.textContent = was;
              toast(e.message, "error");
            } finally {
              choice.disabled = false;
            }
          });
          return b;
        };
        if (r.can_launch) runButton = launch();
        const details = el("details", "audit-details", el("summary", "", "Details"),
          el("span", "mono", r.path), shownCommand,
          el("p", "sub", "AUDIT.md asks the auditor to recompute the checks and report what could not be verified. "
            + "Checks needing your client's words are left to this computer."));
        box.append(el("div", "audit-title", "Audit pack ready"),
          el("div", "row audit-controls", choice, runButton, copy),
          el("p", "sub", "Allow ten to fifteen minutes. Uses your selected agent's account."), details, results);
        auditResultsSnapshot = "";
        await refreshAuditResults();
      } catch (e) { go.disabled = false; go.textContent = "Have your own AI audit it"; toast(e.message, "error"); }
    });
    return box;
  }

  // Proof, not only our word: the record is exported and checked by its own verifier — the same file anyone
  // else would run — and the answer shows here, in the five questions a professional has.
  $("export").addEventListener("click", async () => {
    const b = $("export");
    b.disabled = true;
    b.textContent = "Exporting and checking…";
    const out = $("export-result");
    clear(out);
    out.hidden = false;
    out.append(el("p", "sub", nameSession ? "Writing the record, then checking its files. This takes a few seconds."
      : "Writing the signed record, then running its own verifier. This takes a few seconds."));
    try {
      const r = await api("/api/prove", {});
      const copy = el("button", "small", "Copy folder path");
      copy.type = "button";
      copy.addEventListener("click", () => navigator.clipboard.writeText(r.path).then(() => toast("Copied.", "info")).catch(() => {}));
      const verdict = el("div", "check-result");
      renderCheck(verdict, r.check || {}, true);
      // The statement this record licenses, now that one has been computed for it. Re-rendered rather than
      // appended so a second export cannot leave the previous record's sentence on screen beside the new one.
      auditOffer($("audit"), (r.check || {}).plain);
      clear(out);
      out.append(verdict,
        el("div", "export-where", el("b", "", "The record"), nameSession
          ? " holds your notes and the report in plain text. Open record.html in:"
          : " holds the disclosure in plain text: store it like the client file. Open record.html in:"),
        el("span", "mono", r.path), copy);
    } catch (e) { clear(out); out.hidden = true; toast(e.message, "error"); }
    finally { b.disabled = false; b.textContent = "Export and check the record"; }
  });
  $("end").addEventListener("click", () => {
    if (!window.confirm("End this session? The assistant stops; your marks and records stay with the matter.")) return;
    endSession($("end"));
  });

  setInterval(refreshAuditResults, 5000);
  init();
})();
