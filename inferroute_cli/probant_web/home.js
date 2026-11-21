// Anteriora home page. Served by `anteriora home` on 127.0.0.1; talks only to it.
//
// Same rule as the session page: TEXT NODES only. The one place this page leaves itself is openLocal(), and
// it only opens addresses this computer produced: a session page on 127.0.0.1 with its key, or a record link
// from this home page. tests/test_probant_home.py pins both.
"use strict";

(() => {
  const { el, clear, markdown, renderCheck, unitsSummary, unitStateText, unitsExplained, inUseText, fillUnitsChip, PATENT_DATA_CREDIT, TRADEMARK_DATA_CREDIT } = window.ProbantUI;
  const $ = (id) => document.getElementById(id);
  const KEY_STORE = "probant-home-key";

  // ── the key: from the URL fragment (never sent to a server), then out of the address bar ──
  let key = "";
  const frag = new URLSearchParams(location.hash.slice(1));
  if (frag.get("k")) {
    key = frag.get("k");
    try { sessionStorage.setItem(KEY_STORE, key); } catch (_) { /* keep it in memory */ }
    // `r`: open straight at a page of this home — a session page sends the professional back to its matter.
    const r = String(frag.get("r") || "");
    history.replaceState(null, "", `${location.pathname}#${/^\/[A-Za-z0-9_%./-]*$/.test(r) ? r : "/"}`);
  } else {
    try { key = sessionStorage.getItem(KEY_STORE) || ""; } catch (_) { key = ""; }
  }

  let quitDone = false;          // after Quit: the server is gone; nothing more is asked of it or drawn
  async function api(path, body) {
    if (quitDone) return new Promise(() => {});   // never settles: no error toasts for a server that was told to stop
    let res;
    try { res = await fetch(path, {
      method: body === undefined ? "GET" : "POST",
      headers: Object.assign({ authorization: `Bearer ${key}` }, body === undefined ? {} : { "content-type": "application/json" }),
      body: body === undefined ? undefined : JSON.stringify(body),
      cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer",
    }); } catch (_) {
      throw new Error("Could not reach Anteriora. It may have stopped. Open Anteriora again, then reload this page.");
    }
    let data = {};
    try { data = await res.json(); } catch (_) { data = {}; }
    if (res.status === 401) { showNoKey(); throw new Error("no key"); }
    if (!res.ok) {
      const error = new Error(data.error || (res.status >= 500
        ? "Anteriora could not finish this action. Try again. If you started Anteriora from a terminal, the details are there."
        : "This action could not be completed. Refresh the page and try again."));
      error.fields = data.fields || {};
      throw error;
    }
    return data;
  }

  // The only way this page opens anything: addresses this computer made for this page.
  const SESSION_LINK = /^http:\/\/127\.0\.0\.1:\d{2,5}\/#k=[A-Za-z0-9_-]{20,}$/;
  const RECORD_LINK = /^\/record\?id=[^#]*&name=[A-Za-z0-9._%-]+&v=[0-9a-f]{32}$/;
  // And two fixed GitHub pages, written here (never received): where the person types the sign-in code, and where
  // they choose which repositories the Anteriora App may read. Opened from the click itself, so the browser
  // allows the new tab (a server opening a browser reaches nobody on another screen — Henry, 20 Oct).
  const GITHUB_PAGES = new Set(["https://github.com/login/device", "https://github.com/apps/anteriora/installations/new"]);
  // And InferRoute's terms of sale and privacy pages, for the footer (22 Oct, before the first paid pilot), and the
  // Anteriora front door's page where units are bought (the units line, 22 Oct; front door since 23 Oct). Fixed here
  // the same way; they open in one named tab of their own.
  // The account's key page (wrong-key line, 16 Nov) and its Support page (the assistant and the hand-off, 16 Nov) too.
  const SUPPORT_PAGE = "https://anteriora.inferroute.ai/account/support";
  const SITE_PAGES = new Set(["https://inferroute.ai/terms", "https://inferroute.ai/privacy", "https://anteriora.inferroute.ai/account/buy",
                              "https://anteriora.inferroute.ai/account/key", SUPPORT_PAGE]);
  function openLocal(url) {
    const github = GITHUB_PAGES.has(url), site = SITE_PAGES.has(url);
    if (!github && !site && !SESSION_LINK.test(url) && !RECORD_LINK.test(url)) { toast("That link was not made by this computer, so it wasn't opened.", "error"); return; }
    // Where it opens decides how many tabs a day of work leaves behind. A SESSION replaces this tab (its page
    // has a way back, and the session itself lives in a process, not in the tab). A RECORD goes to one named
    // tab that every later record reuses. "_blank" made a new tab per click, which is what Henry hit on 3 Oct.
    // No "noopener" on the named record tab, on purpose: it forces a NEW tab every time, defeating the reuse.
    // It is safe for this one target — a record is our own page on our own origin, served with a policy that
    // allows no scripts, so nothing in it could use the reference back to this page.
    // GitHub gets one named tab of its own, reused like the record tab. Without "noopener" (which would force a
    // new tab each click) the opened page can reach this one through window.opener; the only pages opened this
    // way are GitHub's own, at the two addresses fixed above (no opener policy on them, measured 20 Oct).
    window.open(url, site ? "anteriora-site" : github ? "anteriora-github" : SESSION_LINK.test(url) ? "_self" : "probant-record");
  }

  // Notices: one of each at a time, and they belong to the page they were raised on (21 Oct audit: they stacked,
  // the same one twice, and stayed on through route changes). A repeat restarts the one already shown. Leaving a
  // page clears its notices, except those raised in the last moment, which are about the move itself ("Matter
  // created", then the matter opens); an error is kept a few seconds more, so it can still be read.
  const shownToasts = new Map();    // level + text → { node, timer, at }
  function toast(message, level) {
    const lvl = level || "info", text = String(message || ""), id = `${lvl}\n${text}`;
    const old = shownToasts.get(id);
    const node = old ? old.node : el("div", `toast ${lvl}`, text);
    if (old) clearTimeout(old.timer); else $("toasts").append(node);
    const drop = () => { node.remove(); shownToasts.delete(id); };
    shownToasts.set(id, { node, at: Date.now(), error: lvl === "error", drop, timer: setTimeout(drop, lvl === "error" ? 12000 : 6000) });
  }
  function clearToasts() {
    for (const t of Array.from(shownToasts.values())) {
      if (Date.now() - t.at < 1500) continue;                   // raised by the click that is moving the page
      clearTimeout(t.timer);
      if (t.error) t.timer = setTimeout(t.drop, 3000); else t.drop();
    }
  }

  // ── Anteriora units: what the account has left, a button in the top bar (a line under it only for a wrong key) ──
  // Asked of this computer's server (which asks the account service at most once a minute). Shown only when
  // billing is on; "off" or no answer shows nothing. Never awaited by a page render: the line fills in when the
  // answer comes. The same answer lets a session start say "no searches left" before anything starts; the
  // server's own refusal (the account service's 402) stays the backstop.
  // ABUSE: everything here runs in the founder's browser and can be skipped or edited. It saves an honest person a
  // start that would fail; it enforces nothing. The site's permit call (one unit, or 402) and the relay's and search
  // gate's permit checks are the enforcement.
  let units = null, unitsAsked = null;
  const unitsOn = (u) => !!u && u.billing === "units";
  function refreshUnits() {
    unitsAsked = api("/api/units").then((u) => { units = u; paintUnits(); return u; }).catch(() => null);
    return unitsAsked;
  }
  // The local names of the matters on this computer, for "In use now" (the server matched each unit to a matter id).
  let matterNames = {};
  const nameOfMatter = (id) => matterNames[id] || String(id).replace(/^Personal\//, "");
  function explainUnits() {
    dialog("Your units", unitsExplained(units, nameOfMatter), [
      button("Close", "ghost", closeDialog),
      button("Buy units", "primary", () => openLocal("https://anteriora.inferroute.ai/account/buy"))]);
  }
  let chipWired = false;
  function paintUnits() {
    const box = $("units"), chip = $("units-chip");
    clear(box);
    if (!chipWired && chip.addEventListener) { chip.addEventListener("click", explainUnits); chipWired = true; }
    // The matter cards' and matter page's unit lines show only while billing is on (CSS: body.units-on).
    document.body.classList.toggle("units-on", unitsOn(units));
    box.classList.toggle("units-warn", !!units && units.billing === "key");
    box.hidden = true;
    chip.hidden = !unitsOn(units) || !$("nokey").hidden;
    if (!$("nokey").hidden) return;
    if (units && units.billing === "key") {
      // The account service does not take this key for Anteriora: said under the bar, in place of the units, never a blank.
      box.hidden = false;
      box.append(el("span", "", "This key is not an Anteriora key, so your units cannot be shown and sessions cannot start. "
        + "Make one at anteriora.inferroute.ai/account/key, then use Replace key under Settings on the Matters page."), " ",
        button("Make a key", "link", () => openLocal("https://anteriora.inferroute.ai/account/key")));
      return;
    }
    if (chip.hidden) return;
    fillUnitsChip(chip, units, inUseText(units.open));
  }
  const NO_UNITS = {
    search: "You have no searches left. Buy units at anteriora.inferroute.ai/account, then start again.",
    name_check: "You have no name checks left. Buy units at anteriora.inferroute.ai/account, then start again.",
  };
  // Whether a session that takes `unit` may start. `covered`: the matter's permit still covers it (true), it does
  // not (false), or this page does not know (undefined). With nothing left: a matter known to need a unit is
  // stopped, with the message shown by `show`; one that may still be covered starts, with a warning, and the
  // server refuses it if it is not. Billing off, or no answer about it: always starts.
  async function unitsAllow(unit, covered, show) {
    if (covered === true) return true;
    let u = units;
    if (!u && unitsAsked) u = await Promise.race([unitsAsked, new Promise((r) => setTimeout(() => r(null), 1500))]);
    if (!unitsOn(u)) return true;
    const b = u[unit] || {};
    if ((Number(b.left) || 0) > 0 || (Number(b.plan_left) || 0) > 0) return true;
    if (covered === undefined) {
      toast(`${NO_UNITS[unit].split(".")[0]}. A matter searched in the last 30 days needs none; otherwise buy units at anteriora.inferroute.ai/account.`, "info");
      return true;
    }
    show(NO_UNITS[unit]);
    return false;
  }
  // The message shown in place of starting, next to what was pressed, with the way to buy.
  function noUnitsNote(text) {
    return el("div", "units-block", el("span", "", `${text} `), button("Buy units", "link", () => openLocal("https://anteriora.inferroute.ai/account/buy")));
  }
  function showNoUnitsAt(anchor) {
    return (text) => {
      if (!anchor) { toast(text, "error"); return; }
      const host = anchor.closest(".row, .matter-foot") || anchor;
      const old = host.parentNode && host.parentNode.querySelector(":scope > .units-block");
      if (old) old.remove();
      host.after(noUnitsNote(text));
    };
  }

  const localTime = (iso) => {
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? String(iso || "") : d.toLocaleString([], { dateStyle: "medium", timeStyle: "short", hour12: false });
  };
  const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;
  // A path in your home folder, written as people write it: ~/Anteriora/… rather than /home/<name>/… .
  const tilde = (p) => String(p || "").replace(/^\/(?:home|Users)\/[^/]+(?=\/|$)/, "~");
  const enc = (s) => encodeURIComponent(s);
  document.getElementById("brand").addEventListener("click", () => { location.hash = "#/"; });

  function button(label, cls, onClick) {
    const b = el("button", cls || "", label);
    b.type = "button";
    b.addEventListener("click", onClick);
    return b;
  }

  // ── dialogs ──
  function dialog(title, bodyNodes, actions) {
    $("dialog-title").textContent = title;
    const body = $("dialog-body");
    clear(body);
    for (const n of bodyNodes) body.append(n);
    const act = $("dialog-actions");
    clear(act);
    for (const a of actions) act.append(a);
    $("dialog").hidden = false;
  }
  const closeDialog = () => { $("dialog").hidden = true; };

  // A yes/no on the page's own dialog. Ending a session stops work in progress, so it is never a bare
  // click — but it must still be reachable, which is the whole point of putting it here.
  function confirmBox(title, text, confirmLabel = "End the session") {
    return new Promise((resolve) => {
      dialog(title, [el("p", "", text)], [
        button("Cancel", "ghost", () => { closeDialog(); resolve(false); }),
        button(confirmLabel, "primary", () => { closeDialog(); resolve(true); }),
      ]);
    });
  }
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDialog(); });

  // A name-check report is Markdown written by the assistant. Shown as text it read "## 1. Kwench" and
  // "**QUENCH**". This renders the few forms the report uses (headings, lists, bold, rules) as DOM nodes built
  // from text: nothing in the file is ever parsed as HTML, so the file cannot put markup or script on the page.
  // The file opens with what was searched and what was not, so it stands on its own when read or shared
  // outside the app. On the matter page the coverage card above says the same from the host, so those
  // opening lines (before the first section heading) are not shown a second time.
  function renderReport(text) {
    const box = el("div", "report-text");
    let opening = true;
    const inline = (line) => {
      const out = document.createElement("span");
      String(line).split(/(\*\*[^*]+\*\*)/).forEach((part) => {
        if (/^\*\*[^*]+\*\*$/.test(part)) out.append(el("b", "", part.slice(2, -2)));
        else if (part) out.append(document.createTextNode(part.replace(/(^|\s)\*([^*\s][^*]*)\*(?=\s|$|[.,;:])/g, "$1$2")));
      });
      return out;
    };
    let list = null;
    for (const raw of String(text || "").split("\n")) {
      const line = raw.trimEnd();
      const h = /^(#{1,4})\s+(.*)$/.exec(line);
      const item = /^\s*(?:[-*]|\d+\.)\s+(.*)$/.exec(line);
      if (item) {
        if (!list) { list = document.createElement(/^\s*\d+\./.test(line) ? "ol" : "ul"); box.append(list); }
        const li = document.createElement("li"); li.append(inline(item[1])); list.append(li);
        continue;
      }
      list = null;
      if (h && h[1].length > 1) opening = false;
      if (opening && /^[*_\s]*(not searched|searched|registers searched|this report lists)\b/i.test(line)) continue;
      if (h) box.append(el(h[1].length <= 1 ? "h3" : "h4", "", inline(h[2])));
      else if (/^(-{3,}|\*{3,})$/.test(line)) box.append(document.createElement("hr"));
      else if (line.trim()) { const para = document.createElement("p"); para.append(inline(line)); box.append(para); }
    }
    return box;
  }
  function field(label, input, hint) {
    return el("label", "field", el("span", "field-label", label), input, hint ? el("span", "field-hint", hint) : null);
  }
  function input(type, placeholder) {
    const i = document.createElement(type === "textarea" ? "textarea" : "input");
    if (type !== "textarea") {
      i.type = type;
      // Names, matter names, keys and paths are identifiers: the system must not "fix" them (macOS capitalised
      // the name typed to confirm a delete, so it never matched).
      i.setAttribute("autocapitalize", "off"); i.setAttribute("autocorrect", "off"); i.spellcheck = false;
    }
    if (placeholder) i.placeholder = placeholder;
    return i;
  }

  let formFieldId = 0;
  function formErrors(inputs) {
    const messages = {};
    for (const [name, control] of Object.entries(inputs)) {
      const message = el("span", "form-error");
      message.id = `form-error-${++formFieldId}`;
      message.hidden = true;
      control.setAttribute("aria-describedby", message.id);
      message.setAttribute("aria-live", "polite");
      messages[name] = message;
      control.addEventListener("input", () => {
        message.hidden = true;
        message.textContent = "";
        control.removeAttribute("aria-invalid");
      });
    }
    function show(errors) {
      let first;
      for (const [name, control] of Object.entries(inputs)) {
        const text = errors[name] || "";
        messages[name].textContent = text;
        messages[name].hidden = !text;
        if (text) { control.setAttribute("aria-invalid", "true"); first ||= control; }
        else control.removeAttribute("aria-invalid");
      }
      if (first) first.focus();
      return !first;
    }
    function validate() {
      const errors = {};
      for (const name of ["client", "matter"]) {
        const value = inputs[name].value.trim();
        if (!value) errors[name] = `Enter a ${name} name, for example ${name === "client" ? "Personal" : "bread-and-butter"}.`;
        else if (value.length > 64) errors[name] = `Use a shorter ${name} name (64 characters or fewer).`;
        else if (!/^[A-Za-z0-9][A-Za-z0-9 _.-]*$/.test(value)) errors[name] = "Start with a letter or number. Use letters, numbers, spaces, dots, dashes or underscores.";
      }
      if (inputs.priority_date.validity && !inputs.priority_date.validity.valid) {
        errors.priority_date = "Choose a valid priority date, or leave it blank to use today.";
      }
      if (inputs.disclosure && inputs.disclosure.value.length > 200000) {
        errors.disclosure = "Keep the disclosure under 200,000 characters. Use Read document for a longer text.";
      }
      return show(errors);
    }
    return { show, validate, field: (name, label, hint) => {
      const node = field(label, inputs[name], hint);
      node.append(messages[name]);
      return node;
    } };
  }


  // ── a name check's notes: three plain fields, written to disclosure.md in the shape names_listed reads ──
  // (Henry, 22 Oct: "it's not super clear what should be put in the disclosure for trademarks"). A name check
  // never asks for a "disclosure": it asks for the names, what the product is, and where it will be sold.
  const NAME_HEADS = { names: "Names being considered (one per line):", product: "The product, in one or two sentences:",
    markets: "Where you will sell it (for example France, the EU, the US):" };
  function composeNameNotes(names, product, markets) {
    const list = String(names || "").split(/\n|,/).map((x) => x.replace(/^\s*[-*•]\s*/, "").trim()).filter(Boolean);
    return `${NAME_HEADS.names}\n${list.map((n) => `- ${n}`).join("\n")}\n\n${NAME_HEADS.product}\n${String(product || "").trim()}\n\n`
      + `${NAME_HEADS.markets}\n${String(markets || "").trim()}\n`;
  }
  function parseNameNotes(text) {
    const t = String(text || "");
    const at = (head) => t.indexOf(head);
    const iN = at(NAME_HEADS.names), iP = at(NAME_HEADS.product), iM = at(NAME_HEADS.markets);
    if (iN < 0 || iP < iN || iM < iP) return null;                 // written some other way: edit it as text
    const block = (a, head, b) => t.slice(a + head.length, b < 0 ? undefined : b).trim();
    const names = block(iN, NAME_HEADS.names, iP).split("\n").map((x) => x.replace(/^\s*[-*•]\s*/, "").trim()).filter(Boolean);
    return { names: names.join("\n"), product: block(iP, NAME_HEADS.product, iM), markets: block(iM, NAME_HEADS.markets, -1) };
  }
  // Where it will be sold: the markets this copy of the registers covers are ticked, not typed (Henry, 15 Nov).
  // The notes keep the same plain line ("France, the EU, the US"), so notes written before still open, and anything
  // that is not one of the three lands in "Elsewhere" rather than being dropped.
  const MARKETS = [["France", "France", /^(in )?france$/i], ["the EU", "European Union", /^(the )?(eu|european union|europe)$/i],
    ["the US", "United States", /^(the )?(us|usa|u\.s\.|united states)$/i]];
  function marketChoices(text) {
    const parts = String(text || "").split(/,|\band\b|\n/).map((x) => x.trim()).filter(Boolean);
    const boxes = MARKETS.map(([word, label, re]) => {
      const box = input("checkbox");
      box.checked = parts.some((x) => re.test(x));
      return { word, box, node: el("label", "market-choice", box, el("span", "", label)) };
    });
    const other = input("text", "For example the United Kingdom, Canada");
    other.value = parts.filter((x) => !MARKETS.some(([, , re]) => re.test(x))).join(", ");
    const node = el("div", "field",
      el("span", "field-label", "Where you will sell it"),
      el("div", "market-choices", ...boxes.map((b) => b.node)),
      el("label", "market-other", el("span", "sub", "Elsewhere"), other),
      el("span", "field-hint", "Optional. Other countries' own registers are not in this copy, so they are not searched."));
    return { node, value: () => [...boxes.filter((b) => b.box.checked).map((b) => b.word), other.value.trim()].filter(Boolean).join(", ") };
  }
  function nameFields(values, opts) {
    const v = values || {};
    const names = input("textarea", "Kwench\nAquelia");
    names.rows = 4; names.value = v.names || "";
    const product = input("textarea", "A reusable water bottle with a built-in filter and a hydration-tracking app.");
    product.rows = 3; product.value = v.product || "";
    const markets = marketChoices(v.markets || "");
    const namesRow = field("Names to check", names, "One per line. Each is searched with its close spellings and sound-alikes.");
    // "Suggest names for me" (15 Nov): a founder with no names yet describes the product and markets only; the check
    // then starts with the session page's own suggestion, and the assistant proposes names and searches each one.
    // Offered when a check is created; the notes it writes are the same three blocks, with the names block empty.
    let suggest = null;
    const choice = [];
    if (opts && opts.suggestable) {
      const group = `name-mode-${++formFieldId}`;
      const radio = (value, label) => {
        const r = input("radio"); r.name = group; r.value = value; r.checked = value === "have";
        r.addEventListener("change", () => { namesRow.hidden = r.value === "suggest" && r.checked; });
        return { r, node: el("label", "market-choice", r, el("span", "", label)) };
      };
      const have = radio("have", "I have names to check"), sug = radio("suggest", "Suggest names for me");
      suggest = sug.r;
      choice.push(el("div", "field", el("span", "field-label", "Names"), el("div", "market-choices", have.node, sug.node),
        el("span", "field-hint", "To have names suggested, describe the product: the assistant proposes a few and searches each one.")));
    }
    return { names, product, markets,
      nodes: [...choice, namesRow,
        field("What the product is", product, "One or two sentences. The assistant uses it to choose the trademark classes."),
        markets.node],
      suggesting: () => Boolean(suggest && suggest.checked),
      value: () => composeNameNotes(suggest && suggest.checked ? "" : names.value, product.value, markets.value()),
      count: () => (suggest && suggest.checked ? "" : names.value).split(/\n|,/).map((x) => x.trim()).filter(Boolean).length };
  }

  // The three jobs' icons (brand kit icons/), drawn as SVG nodes: this page builds no markup from strings.
  const KIND_ICON = {
    name: [["path", { d: "M4 4h7.5l9 9-7 7-9-9z" }], ["circle", { cx: "7.75", cy: "7.75", r: "1.1" }], ["path", { d: "M11.5 10l3.5 3.5" }], ["path", { d: "M9.5 12.5l2.5 2.5" }]],
    invention: [["circle", { cx: "9", cy: "10", r: "5.25" }], ["circle", { cx: "9", cy: "10", r: "1", fill: "currentColor", stroke: "none" }], ["path", { d: "M5.3 13.7 3 16" }], ["path", { d: "M16 7h5M16 11h5M16 15h5M12.5 19H21" }]],
    draft: [["path", { d: "M6 3h8l5 5v13H6z" }], ["path", { d: "M14 3v5h5" }], ["circle", { cx: "9.5", cy: "10.5", r: "1.25" }], ["circle", { cx: "9.5", cy: "17", r: "1.25" }], ["circle", { cx: "14.5", cy: "12.5", r: "1.25" }], ["path", { d: "M9.5 11.75v4M9.5 15.75c0-1.9 1.4-2.2 3-2.3l.8-.1" }]],
  };
  function kindIcon(kind) {
    const NS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(NS, "svg");
    for (const [k, v] of Object.entries({ viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": "1.75", "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true", class: "kind-icon" })) svg.setAttribute(k, v);
    for (const [tag, attrs] of KIND_ICON[kind] || KIND_ICON.invention) {
      const n = document.createElementNS(NS, tag);
      for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
      svg.append(n);
    }
    return svg;
  }

  // There is no "client" for the user to choose any more (Henry, 1 Nov): new matters are filed under the default
  // "Personal" folder, and anyone who wants a source or a client names it in the matter. Older matters filed
  // under another client keep it, shown as a prefix so two matters of the same name stay distinguishable.
  function matterLabel(m) {
    return m.client && m.client !== "Personal" ? `${m.client} · ${m.matter}` : m.matter;
  }

  function newMatterDialog(opts) {
    const client = input("text", "e.g. Acme");
    client.value = "Personal";
    const matter = input("text", "e.g. cooling-system");
    const date = input("date");
    const text = input("textarea", "Describe the invention in plain technical terms. You can also add it later.");
    text.rows = 9;
    // What the matter is for: an invention (prior-art search) or names (registered trademarks).
    const kind = document.createElement("select");
    kind.id = "matter-kind";
    for (const [v, label] of [["invention", "An invention: search prior art"], ["name", "Product names: check registered trademarks"]]) {
      const o = document.createElement("option"); o.value = v; o.textContent = label; kind.append(o);
    }
    // The hint under the choice speaks about the choice made (21 Oct audit: the trademark hint showed under "An invention").
    const KIND_HINT = { invention: "The assistant searches about 30.4 million US, European and WIPO patent publications, through a sealed machine this computer checks first.",
      name: "Names are searched on this computer, in a copy of the US, French and EU trademark registers and of international registrations designating France or the EU (the EU marks and the international registrations come from INPI's open-data copy, which misses some)." };
    const nf = nameFields({}, { suggestable: true });
    const nameBox = el("div", "name-fields", ...nf.nodes);
    // The check's own name follows the first name typed, until the person writes one themselves.
    let slugTouched = false;
    matter.addEventListener("input", () => { slugTouched = true; });
    nf.names.addEventListener("input", () => {
      if (slugTouched || kind.value !== "name") return;
      const first = nf.names.value.split(/\n|,/)[0].trim().toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "")
        .replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40);
      matter.value = first ? `${first}-names` : "";
    });
    nameBox.hidden = true;
    const NAME_TEMPLATE = "Names being considered (one per line):\n- \n\nThe product, in one or two sentences:\n\nWhere you will sell it (for example France, the EU, the US):\n";
    const validation = formErrors({ client, matter, priority_date: date, disclosure: text });
    const err = el("p", "form-error");
    const create = button("Create matter", "primary", async () => {
      err.textContent = "";
      const suggesting = kind.value === "name" && nf.suggesting();
      if (kind.value === "name") {
        if (suggesting && !nf.product.value.trim()) { err.textContent = "Describe the product, so the assistant can suggest names for it."; nf.product.focus(); return; }
        if (!suggesting && !nf.count()) { err.textContent = "Write at least one name to check, or choose Suggest names for me."; nf.names.focus(); return; }
        if (suggesting && !slugTouched && !matter.value.trim()) matter.value = "name-ideas";
        text.value = nf.value();
      }
      if (!validation.validate()) return;
      // A name check starts as soon as the matter is made, so with no name checks left say so HERE, before
      // anything is created; the dialog keeps what was typed for after the purchase.
      if (kind.value === "name" && !(await unitsAllow("name_check", false, (t) => { err.textContent = ""; err.append(noUnitsNote(t)); }))) return;
      create.disabled = true;
      try {
        const r = await api("/api/matters", { client: client.value, matter: matter.value, kind: kind.value,
                                             priority_date: kind.value === "name" ? "" : date.value, disclosure: text.value });
        closeDialog();
        // A name check starts at once: the session is started here and opens itself when it is ready, and its
        // first message is sent by the app (UX review, 22 Oct). Only when at least one name is listed, or when the
        // founder asked for names to be suggested (15 Nov): then the first message is the suggestion.
        const names = kind.value === "name" ? (text.value.match(/^\s*[-*•]\s*\S.*$/gm) || []) : [];
        const auto = suggesting ? "suggest" : names.length ? "names" : "";
        let tmReady = true;
        if (auto) { try { tmReady = !!(await api("/api/tm-index")).installed; } catch (_) { tmReady = false; } }
        if (auto && !tmReady) {
          // First check on this computer: the registers are downloaded once, then the check starts by itself
          // (0.9.122 test: a new founder pressed Check and was left at the install card, the flow lost).
          try { sessionStorage.setItem("anteriora-auto-check", r.id); sessionStorage.setItem("anteriora-auto-kind", auto); } catch (_) { /* starts by hand instead */ }
          toast("First, Anteriora downloads the trademark registers once (about 250 MB). Your check starts by itself after that.", "info");
        } else if (auto) {
          try {
            await api("/api/sessions", { id: r.id, auto });
            try { sessionStorage.setItem("anteriora-auto-open", r.id); } catch (_) { /* opens by hand instead */ }
            toast("Your check is starting. The assistant opens in a moment.", "info");
          } catch (e) { toast(`Matter ${r.id} created. ${e.message}`, "info"); }
        } else {
          toast(`Matter ${r.id} created.`, "info");
        }
        location.hash = `#/matter/${enc(r.id)}`;
      } catch (e) {
        if (Object.keys(e.fields || {}).length) validation.show(e.fields);
        else err.textContent = `Could not create the matter. ${e.message}`;
      } finally { create.disabled = false; }
    });
    dialog("New matter", [
      el("p", "", "A matter is one thing you research: an invention, or the names you are considering. It keeps its folder, its sessions and its records."),
      field("What are you checking?", kind, KIND_HINT.invention),
      validation.field("matter", "Matter", "Required. A short name for this matter. Put a client or a source in it if you want one, e.g. acme-cooling."),
      validation.field("priority_date", "Priority date", "Only documents published before this date are searched. Leave empty to use today until you know it."),
      validation.field("disclosure", "Disclosure", "Saved as written. The AI reads it when you start a session."),
      nameBox,
      err,
    ], [button("Cancel", "ghost", closeDialog), create]);
    const relabel = () => {
      const names = kind.value === "name";
      const mRow = matter.closest(".field");
      if (mRow) {
        mRow.querySelector(".field-label").textContent = names ? "Name for this check" : "Matter";
        mRow.querySelector(".field-hint").textContent = names ? "Required. For example bottle-names." : "Required. A short name for this matter.";
      }
      create.textContent = names ? "Check the names" : "Create matter";
    };
    kind.addEventListener("change", relabel);
    kind.addEventListener("change", () => {
      const names = kind.value === "name";
      const kindHint = kind.closest(".field")?.querySelector(".field-hint");
      if (kindHint) kindHint.textContent = names ? KIND_HINT.name : KIND_HINT.invention;
      const dateRow = date.closest(".field"); if (dateRow) dateRow.hidden = names;
      // "Disclosure" is a patent word; for names the box holds the product and the names.
      const textRow = text.closest(".field");
      if (textRow) {
        textRow.querySelector(".field-label").textContent = names ? "Your product and the names" : "Disclosure";
        textRow.querySelector(".field-hint").textContent = names
          ? "What the product does and the names you are considering. Saved as written; the AI reads it when you start a session."
          : "Saved as written. The AI reads it when you start a session.";
      }
      matter.placeholder = names ? "e.g. bottle-names" : "e.g. cooling-system";
      nameBox.hidden = !names;
      if (textRow) textRow.hidden = names;
      if (!names && text.value === NAME_TEMPLATE) text.value = "";
    });
    if (opts && opts.kind === "name") { kind.value = "name"; kind.dispatchEvent(new Event("change")); }
    setTimeout(() => (kind.value === "name" ? nf.names : client).focus(), 0);
  }

  async function editDisclosureDialog(matterId, onSaved, isName) {
    let current = "";
    try { current = (await api(`/api/disclosure?id=${enc(matterId)}`)).text; } catch (e) { toast(e.message, "error"); return; }
    const parsed = isName ? parseNameNotes(current) : null;
    if (isName && (parsed || !current.trim())) {
      const nf = nameFields(parsed || {});
      const err = el("p", "form-error");
      const save = button("Save", "primary", async () => {
        // A check started with "Suggest names for me" has no names until the assistant suggests them: the product
        // alone is enough to save (15 Nov).
        if (!nf.count() && !nf.product.value.trim()) { err.textContent = "Write at least one name to check, or what the product is."; nf.names.focus(); return; }
        try {
          await api("/api/disclosure", { id: matterId, text: nf.value() });
          closeDialog(); toast(nf.count() ? `Saved: ${plural(nf.count(), "name", "names")} to check.` : "Saved.", "info"); onSaved();
        } catch (e) { err.textContent = e.message; }
      });
      dialog("Names and product", [el("p", "", "What the assistant reads when it checks your names. Saved with this check on this computer."),
        ...nf.nodes, err], [button("Cancel", "ghost", closeDialog), save]);
      return;
    }
    const text = input("textarea");
    text.rows = 16;
    text.value = current;
    const err = el("p", "form-error");
    const save = button("Save", "primary", async () => {
      try {
        const r = await api("/api/disclosure", { id: matterId, text: text.value });
        closeDialog();
        toast(`Disclosure saved (${plural(r.words, "word", "words")}).`, "info");
        onSaved();
      } catch (e) { err.textContent = e.message; }
    });
    dialog(isName ? "Names and product" : "Disclosure", [
      el("p", "", isName ? "Your names and what the product is, as the assistant will read them. Saved with this check on this computer."
        : "The invention, as the assistant will read it. Saved in the matter's folder on this computer."),
      text, err,
    ], [button("Cancel", "ghost", closeDialog), save]);
  }

  async function reviewDraftDialog(m, onSaved) {
    const text = input("textarea");
    text.rows = 16;
    const date = input("date");
    const origin = m.intake_origin || {};
    date.value = origin.suggested_priority_date || (m.pre_filing_default ? "" : m.date_bound);
    try { text.value = (await api(`/api/disclosure?id=${enc(m.id)}`)).text; }
    catch (e) { toast(e.message, "error"); return; }
    // The draft is Markdown, and in the box it read as "#", "##" and ">" (21 Oct audit). Above the box, the same text
    // as it reads, folded on request; the box stays what is edited and saved. Built by common.js markdown(), text
    // nodes only.
    const shown = el("div", "md-preview");
    const paintPreview = () => { clear(shown); shown.append(markdown(text.value)); };
    let previewTimer = null;
    text.addEventListener("input", () => { clearTimeout(previewTimer); previewTimer = setTimeout(paintPreview, 250); });
    paintPreview();
    const preview = el("details", "md-preview-fold", el("summary", "", "How it reads"), shown);
    preview.open = true;
    const err = el("p", "form-error");
    const save = button("Save reviewed draft", "primary", async () => {
      err.textContent = "";
      if (!text.value.trim()) { err.textContent = "Enter the disclosure before saving your review."; text.focus(); return; }
      if (!date.validity.valid) { err.textContent = "Choose a valid priority date or leave it blank to use today."; date.focus(); return; }
      save.disabled = true;
      try {
        await api("/api/intake/review", { id: m.id, text: text.value, priority_date: date.value });
        closeDialog(); toast("Draft reviewed. You can now start a session."); onSaved();
      } catch (e) { err.textContent = e.message; save.disabled = false; }
    });
    dialog("Review draft matter", [
      el("p", "", "Check the AI's description against its supporting passage. Correct missing or overstated features before searching."),
      el("p", "sub", `Source: ${origin.source_name || "uploaded document"}`),
      preview,
      field("Disclosure", text, "What you edit and save. The view above follows it."),
      field("Priority date", date, origin.suggested_priority_date && origin.date_source === "git"
        ? `Suggested from the repository's history: the quoted lines took their present form by ${origin.suggested_priority_date}. Commit dates are what the committer's computer said, not proof. Confirm it, or enter the date you can prove.`
        : origin.suggested_priority_date
        ? "Suggested by the AI from the source. Confirm it; leave blank to use today."
        : "No priority date was supplied. Leave blank to use today, or enter the date you have confirmed."),
      err,
    ], [button("Cancel", "ghost", closeDialog), save]);
  }

  // What a draft was read from (0.9.124 test: a repository draft said "Created from your document"). Drafts made
  // before the record said so are told apart by the git location only a repository draft carries.
  const draftSource = (m) => {
    const o = m.intake_origin || {};
    return o.source_kind === "repo" || o.repo ? "repository" : "document";
  };

  // ── starting a session ──
  const watching = new Map();       // launch id → timer
  // A dismissed failure is not shown again on this tab; the server keeps reporting it for a while.
  const DISMISSED = "anteriora-dismissed-launches";
  function launchDismissed(id) {
    try { return (JSON.parse(sessionStorage.getItem(DISMISSED) || "[]")).includes(id); } catch (_) { return false; }
  }
  function dismissLaunch(id) {
    try {
      const ids = JSON.parse(sessionStorage.getItem(DISMISSED) || "[]");
      sessionStorage.setItem(DISMISSED, JSON.stringify([...ids, id].slice(-50)));
    } catch (_) { /* storage off: it shows again on the next visit */ }
  }

  // `reading`: the launch is a document or repository reading, not a session on a matter; `finished` says the
  // reading itself is done while its session stays open for questions.
  function launchBox(matterId, launch, onChange, reading) {
    const box = el("div", "launch");
    const paint = (l) => {
      clear(box);
      if (!l) return;
      paintState(l);
      // This start took one more unit, the last one's searches being used up (anteriora_billing): said as it is.
      if (l.notice) box.append(el("div", "launch-notice", l.notice));
    };
    const paintState = (l) => {
      if (l.state === "starting") {
        box.className = "launch starting";
        box.append(el("div", "", el("span", "dot"), el("b", "", " Starting a session… "),
          l.phase === "setup"
            ? `setting up the assistant program on this computer first; this happens once (${l.elapsed} s; usually about a minute).`
            : `checking the sealed machines it uses from this computer (${l.elapsed} s; usually under a minute).`));
      } else if (l.state === "ready") {
        // A name check started from the dialog opens itself once it is ready (UX review, 22 Oct: five clicks
        // and two pages before a search ran). Only that path sets the flag, and it is cleared on first use.
        let auto = "";
        try { auto = sessionStorage.getItem("anteriora-auto-open") || ""; } catch (_) { /* storage off: no auto-open */ }
        if (auto && auto === matterId && l.url) {
          try { sessionStorage.removeItem("anteriora-auto-open"); } catch (_) { /* ignore */ }
          openLocal(l.url);
          return;
        }
        box.className = "launch ready";
        const since = l.started_at ? new Date(l.started_at * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false }) : "";
        // A reading is not "a session on this matter" (0.9.124 test): it is said as a reading, and once the reading
        // is done it says so, rather than reading as still at work.
        const lead = !reading ? "A session is open on this matter. "
          : reading.finished ? "Reading done. " : "Reading in progress. ";
        const rest = reading && reading.finished
          ? "Its session is still open, so you can ask about the drafts; end it when you are done."
          : `${since ? `Running since ${since}. ` : ""}Opening it takes you back into that session.`;
        box.append(el("div", "", el("b", "", lead), rest),
          el("div", "row actions",
            button("Open the session", "primary", () => openLocal(l.url)),
            // END IT FROM HERE. Without this a session could only be ended from inside its own tab, so one
            // whose page is unreachable — closed, crashed, or a 127.0.0.1 link opened from another machine
            // — left its matter permanently undeletable with no remedy the reader could reach.
            button("End this session", "ghost", async () => {
              if (!(await confirmBox("End this session?",
                    "The session stops and its page closes. Searches and marks already recorded are kept."))) return;
              try {
                await api("/api/sessions/end", { id: l.matter || matterId });
                toast("Session ended.", "info");
                if (onChange) onChange();
              } catch (e) { toast(`Could not end it: ${e.message}`, "error"); }
            })));
      } else if (l.state === "failed") {
        box.className = "launch failed";
        box.append(failureNote("The session didn't start.", l.message, l.detail));
        // It stays until you act on it. It used to refresh the page the moment it failed, and the refreshed
        // page only knows about sessions that are starting or running — so the reason flashed for a second
        // and vanished, leaving "nothing happened" as the only feedback.
        box.append(el("div", "row actions",
          button("Try again", "primary", () => { clear(box); box.remove(); startSession(matterId, onChange); }),
          button("Dismiss", "ghost", () => { dismissLaunch(l.id); box.remove(); onChange(); })));
        // Once the key is replaced the failure it explained is over: the red card goes with it (rc 0.9.125, shot 10:
        // "Press Replace key" stayed on screen under the "Key replaced" notice).
        if (l.key_problem) box.append(replaceKeyButton(() => { dismissLaunch(l.id); box.remove(); if (onChange) onChange(); }, "primary"));
      } else {
        box.className = "launch";
        box.append(el("div", "", l.message || "The session has ended."));
      }
    };
    paint(launch);
    if (launch && launch.state === "starting" && !watching.has(launch.id)) {
      const timer = setInterval(async () => {
        try {
          const l = await api(`/api/launch?id=${enc(launch.id)}`);
          paint(l);
          if (l.state !== "starting") {
            clearInterval(timer);
            watching.delete(launch.id);
            // The page re-renders from the server's one state. A failure survives that: the server keeps
            // reporting it until it is dismissed (Launches.shown_for), so it no longer flashes and vanishes.
            onChange();
          }
        } catch (_) { /* keep trying */ }
      }, 1500);
      watching.set(launch.id, timer);
    }
    return box;
  }

  // A failure, as a person should meet it: what happened and what to do in words, and what the program
  // actually printed folded away for whoever has to fix it.
  function failureNote(headline, message, detail) {
    const box = el("div", "failure-note", el("div", "failure-head", headline),
      el("div", "failure-body", message || "No reason was recorded."));
    if (detail) {
      const d = el("details", "failure-detail", el("summary", "", "Technical details"), el("pre", "", detail));
      box.append(d);
    }
    return box;
  }

  // Is patent search offline right now? Asked when a patent session is about to start, so the answer is current
  // (the server keeps a probe for 30 seconds). Unknown counts as not offline: this only decides whether to warn.
  async function searchOfflineNow() {
    try {
      const d = await api("/api/search-status");
      return d.configured && !d.reachable ? d : null;
    } catch (_) { return null; }
  }

  // `info`: what this page knows of the matter (whether its permit still covers a session) and the element pressed,
  // next to which a "no units left" message goes. Without it (or without `kind`) the server decides alone.
  async function startSession(matterId, onChange, kind, info) {
    const i = info || {};
    if (!(await unitsAllow(kind === "name" ? "name_check" : "search", kind ? i.covered : undefined, showNoUnitsAt(i.at)))) return;
    // A prior-art session with the search machine offline: say so first, and let the person choose (0.9.124 test:
    // it started as usual and the outage surfaced as failed searches). A name check never uses it.
    const off = kind && kind !== "name" ? await searchOfflineNow() : null;
    if (off && off.startable) {
      // Started on request (0.9.129): opening a patent session asks for it, unless it is already starting or the
      // service has declined. The session opens straight away; the assistant works on the disclosure meanwhile.
      const rem = off.remote || {};
      const already = rem.state === "starting" || rem.state === "ready" || off.requested_at || rem.declined;
      if (!already) {
        let r = {};
        try { r = await api("/api/search-start", {}); } catch (e) { r = { ok: false, reason: e.message }; }
        toast(r.ok ? "Patent search is starting: usually ready in 15 to 20 minutes. The assistant can work on the disclosure meanwhile."
                   : r.reason, r.ok ? "info" : "error");
      }
    } else if (off && !(await confirmBox("Patent search is offline right now",
          "You can still open a session and work on the disclosure with the assistant. It can't search until patent "
          + "search is back, and nothing is sent to the search machine while it is offline.", "Open the session anyway"))) return;
    try {
      await api("/api/sessions", { id: matterId });
      onChange();
    } catch (e) {
      toast(e.message, "error");
      if (/(Anteriora|InferRoute) key/.test(e.message)) location.hash = "#/";
    }
  }

  // Terms, privacy and support, under the Matters page and Help (22 Oct, before the first paid pilot). The two
  // pages open through openLocal; the support address is text, so it can be selected and copied.
  function legalFooter() {
    const f = $("legal");
    if (!f.childNodes.length) {
      f.append(button("Terms of sale", "link", () => openLocal("https://inferroute.ai/terms")), " · ",
        button("Privacy", "link", () => openLocal("https://inferroute.ai/privacy")), " · ",
        el("span", "selectable", "Support: support@inferroute.ai"), " · ",
        el("span", "", "Not legal advice"),
        el("p", "sub patent-credit selectable", PATENT_DATA_CREDIT),
        el("p", "sub trademark-credit selectable", TRADEMARK_DATA_CREDIT));
    }
    return f;
  }

  // The first thing a computer without a key shows. The key is typed or pasted into a masked field, sent to
  // this computer's own page, checked with InferRoute, and saved here; it is never shown again.
  function keyCard(done, replace) {
    const keyInput = input("password", "inf_…");
    keyInput.autocomplete = "off";
    keyInput.spellcheck = false;
    const err = el("p", "form-error", "");
    const save = button("Save the key", "primary", async () => {
      err.textContent = "";
      save.disabled = true;
      try {
        await api("/api/key", { key: keyInput.value });
        keyInput.value = "";
        toast(replace ? "Key replaced. You can start sessions." : "Key saved. You can start sessions.", "info");
        refreshUnits();                                 // another key may be another account (or the first Anteriora key)
        done();
      } catch (e) { err.textContent = e.message; save.disabled = false; }
    });
    keyInput.addEventListener("keydown", (ev) => { if (ev.key === "Enter") save.click(); });
    return el("div", "card key-card",
      el("h2", "", replace ? "Replace your Anteriora key" : "Add your Anteriora key"),
      el("p", "", replace
        ? "Paste the key InferRoute sent you. It is checked with InferRoute first, and replaces the saved one only if InferRoute accepts it."
        : "Anteriora needs the key InferRoute sent you before it can run a session. Paste it here once; it "
        + "is kept on this computer only, in a file only you can read. Sharing and Help work without it."),
      // The pilot is onboarded by hand (22 Oct): someone without a key needs to know who to ask.
      el("p", "sub selectable", "No key yet? Make one at anteriora.inferroute.ai/account/key. A key made on inferroute.ai is a different key and does not work in Anteriora."),
      field("Your key", keyInput, "It starts with inf_. Nothing is sent anywhere until you press the button, and then only to InferRoute, to check it."),
      err, el("div", "dialog-actions", save));
  }

  // "Replace key", wherever a key can be the problem: under a failure caused by it, and in the settings on the
  // Matters page. The box that takes a key used to show only when none was saved, so a wrong or withdrawn key
  // was a dead end (23 Oct).
  function replaceKeyButton(onDone, cls) {
    const holder = el("div", "");
    const b = button("Replace key", cls || "ghost", () => {
      b.hidden = true;
      holder.append(keyCard(() => { clear(holder); b.hidden = false; if (onDone) onDone(); }, true));
    });
    return el("div", "replace-key", b, holder);
  }

  // ── pages ──
  const page = () => $("page");
  function stopWatching() { for (const t of watching.values()) clearInterval(t); watching.clear(); }

  // ── is the search machine up, and when is it meant to be ──
  //
  // The sealed search machine is scheduled, not permanent, so "not answering" is usually the timetable
  // rather than a fault — and saying "unavailable" flatly would read as breakage twenty-two hours a day.
  // The window comes from the server as instants: the hours are named in Paris time, and anyone reading
  // this from another timezone is told what that is where they are, because "13:00 Paris" is the kind of
  // detail a person gets wrong once and then misses the window.
  const hourAt = (iso, tz) => {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "";
    return d.toLocaleTimeString([], tz ? { hour: "2-digit", minute: "2-digit", hour12: false, timeZone: tz }
                                       : { hour: "2-digit", minute: "2-digit", hour12: false });
  };
  function untilText(iso) {
    const mins = Math.round((new Date(iso).getTime() - Date.now()) / 60000);
    if (!Number.isFinite(mins) || mins <= 0) return "";
    if (mins < 60) return `in ${mins} min`;
    const h = Math.floor(mins / 60), m = mins % 60;
    return m ? `in ${h} h ${m} min` : `in ${h} h`;
  }
  function searchStatusBar(d, onStart) {
    const STILL_WORKS = "Name checks and readings still work.";
    // The window in Paris, and the same instant where the reader is — shown only when they differ.
    const parisOpen = hourAt(d.opens_at, d.tz), parisClose = hourAt(d.closes_at, d.tz);
    const hereOpen = hourAt(d.opens_at), hereClose = hourAt(d.closes_at);
    const elsewhere = hereOpen !== parisOpen;
    const timetable = `every day ${String(d.from_hour).padStart(2, "0")}:00–${String(d.to_hour).padStart(2, "0")}:00 Paris time`;
    let dot = "closed", head = "", sub = "", action = "";
    if (!d.configured) {
      head = "Patent search is not set up on this computer";
      sub = "Nothing is sent to a search machine until it is. You can still work on a disclosure.";
    } else if (d.mode === "always") {
      // A MACHINE THAT KEEPS NO TIMETABLE IS NEVER GIVEN ONE. Every sentence below names opening hours,
      // and on 2026-10-01 the search enclave was deployed to run continuously while this page still had a
      // 13:00–15:00 window compiled in — so it would have told a client "closed until 13:00" about a
      // machine that was up. A confident timetable is worse than none: nobody questions a timetable.
      if (d.reachable) {
        dot = "open";
        head = "Patent search is available";
        sub = "";
      } else if (d.startable) {
        // STARTED ON REQUEST (0.9.129). The machine runs only when someone asks, and takes 15 to 20 minutes to be
        // ready (about 14 min measured from creation, plus up to 2 min before the controller sees the request), so the
        // page offers the request here, where a person sees it before they need a search, and says plainly that they
        // can keep working. What the wake service says is availability only, like the dot.
        const r = d.remote || {};
        const askedMs = d.requested_at ? Date.now() - new Date(d.requested_at).getTime() : null;
        const readyBy = r.ready_by || (d.requested_at ? new Date(new Date(d.requested_at).getTime() + 20 * 60000).toISOString() : "");
        const late = readyBy && Date.now() > new Date(readyBy).getTime() + 5 * 60000;
        if (r.declined) {
          // The service declined (its spend limits, or the end of its credit): a Try again would be declined too.
          dot = "trouble";
          head = "Patent search can't be started right now";
          sub = `The service's limit for starting it has been reached. Write to support@inferroute.ai if you need it today. ${STILL_WORKS}`;
        } else if (r.state === "ready") {
          // Running, says the service, yet this computer cannot reach it: a network in between, most often.
          dot = "trouble";
          head = "Patent search is running, but this computer can't reach it";
          sub = `A firewall or network filter may be blocking it. Write to support@inferroute.ai. ${STILL_WORKS}`;
        } else if ((r.state === "starting" && !late) || (askedMs !== null && askedMs < 4 * 60000)) {
          dot = "starting";
          head = "Patent search is starting";
          sub = (readyBy ? `Usually ready by ${hourAt(readyBy)}, 15 to 20 minutes after it was asked for. ` : "Usually ready 15 to 20 minutes after it was asked for. ")
            + `You can keep working meanwhile: this line changes when it is ready. ${STILL_WORKS}`;
        } else if (askedMs !== null || late) {
          dot = "trouble";
          head = "Patent search has not started";
          sub = `It was asked for${d.requested_at ? ` at ${hourAt(d.requested_at)}` : ""} and is not ready. Try again, or write to support@inferroute.ai. ${STILL_WORKS}`;
          action = "Try again";
        } else {
          dot = "closed";
          head = "Patent search is switched off for now";
          sub = `It starts when you ask, and is usually ready 15 to 20 minutes later. Start it now and keep working on your matters meanwhile. ${STILL_WORKS}`;
          action = "Start patent search";
        }
      } else {
        // OFFLINE, SAID AS AN OUTAGE (0.9.124 test: "cannot be found… it needs looking at" read as breakage,
        // with no times and nobody to ask). Not found and not answering are the same news to the reader: no
        // search for now, everything else works. This machine keeps no published hours, so the line names who
        // to ask instead of inventing a time.
        dot = "closed";
        head = "Patent search is offline right now";
        sub = `${STILL_WORKS} Questions: support@inferroute.ai.`;
      }
    } else if (d.open_now && d.reachable) {
      dot = "open";
      head = `Patent search is open until ${parisClose} Paris time`;
      sub = (elsewhere ? `That is ${hereClose} where you are. ` : "") + `Open ${timetable}.`;
    } else if (d.found === false || (d.open_now && !d.reachable)) {
      // Offline when it should not be. Its published hours are given, and who to ask if it stays that way:
      // its address not being found may mean it is not coming back on its own, so the hours alone could leave
      // a person waiting for an opening that does not come.
      dot = "closed";
      head = "Patent search is offline right now";
      sub = `${STILL_WORKS} It is scheduled ${timetable}. If it stays offline, write to support@inferroute.ai.`;
    } else if (d.reachable) {
      dot = "open";
      head = "Patent search is answering, outside its usual hours";
      sub = `It normally runs ${timetable}.`;
    } else {
      head = `Patent search is closed — opens ${untilText(d.opens_at) || "shortly"}`;
      sub = `Next at ${parisOpen} Paris time${elsewhere ? ` (${hereOpen} where you are)` : ""}, ${timetable}.`;
    }
    const bar = el("div", `search-status ${dot}`, el("span", "status-dot"),
      el("div", "", el("div", "status-head", head), el("div", "sub", sub)));
    // Availability is not verification, and a green line could be read as "checked and safe". The machine
    // is verified against the signed reference when a search actually runs, not by this page.
    if (d.reachable) bar.append(el("span", "sub status-aside", "Availability only — the machine is checked when a search runs."));
    if (action && onStart) {
      const note = el("div", "sub");
      const b = button(action, "", async () => {
        b.disabled = true;
        clear(note);
        let r = {};
        try { r = await api("/api/search-start", {}); } catch (e) { r = { ok: false, reason: e.message }; }
        if (!r.ok) { b.disabled = false; note.append(r.reason || "The request did not go through. Try again in a minute."); return; }
        onStart();
      });
      bar.append(el("div", "status-aside", b, note));
    }
    return bar;
  }
  async function mountSearchStatus(host) {
    const slot = el("div", "");
    host.append(slot);
    // Every minute as before; every 20 seconds while the machine is starting, so the line turns green soon after.
    let fast = false;
    const paint = async () => {
      let starting = fast;
      try {
        const d = await api("/api/search-status");
        clear(slot);
        slot.append(searchStatusBar(d, paint));
        starting = Boolean(d.startable && !d.reachable && ((d.remote || {}).state === "starting" || d.requested_at));
      } catch (_) {
        // keep the last line; the next poll is still scheduled below (one failure must not freeze it)
      } finally {
        if (starting !== fast && watching.has("search-status")) {
          clearInterval(watching.get("search-status"));
          watching.delete("search-status");
        }
        fast = starting;
        if (!watching.has("search-status")) watching.set("search-status", setInterval(paint, fast ? 20000 : 60000));
      }
    };
    await paint();
  }

  // ONE definition of a matter card.
  function matterCard(m) {
    const open = () => { location.hash = `#/matter/${enc(m.id)}`; };
    // A matter with a session going says so, and its button goes back into that session (21 Oct audit: the card
    // read "0 sessions" and offered "Start a session" while one ran). `m.running` is the same launch the matter page
    // shows, and the server counts it in `m.sessions` once it is open.
    const live = m.running && m.running.state === "ready" && m.running.url ? m.running : null;
    const starting = m.running && m.running.state === "starting";
    const start = live ? button("Open the session", "primary start-session", (ev) => { ev.stopPropagation(); openLocal(live.url); })
      : starting ? button("Starting…", "primary start-session", (ev) => { ev.stopPropagation(); open(); })
      : button(m.needs_review ? "Review draft" : m.kind === "name" ? "Check the names" : "Start a session", "primary start-session", (ev) => {
      ev.stopPropagation();
      if (m.needs_review) open(); else startSession(m.id, open, m.kind || "invention", { covered: m.unit_covered, at: ev.currentTarget });
    });
    // What KIND of work each card is, at a glance (Henry, 22 Oct: name checks and patent matters looked the same).
    const kindKey = m.needs_review ? "draft" : m.kind === "name" ? "name" : "invention";
    const kindLabel = { name: "Name check", invention: "Prior-art search", draft: "Draft from a reading" }[kindKey];
    const body = el("div", "matter-body",
      el("div", `kind-chip kind-${kindKey}`, kindIcon(kindKey), el("span", "", kindLabel)),
      el("div", "matter-title", ...(m.client && m.client !== "Personal"
        ? [el("span", "client", m.client), el("span", "", " · ")] : []), el("b", "", m.matter)),
      m.kind === "name" ? el("div", "sub", !m.report_at ? "no report yet" : m.report_at.earlier ? `earlier report · ${localTime(m.report_at.at)}` : `report ready · ${localTime(m.report_at.at)}`)
        : el("div", "sub", `date bound ${m.date_bound || "—"}`),
      m.needs_review ? el("div", "warn-text", "Draft · needs disclosure and date review") : null,
      m.kind === "name" ? el("div", "stats",
        (m.names || []).length ? el("span", "", `${plural(m.names.length, "name", "names")}: ${m.names.slice(0, 3).join(", ")}${m.names.length > 3 ? ", …" : ""}`)
          : el("span", "warn-text", "no names yet"),
        el("span", "", plural(m.sessions, "check", "checks"))) :
      el("div", "stats",
        el("span", "", plural(m.sessions, "session", "sessions")),
        el("span", "", plural(m.searches, "search", "searches")),
        el("span", "", plural(m.marks, "mark", "marks")),
        m.disclosure_words ? el("span", "", `${m.disclosure_words} words`) : el("span", "warn-text", "no disclosure yet")),
      m.unit && !m.needs_review ? el("div", "sub unit-state", unitStateText(m.unit, true)) : null,
      live ? el("div", "live-text", "● session open now") : starting ? el("div", "sub", "a session is starting…")
        : el("div", "sub", m.sessions ? `last session ${localTime(m.last_activity)}` : `created ${localTime(m.created_at)}`),
      el("div", "matter-open", "Open this matter →"));
    const cardNode = el("div", `matter-card clickable kind-${kindKey}`, body, el("div", "matter-foot", start));
    cardNode.tabIndex = 0;
    cardNode.setAttribute("role", "link");
    cardNode.setAttribute("aria-label", `Open ${matterLabel(m)}`);
    body.addEventListener("click", open);
    cardNode.addEventListener("keydown", (e) => {
      if (e.target === cardNode && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); open(); }
    });
    return cardNode;
  }

  async function renderMatters() {
    const p = page();
    const refresh = () => renderMatters();
    let data;
    try { data = await api("/api/overview"); } catch (e) { return; }
    matterNames = Object.fromEntries((data.matters || []).map((m) => [m.id, matterLabel(m)]));
    clear(p);
    p.append(el("div", "page-head", el("h1", "", "Matters"),
      el("p", "sub", "Each matter is one invention, or the names you are considering for a product: its notes, its sessions with the assistant, and the records you keep.")));
    // No key, no sessions: say so FIRST, before anything the person could press and have fail. Sharing and
    // Help do not need one and stay as they are.
    if (data.key && !data.key.present) p.append(keyCard(() => refresh()));
    const keySetting = data.key && data.key.present
      ? el("details", "fold settings", el("summary", "", "Settings"),
          el("p", "sub", "An Anteriora key is saved on this computer. Replace it if you made a new one at anteriora.inferroute.ai/account/key, or if sessions or searches say it was not accepted."),
          replaceKeyButton(() => refresh()))
      : null;
    mountSearchStatus(p);
    p.append(el("div", "card key-card",
      el("h2", "", "Check product names"),
      el("p", "", "List the names you are considering. Anteriora searches the US, French and EU trademark registers and international registrations designating France or the EU on this computer and reports the registered marks that resemble each name, and why. It never says a name is free: that is a legal judgement."),
      el("div", "row", button("Check names", "primary", () => newMatterDialog({ kind: "name" })))));
    // This page is the version the server started with. When a newer one is installed, say so rather than let
    // the difference show up as a button that fails.
    if (data.update_waiting) {
      p.append(el("div", "update-note", el("b", "", "A newer version of Anteriora is installed. "),
        "To use it, quit Anteriora and open it again (if you started it from a terminal: press Ctrl+C there, then run anteriora home). "
        + "Sessions started from this page end with it, so finish them first."));
    }
    for (const l of data.running || []) {
      p.append(el("div", "running-row", el("span", "", `Session for ${l.matter}: `),
        l.state === "ready" ? button("Open the session", "primary small", () => openLocal(l.url)) : el("span", "sub", "starting…"),
        l.state === "ready" ? button("End it", "ghost small", async () => {
          if (!(await confirmBox("End this session?",
                "The session stops and its page closes. Searches and marks already recorded are kept."))) return;
          try { await api("/api/sessions/end", { id: l.matter }); toast("Session ended.", "info"); refresh(); }
          catch (e) { toast(`Could not end it: ${e.message}`, "error"); }
        }) : null));
    }
    try {
      const readings = (await api("/api/intakes")).documents || [];
      if (readings.length) {
        const history = el("details", "fold", el("summary", "", "Recent document readings"));
        for (const reading of readings) {
          history.append(el("div", "row", button(reading.source_name, "link", () => {
            location.hash = `#/document/${enc(reading.id)}`;
          }), el("span", "sub", `${reading.drafts || 0} drafts · ${localTime(reading.staged_at)}`)));
        }
        p.append(history);
      }
    } catch (e) {
      p.append(el("p", "form-error", `Document reading history could not be loaded. ${e.message}`));
    }
    if (!data.matters.length) {
      p.append(el("div", "empty-card",
        el("h2", "", "No matters yet"),
        el("p", "", "Create a matter, then start a session. For an invention, paste its disclosure: the assistant surveys published patents for related art, in sealed machines this computer checks first. For names, list the names and say what the product does: the assistant checks them against registered trademarks, searched on this computer."),
        el("div", "row", button("Create your first matter", "primary", newMatterDialog), button("How it works", "ghost", () => { location.hash = "#/help"; }))));
      await renderDeleted(p);
      if (keySetting) p.append(keySetting);
      return;
    }
    const grid = el("div", "matters");
    for (const m of data.matters) grid.append(matterCard(m));
    p.append(grid);
    if (data.recent.length) {
      p.append(el("h2", "section", "Recent sessions"));
      p.append(sessionTable(data.recent, true, liveMap(data.running)));
    }
    await renderDeleted(p);
    if (keySetting) p.append(keySetting);
  }

  const liveMap = (launches) => Object.fromEntries((launches || []).filter((l) => l.state === "ready" && l.url).map((l) => [l.matter, l]));

  // The session that is RUNNING is the newest row of its matter that began after the launch did: a matter runs one
  // at a time, and its record is written once the session is going, so for a while the newest row is the PREVIOUS
  // session and marking that one "open" would send the person into the wrong place. `live` maps matter id -> its
  // running launch (state "ready").
  const sessionStartedAfter = (s, l) => Date.parse(s.started_at) / 1000 >= (l.started_at || 0) - 5;
  // What a session did, counted the way its kind counts: a name check runs trademark searches on this computer,
  // not sealed patent searches, and "0 searches · 0 documents" after eight of them read as a check that did nothing.
  function sessionCounts(s) {
    if (s.kind === "names") {
      // Names, then the spellings searched for them when there were more (rc 0.9.125: "8 names" for 2 names).
      const out = [plural(s.tm_searches || 0, "trademark search", "trademark searches"), plural(s.names || 0, "name", "names")];
      if ((s.spellings || 0) > (s.names || 0)) out.push(plural(s.spellings, "spelling", "spellings"));
      return out;
    }
    return [plural(typeof s.searches === "number" ? s.searches : (s.searches || []).length, "search", "searches"),
      plural(s.documents || 0, "document", "documents")];
  }

  function sessionTable(sessions, withMatter, live) {
    const t = el("div", "sessions");
    const newest = new Set();
    for (const s of sessions) {
      const l = (live || {})[s.matter];
      if (l && !newest.has(s.matter) && sessionStartedAfter(s, l)) { newest.add(s.matter); s.__live = l; }
    }
    for (const s of sessions) {
      const matterId = s.matter;
      const row = el("button", "session-row",
        el("span", "when", localTime(s.started_at)),
        withMatter ? el("span", "matter-of", matterId) : null,
        // Where it ran, in words (0.9.124 test: a bare "browser" read like a column of jargon).
        el("span", "how", s.surface === "browser" ? "in the browser" : s.surface === "terminal" ? "in the terminal" : ""),
        ...sessionCounts(s).map((c) => el("span", "", c)),
        s.__live ? el("span", "live-text", "● open now")
          : s.failed ? el("span", "bad-text", "✗ didn't run")
          // A name check that ran no search checked no name (rc 0.9.125 re-test, N4): "0 trademark searches ·
          // ✓ checked" read as a clean result. The connection checks passing is not the check being done.
          : s.kind === "names" && !s.tm_searches ? el("span", "warn-text", "◐ no search ran")
          : el("span", s.checked ? "ok-text" : "warn-text", s.checked ? "✓ checked" : "◐ see details"));
      row.type = "button";
      // A session that is still open goes straight back INTO it; a finished one shows what it did, with a way to continue.
      row.addEventListener("click", () => {
        if (s.__live) openLocal(s.__live.url);
        else location.hash = `#/session/${enc(matterId)}/${enc(s.id)}`;
      });
      t.append(row);
    }
    return t;
  }

  // A mark's filing date, when the register gives one: every search has returned it, nothing showed it (15 Nov
  // design review), and it decides which mark is earlier. Worded as the assistant and the CLI word it.
  function filingDate(h) { return h && h.filed ? `, filing date ${h.filed}` : ""; }

  // ── a name's card on a name matter's page ──
  // The card holds labelled blocks side by side. Today there is one, "Trade marks"; a "Domains" block joins it in
  // .name-card-blocks when the names box ships (15 Nov design: two blocks, Trade marks first, both titled, never a
  // combined signal). Nothing stands in for it until then: an empty "Domains" box would read as "no domains found".
  const TM_REASON_COUNTS = [["same spelling", "same spelling"], ["sounds alike", "sound alike"]];

  // ── links you choose to open (privacy P10, cleared 15 Nov) ──
  // Built HERE from the register and the mark's number, never taken from a search result as a URL: the address
  // carries the number only (no query, no candidate name, no tracking), so nothing of the founder's goes with it.
  // "Look it up on the web" sends the mark's own text and nothing else. One click, one mark; never automatic, no
  // prefetch; opened with no referrer and no opener. The first click of each kind shows the cleared wording and
  // asks; it is also every link's tooltip. Privacy checks these strings and URLs in the build before release.
  const REGISTER_NAMES = { US: "USPTO", FR: "INPI", EU: "EUIPO", WO: "WIPO", AU: "IP Australia" };
  function registerUrl(reg, number) {
    const n = String(number || "");
    if (!/^[0-9]{1,12}$/.test(n)) return "";
    if (reg === "US") return `https://tsdr.uspto.gov/#caseNumber=${n}&caseType=SERIAL_NO&searchType=statusSearch`;
    if (reg === "EU") return `https://euipo.europa.eu/eSearch/#details/trademarks/${n.padStart(9, "0")}`;
    if (reg === "FR") return `https://data.inpi.fr/marques/FR${n}`;
    if (reg === "WO") return `https://www3.wipo.int/madrid/monitor/en/showData.jsp?ID=ROM.${n}`;
    if (reg === "AU") return `https://search.ipaustralia.gov.au/trademarks/search/view/${n}`;
    return "";
  }
  const registerWords = (reg) => `Opens this mark's page on the official register ${REGISTER_NAMES[reg]}. The register will see that this mark was looked at, from your internet address. Your own names are not sent.`;
  const webWords = (mark) => `Opens a web search for "${mark}" in your browser. DuckDuckGo will see this search, as with any search you make. This is not sealed.`;
  function openOutside(kind, url, words) {
    const go = () => { window.open(url, "_blank", "noopener,noreferrer"); };
    const seen = `anteriora-link-ok-${kind}`;
    let ok = false;
    try { ok = localStorage.getItem(seen) === "1"; } catch (e) { /* private mode: ask every time */ }
    if (ok) { go(); return; }
    dialog(kind === "web" ? "Look it up on the web" : "Open the register's page", [el("p", "", words)], [
      button("Cancel", "", () => closeDialog()),
      button("Open", "primary", () => { try { localStorage.setItem(seen, "1"); } catch (e) { /* ignore */ } closeDialog(); go(); })]);
  }
  function markLinks(h) {
    const out = [];
    const reg = registerUrl(h.register, h.number);
    if (reg && REGISTER_NAMES[h.register]) {
      const b = button(`${REGISTER_NAMES[h.register]} page`, "link", () => openOutside("register", reg, registerWords(h.register)));
      b.title = registerWords(h.register);
      out.push(b);
    }
    const text = String(h.text || "").trim();
    if (text) {
      const b = button("Look it up on the web", "link", () => openOutside("web", `https://duckduckgo.com/?q=${encodeURIComponent(text)}`, webWords(text)));
      b.title = webWords(text);
      out.push(b);
    }
    return out.length ? el("div", "mark-links", ...out) : null;
  }

  function markLine(h) {
    const yours = (h.overlapping_classes || []).length ? ` · in your classes ${h.overlapping_classes.join(", ")}` : "";
    return el("div", "search-hit",
      el("div", "", el("b", "", h.text), ` — ${h.register} ${h.number}, ${h.status}, classes ${(h.classes || []).join(", ") || "none recorded"}${filingDate(h)}${yours}`),
      el("div", "sub", (h.reasons || []).join("; ")),
      markLinks(h),
      // The same name filed again (another register or another filing) is listed here, not as its own row.
      ...((h.also || []).length ? [el("div", "sub", "Also filed as: " + h.also.map((a) =>
        `${a.register} ${a.number} (${a.status}, classes ${(a.classes || []).join(", ") || "none recorded"}${filingDate(a)})`).join("; "))] : []));
  }
  function tmSearchBlock(sr) {
    const hits = sr.hits || [];
    const n = hits.length;
    // Counts, not "40+ similar marks": the cap read as a verdict (UX review, 21 Oct). Since grouping a hit is a name
    // and "more" counts names; "filings" counts every filing under them, so "6 close names" never stands for 53. An
    // entry without "filings" predates grouping.
    const total = n + (sr.more || 0);
    const grouped = typeof sr.filings === "number";
    const unit = grouped ? ["close name", "close names"] : ["close mark", "close marks"];
    const filed = grouped && sr.filings > total ? ` (${sr.filings} filings)` : "";
    const counts = [];
    for (const [reason, said] of TM_REASON_COUNTS) {
      const k = hits.filter((h) => (h.reasons || []).includes(reason)).length;
      if (k) counts.push(`${k} ${said}`);
    }
    // Closest first, with the founder's classes raised but not first: past the listed marks there can be more in
    // their classes, so with more marks the counts are of those listed.
    if ((sr.classes || []).length) counts.push(`${hits.filter((h) => (h.overlapping_classes || []).length).length} in your classes`);
    const head = !n ? "No close registered word marks found in this data."
      : `${sr.more ? `${n} listed of ${total} ${unit[1]}` : plural(n, ...unit)}${filed}${counts.length ? ` · ${counts.join(" · ")}${sr.more ? " (of those listed)" : ""}` : ""}`;
    const opt = (sr.also || []).length ? ` · also searched: ${sr.also.join(", ")} marks` : "";
    const box = el("div", "tm-search",
      el("p", "sub", `${(sr.classes || []).length ? `Classes ${sr.classes.join(", ")}` : "All classes"} · searched as “${sr.name}” · ${localTime(sr.at)}${opt}`),
      el("p", "tm-counts", head));
    if (n) {
      const list = el("details", "search-log", el("summary", "", `All ${plural(n, ...unit)}${sr.more ? " listed" : ""}`), ...hits.map(markLine));
      if (sr.more) list.append(el("p", "sub", `…and ${sr.more} more, less close.`));
      box.append(list);
    }
    // A search that also covered Australian or Italian marks says what that costs and credits the data.
    for (const note of [...(sr.cautions || []), ...(sr.attribution || [])]) box.append(el("p", "sub", note));
    return box;
  }
  function nameCard(card) {
    const searches = card.searches || [];
    const tm = el("section", "name-block", el("h4", "", "Trade marks"),
      ...(searches.length ? searches.map(tmSearchBlock) : [el("p", "sub", "Not searched in this matter yet.")]));
    return el("div", "card name-card",
      el("div", "name-card-head", el("h3", "", card.name),
        card.noted ? null : el("span", "sub", "searched by the assistant; not in your notes")),
      el("div", "name-card-blocks", tm));
  }

  async function renderMatter(matterId) {
    const p = page();
    let m;
    try { m = await api(`/api/matter?id=${enc(matterId)}`); } catch (e) { clear(p); p.append(el("p", "form-error", e.message)); return; }
    clear(p);
    const refresh = () => renderMatter(matterId);
    // ONE state for the whole page: the launch the server reports (starting, ready, or a failure not yet
    // dismissed). The button, the box and the report line each read it, and any change re-renders the page:
    // "Starting…" stood beside "The session didn't start" beside "The assistant is checking your names now" (23 Oct).
    if (m.running && m.running.state === "failed" && launchDismissed(m.running.id)) m.running = null;
    const runState = m.running ? m.running.state : "";
    p.append(el("div", "crumbs", button("← Matters", "link", () => { location.hash = "#/"; })));
    const words = m.disclosure.disclosure_words;
    const isName = m.kind === "name";
    p.append(el("div", "page-head",
      el("h1", "", matterLabel(m)),
      el("p", "sub", isName ? `Name check · created ${localTime(m.created_at)}`
        : `Date bound ${m.date_bound}${m.pre_filing_default ? " (today's date, until you set the real priority date)" : ""} · created ${localTime(m.created_at)}`),
      m.unit && !m.needs_review ? el("p", "sub unit-state", unitStateText(m.unit, false), " ",
        button("About units", "link", explainUnits)) : null));
    let ix = null;
    if (isName) {
      try { ix = await api("/api/tm-index"); } catch (e) { /* shown below as not installed */ }
      if (!ix || !ix.installed) {
        const progress = el("p", "sub", ix && ix.installing ? ix.progress : "");
        let poll = null;
        const install = button(`Install the trademark data (${ix ? ix.download_mb : 250} MB download)`, "primary", async (ev) => {
          const b = ev.currentTarget; b.disabled = true; b.textContent = "Downloading and checking…";
          poll = setInterval(async () => {
            try { const st = await api("/api/tm-index"); if (st.progress) progress.textContent = st.progress; } catch (_) { /* keep the last line */ }
          }, 2000);
          try {
            await api("/api/tm-index/install", {});
            toast("Trademark data installed.", "info");
            // A check asked for before the data was here starts now, as it would have (see newMatterDialog).
            let pending = "";
            try { pending = sessionStorage.getItem("anteriora-auto-check") || ""; } catch (_) { /* none */ }
            if (pending && pending === m.id) {
              let auto = "names";
              try { auto = sessionStorage.getItem("anteriora-auto-kind") === "suggest" ? "suggest" : "names"; } catch (_) { /* names */ }
              try { sessionStorage.removeItem("anteriora-auto-check"); sessionStorage.removeItem("anteriora-auto-kind"); } catch (_) { /* ignore */ }
              try {
                await api("/api/sessions", { id: m.id, auto });
                try { sessionStorage.setItem("anteriora-auto-open", m.id); } catch (_) { /* opens by hand */ }
                toast("Your check is starting. The assistant opens in a moment.", "info");
              } catch (e) { toast(e.message, "error"); }
            }
            refresh();
          }
          catch (e) { toast(e.message, "error"); b.disabled = false; b.textContent = "Try the install again"; }
          finally { clearInterval(poll); }
        });
        p.append(el("div", "card key-card",
          el("p", "", "A name check searches a copy of the trademark registers kept on this computer, so a name you check is not sent to any register, search engine or website. Install it once; this version of Anteriora checks the file before using it."),
          ix ? el("p", "sub", `It holds ${ix.searched.join("; ")}. Data: ${ix.data}. ${ix.download_mb} MB to download, ${ix.disk_mb} MB on disk.`) : null,
          ix ? el("p", "sub", `Not in it: ${ix.not_searched.join("; ")}.`) : null,
          install, progress));
        return;
      }
      p.append(el("p", "sub", `Trademark data on this computer: ${ix.data}. Searched on this computer.`));
    }
    p.append(el("div", "row actions",
      m.needs_review ? button("Review draft", "primary", () => reviewDraftDialog(m, refresh))
        // A name check's running session is opened from the box below; a second button here did the same thing.
        : isName && runState === "ready" ? null
        : runState === "ready" ? button("Open your running session", "primary", () => openLocal(m.running.url))
        : runState === "starting" ? button("Starting…", "primary", () => {})
        // A failed start is answered by the box below (Try again), not by a second start button.
        : runState === "failed" ? null
        : button(isName ? "Check the names" : "Start a session", "primary",
          (ev) => startSession(m.id, refresh, isName ? "name" : "invention", { covered: m.unit_covered, at: ev.currentTarget })),
      button(isName ? "Edit names and product" : words ? "Edit disclosure" : "Write the disclosure", "ghost", () => editDisclosureDialog(m.id, refresh, isName)),
      button("Export the record", "ghost", async (ev) => {
        const b = ev.currentTarget;
        b.disabled = true;
        try {
          const r = await api("/api/export", { id: m.id });
          toast("Record exported.", "info");
          await renderMatter(matterId);
          openLocal(r.view);
        } catch (e) { toast(e.message, "error"); } finally { b.disabled = false; }
      })));
    if (!words) p.append(el("p", "warn-text", isName ? "This matter lists no names yet. Add the product and the names, then check them."
      : "This matter has no disclosure yet. Write it before starting a session, so the assistant has something to survey."));
    if (m.needs_review) p.append(el("p", "warn-text", `Created from your ${draftSource(m)}. Review the disclosure and date before starting a search.`));
    if (m.running) p.append(launchBox(m.id, m.running, refresh));

    if (isName) {
      let rep = null;
      try { rep = await api(`/api/name-check?id=${enc(m.id)}`); } catch (e) { /* no report shown */ }
      p.append(el("h2", "section", "Name check report"));
      const hasReport = Boolean(rep && rep.present);
      if (hasReport) {
        p.append(el("p", "sub", `Written by the assistant, ${localTime(rep.written_at)} · ${tilde(rep.file)}`), renderReport(rep.text));
      } else if (runState === "starting") {
        p.append(el("p", "", "The check is starting. The report appears here when it is written."));
      } else if (runState === "ready") {
        p.append(el("p", "", "The assistant is checking your names now. The report appears here when it is written (usually 10 to 15 minutes); you can watch it work in the session."));
      } else if (rep && (rep.earlier || []).length) {
        p.append(el("p", "sub", "No report from the latest check yet. The earlier reports are below."));
      } else {
        p.append(el("p", "sub", "No report yet. Press Check the names: the assistant searches each name on this computer and writes the report here."));
      }
      // What was searched comes after the report, folded once there is one: before any report it is what a founder
      // needs to know first; after, the report is.
      const coverage = el("details", "card coverage-card",
        el("summary", "", "What was searched, and what was not"),
        el("p", "", el("b", "", "What was searched: "), `${ix.searched.join("; ")}. Data: ${ix.data}. Searched on this computer; the names were not sent to any register, search engine or website. The assistant that reads your notes runs on the checked sealed machine.`),
        el("p", "", el("b", "", "Not searched: "), `${ix.not_searched.join("; ")}.`),
        el("p", "sub", "The report lists registered marks that resemble your names and why. It does not say whether you can use or register a name: that is a legal judgement, and the rights listed as not searched can still apply. Have a trademark professional review it before you file or launch."));
      coverage.open = !hasReport;
      p.append(coverage);
      // Each session writes its own report; the earlier ones are kept, so a second check never erases the first.
      const earlier = (rep && rep.earlier) || [];
      if (earlier.length) {
        p.append(el("h2", "section", "Earlier reports"));
        for (const r of earlier) {
          p.append(el("details", "search-log", el("summary", "", el("b", "", `Written ${localTime(r.written_at)}`), ` · ${r.file}`),
            renderReport(r.text)));
        }
      }
      // One card per name (design review, 15 Nov), replacing the flat list of every search. The marks are the search's
      // own, as it returned them on this computer: not retyped by the assistant, so their numbers, statuses, classes
      // and filing dates can be relied on as the register data says them. Words and counts only: no light, no score,
      // no grade, and the names in the order of the founder's notes, never ranked (an order by marks found is a grade
      // under another name).
      const cards = (rep && rep.names) || [];
      if (cards.length) {
        p.append(el("h2", "section", "Results for each name"));
        p.append(el("p", "sub", "Straight from the search on this computer. Each list is closest first, with the filings of one name (again, or in another register) grouped under it. If a name was searched again with the same classes, the latest search is shown."));
        for (const card of cards) p.append(nameCard(card));
        // Export for a trademark professional (15 Nov): the APP writes trademark-search-report.md in the matter folder
        // from the same searches as the cards above (scope, method, every listed mark, what was not searched). Trade
        // marks only; the assistant's name-check.md is the founder's reading and is not this document.
        const tmr = rep.tm_report;
        const where = el("p", "sub", tmr ? `Last written ${localTime(tmr.written_at)} · ${tilde(tmr.file)}` : "");
        where.hidden = !tmr;
        p.append(el("div", "card tm-export",
          el("p", "", "A trade mark search report for a professional: what was searched and how, every mark listed above, and what was not searched. Anteriora writes it from the searches on this computer; the assistant does not. A search, not a legal opinion or clearance."),
          el("div", "row actions", button("Export for a trademark professional", "ghost", async (ev) => {
            const b = ev.currentTarget;
            b.disabled = true;
            try {
              const r = await api("/api/tm-report", { id: m.id });
              where.textContent = `Written ${localTime(r.written_at)} · ${tilde(r.file)}`;
              where.hidden = false;
              toast(`Report written to ${tilde(r.file)}.`, "info");
            } catch (e) { toast(e.message, "error"); } finally { b.disabled = false; }
          })),
          where));
      }
    }
    p.append(el("h2", "section", "Sessions"));
    // The open session is a row from the moment it is open, as the home card counts it. Its record is written once
    // it is going, so until then it is listed from the launch, with the counts that record will hold (21 Oct audit:
    // the card, this list and the session's own footer each said something different).
    const rows = m.sessions.map((s) => ({ ...s, matter: m.id }));
    const live = liveMap(m.running ? [m.running] : []);
    if (live[m.id] && !rows.some((s) => sessionStartedAfter(s, live[m.id]))) {
      rows.unshift({ id: "", matter: m.id, started_at: new Date(live[m.id].started_at * 1000).toISOString(), surface: "browser",
                     searches: 0, documents: 0 });
    }
    if (!rows.length && (runState === "starting" || runState === "ready")) p.append(el("p", "sub", isName ? "The check now starting is listed here once it is open."
      : "The session now starting is listed here once it is open."));
    else if (!rows.length) p.append(el("p", "sub", isName
      ? "No sessions yet. Start one: the assistant reads your product and names, searches registered trademarks on this computer, and writes its report to name-check.md in the matter folder."
      : "No sessions yet. Start one: the assistant reads the disclosure and surveys published patents with you."));
    else p.append(sessionTable(rows, false, live));

    // A cleared mark is a row in the store's history, not a mark: the professional asked for NO opinion on
    // that document. Counted here it would show as a fourth kind ("US-X · cleared") and inflate the total,
    // which is the shape of bug where an unknown value is treated as a judgement.
    const markEntries = Object.entries(m.marks || {}).filter(([, v]) => v && v !== "cleared");
    if (!isName) p.append(el("h2", "section", "Your marks"));
    if (isName) { /* relevance marks are for patent documents */ }
    else if (!markEntries.length) p.append(el("p", "sub", "No marks yet. Mark documents in a session as relevant, not relevant, or known."));
    else {
      const counts = { relevant: 0, "not-relevant": 0, known: 0 };
      for (const [, v] of markEntries) counts[v] = (counts[v] || 0) + 1;
      p.append(el("p", "", `${counts.relevant} relevant · ${counts["not-relevant"]} not relevant · ${counts.known} known`));
      p.append(el("div", "mark-list", ...markEntries.map(([k, v]) => el("span", `mark-chip m-${v}`, `${k} · ${v.replace("-", " ")}`))));
    }

    p.append(el("h2", "section", "Records"));
    if (!m.exports.length) p.append(el("p", "sub", "No exported records yet. Export one to keep, share or check the matter's research."));
    else {
      const list = el("div", "sessions");
      for (const e of m.exports) {
        const result = el("div", "check-result");
        result.hidden = true;
        list.append(el("div", "record-row", el("span", "when", `Exported ${localTime(e.made_at)}`),
          el("span", "mono sub", tilde(e.folder)), button("Open record", "ghost small", () => openLocal(e.view)),
          button("Check this record", "ghost small", (ev) => runCheck(m.id, e.name, ev.currentTarget, result))),
          result);
      }
      p.append(list);
    }
    p.append(el("p", "sub folder-line", `Matter folder: ${tilde(m.disclosure.folder)}`));
    p.append(el("div", "danger-zone",
      el("div", "", el("b", "", "Delete this matter"),
        el("p", "sub", "Its disclosure, sessions, marks and exported records go to Recently deleted. You can restore "
          + "it from there for 30 days; after that it is erased from this computer.")),
      button("Delete matter", "danger small", () => deleteMatterDialog(m))));
  }

  // Deleting asks for the matter's name to be TYPED: a matter holds signed search records that cannot be made
  // again, and one click on the wrong button must not be enough to lose them.
  function deleteMatterDialog(m) {
    const typed = input("text", m.matter);
    const err = el("p", "form-error");
    const go = button("Delete matter", "danger", async () => {
      err.textContent = "";
      go.disabled = true;
      try {
        const r = await api("/api/matter/delete", { id: m.id, confirm: typed.value });
        closeDialog();
        toast(`${matterLabel(m)} deleted. Restore it from Recently deleted within ${r.days} days.`, "info");
        for (const left of r.left_in_place || []) toast(`Left in place, outside the Anteriora folder: ${left}`, "info");
        location.hash = "#/";
      } catch (e) { err.textContent = e.message; } finally { go.disabled = false; }
    });
    go.disabled = true;
    typed.addEventListener("input", () => { go.disabled = typed.value.trim() !== m.matter; });
    dialog(`Delete ${matterLabel(m)}?`, [
      el("p", "", "This moves the matter's disclosure, sessions, marks and exported records out of Anteriora. "
        + "They stay in Recently deleted for 30 days, where you can restore them, then they are erased."),
      field("Type the matter's name to confirm", typed),
      err,
    ], [button("Cancel", "ghost", closeDialog), go]);
    setTimeout(() => typed.focus(), 0);
  }

  async function renderDeleted(p) {
    let d;
    try { d = await api("/api/deleted"); } catch (e) { return; }
    if (!d.deleted.length) return;
    const list = el("div", "sessions deleted-list");
    for (const x of d.deleted) {
      const row = el("div", "record-row",
        el("span", "", x.matter),
        el("span", "sub", `deleted ${localTime(x.deleted_at)} · erased after ${new Date(x.erase_after).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" })}`),
        button("Restore", "ghost small", async (ev) => {
          const b = ev.currentTarget;                 // currentTarget is null again once this awaits
          b.disabled = true;
          try { const r = await api("/api/deleted/restore", { id: x.id }); toast(`${r.id} restored.`, "info"); renderMatters(); }
          catch (e) { toast(e.message, "error"); b.disabled = false; }
        }),
        button("Erase now", "danger small", async (ev) => {
          if (!window.confirm(`Erase ${x.matter} for good? This cannot be undone.`)) return;
          try { await api("/api/deleted/erase", { id: x.id }); toast(`${x.matter} erased.`, "info"); renderMatters(); }
          catch (e) { toast(e.message, "error"); }
        }));
      list.append(row);
    }
    p.append(el("h2", "section", "Recently deleted"),
      el("p", "sub", `Kept for ${d.days} days after deletion, then erased from this computer.`), list);
  }

  // ── checking an exported record, here, without a terminal (the words are common.js renderCheck) ──
  async function runCheck(matterId, name, btn, box) {
    btn.disabled = true;
    btn.textContent = "Checking…";
    clear(box);
    box.hidden = false;
    box.append(el("p", "sub", "Running the record's own verifier. This takes a few seconds."));
    let r;
    try { r = await api("/api/check", { id: matterId, name }); }
    catch (e) { clear(box); box.append(el("p", "form-error", `The check could not be run: ${e.message}`)); return; }
    finally { btn.disabled = false; btn.textContent = "Check this record"; }
    renderCheck(box, r);
  }

  const idleWords = (m) => { const n = Math.round(Number(m) || 30); return `This session ended after ${n} minute${n === 1 ? "" : "s"} with no activity. You can continue from it.`; };
  async function renderSession(matterId, sid, opts) {
    const p = page();
    let s;
    try { s = await api(`/api/session?id=${enc(matterId)}&sid=${enc(sid)}`); } catch (e) { clear(p); p.append(el("p", "form-error", e.message)); return; }
    clear(p);
    // "Matters › Personal / kettle-names": the crumb separator is not the "/" inside the matter's own name, which
    // read as a stray slash ("← Matters / Personal/kettle-names", rc 0.9.125 reopened session).
    p.append(el("div", "crumbs", button("← Matters", "link", () => { location.hash = "#/"; }), el("span", "sub", " › "),
      button((([c, ...m]) => matterLabel({ client: c, matter: m.join("/") }))(String(matterId).split("/")), "link",
        () => { location.hash = `#/matter/${enc(matterId)}`; })));
    p.append(el("div", "page-head", el("h1", "", `Session of ${localTime(s.started_at)}`),
      el("p", "sub", `${s.surface === "browser" ? "In the browser" : s.surface === "terminal" ? "In the terminal" : "Screen not recorded"} · ${sessionCounts(s.kind === "names" ? s : { ...s, searches: s.searches.length }).join(" · ")}`)));
    // A session whose assistant never ran says so first, in plain words, and claims nothing below it.
    if (s.failed) p.append(failureNote("This session didn't run.", s.failure, ""));
    // Ended for inactivity (probant_web.IDLE_MINUTES): one plain line; Continue is right below it.
    if (s.ended_reason === "idle") p.append(el("p", "sub idle-ended", idleWords(s.idle_minutes)));
    // Continue: a finished session cannot be resumed (a stored transcript is never reopened in attested mode), so this
    // starts a NEW session that begins from this one: its conversation, searches and marks are put in the matter's
    // folder for the assistant to read. One session at a time per matter.
    let running = null, isName = false, covered;
    try { const mm = await api(`/api/matter?id=${enc(matterId)}`); running = mm.running; isName = mm.kind === "name"; covered = mm.unit_covered; }
    catch (_) { running = null; }
    const next = el("div", "row actions");
    if (running && running.state === "ready") {
      next.append(button("Open your running session", "primary", () => openLocal(running.url)),
        el("span", "sub", "A session is already open on this matter, so a new one cannot start."));
    } else if (running && running.state === "starting") {
      next.append(button("Starting…", "primary", () => {}));
    } else {
      // Continue, for a name check as for an invention session (15 Nov): name checks keep their conversation now, and
      // the continuation's notes carry it with the trademark searches and the report that session wrote
      // (probant_home._continue_names). Same unit rule as any start: within the matter's paid cover, no new unit.
      const cont = button("Continue from this session", "primary", async (ev) => {
        if (!(await unitsAllow(isName ? "name_check" : "search", covered, showNoUnitsAt(ev.currentTarget)))) return;
        try { await api("/api/sessions", { id: matterId, continue_from: sid }); location.hash = `#/matter/${enc(matterId)}`; }
        catch (e) { toast(e.message, "error"); }
      });
      // "It uses one unit." only when the matter's current unit no longer covers it (anteriora-lead, 15 Nov): within the
      // cover a continued session reuses the matter's permit, and the relay serves only a live, in-date permit, so the
      // server is what decides; the page just says which case this is.
      const unitLine = covered === false ? " It uses one unit." : "";
      next.append(cont, el("span", "sub", (isName
        ? "Starts a new check that begins from this one: its conversation, searches and report are put in the matter's folder for the assistant to read. You can edit the first message before anything is sent."
        : "Starts a new session that begins from this one: its conversation, searches and marks are put in the matter's folder for the assistant to read. You can edit the first message before anything is sent.") + unitLine));
      // A fresh check of the names is still there, second: it writes its own report and keeps this one under "Earlier reports".
      if (isName) next.append(button("Check the names again", "ghost", (ev) => startSession(matterId, () => { location.hash = `#/matter/${enc(matterId)}`; },
          "name", { covered, at: ev.currentTarget })));
      // Arrived from a session page's Continue (#/continue/…): press it once, here, where the unit check runs.
      if (opts && opts.autoContinue) setTimeout(() => cont.click(), 0);
    }
    p.append(next);
    p.append(el("div", "checks",
      el("div", s.model.verified ? "ok-text" : "bad-text", s.model.verified ? `✓ The AI ran in a sealed machine this computer verified (${s.model.checks || "checks passed"})` : "✗ The AI machine was not verified in this session"),
      el("div", s.boxed ? "ok-text" : "warn-text", s.boxed ? "✓ The assistant worked in a closed box: no internet, only the matter's folder" : "◐ The assistant was not fully boxed in this session"),
      s.unanswered ? el("div", "warn-text", `◐ ${plural(s.unanswered, "search was", "searches were")} sent but never answered`) : null));

    p.append(el("h2", "section", "Conversation"));
    if (!s.conversation) {
      p.append(el("p", "sub", s.failed ? "Nothing was said in this session."
        : isName ? "This check's conversation wasn't kept (it ran before name checks kept theirs). Its report and every search it ran are on the matter page."
        : s.surface === "browser"
        ? "This session's conversation wasn't kept (it ran before conversations were kept)."
        : "Conversations aren't kept for terminal sessions. The searches below are."));
    } else {
      const conv = el("div", "conversation");
      let prev = null;
      for (const row of s.conversation) {
        const before = prev; prev = row;
        if (row.kind === "user") conv.append(el("div", "msg msg-user", row.text));
        else if (row.kind === "withdrawn") conv.append(el("div", "step", el("span", "step-dot", "·"), el("span", "", "You took this question back before it was sent: "), el("span", "msg-withdrawn", row.text)));
        else if (row.kind === "assistant") {
          const n = el("div", "msg msg-assistant"); n.append(markdown(row.text)); conv.append(n);
          // Said to be cut, so a reply that stops mid-sentence does not pass for an answer.
          if (row.cut) conv.append(el("div", "step", el("span", "step-dot", "·"), el("span", "", row.cut === "stopped" ? "You stopped this reply here." : "This reply was cut off here by a connection problem.")));
        } else if (row.kind === "redone") {
          // Only after a reply the record shows as cut: a retry of a reply that never showed a word is not a
          // rewrite of anything here, and the line made the next, ordinary reply read as a redo (rc 0.9.125 e2e).
          if (before && before.kind === "assistant" && before.cut === "error") conv.append(el("div", "step", el("span", "step-dot", "·"), el("span", "", "The assistant wrote that reply again from the start:")));
        } else if (row.kind === "search") {
          const what = row.feature ? ` · ${row.feature}` : row.like ? ` · documents like ${row.like}` : "";
          conv.append(el("div", "step", el("span", "step-dot", "·"), el("span", "",
            row.ok ? `Sealed search${row.search_no ? ` ${row.search_no}` : ""}${what}: ${plural(row.documents, "document", "documents")}` : "A search was not sent")));
        } else if (row.kind === "marks_read") conv.append(el("div", "step", el("span", "step-dot", "·"), el("span", "", "Read your relevance marks")));
        else if (row.kind === "approval") conv.append(el("div", "step", el("span", "step-dot", "·"), el("span", "", row.answer === "allowed" ? "You allowed searches to the search machine" : "You declined a search")));
      }
      conv.append(el("p", "sub", "Kept with the matter on this computer, readable only by your account."));
      p.append(conv);
    }

    p.append(el("h2", "section", "Searches"));
    if (s.kind === "names") {
      // A name check's searches ran on this computer, against the local copy of the trademark registers.
      const tm = s.trademark_searches || [];
      if (!tm.length) p.append(el("p", "sub", "No trademark search ran in this session."));
      else {
        p.append(el("p", "sub", "Searched on this computer, in the local copy of the trademark registers. The marks each search found are listed on the matter page."));
        const list = el("ol", "docs");
        for (const x of tm) {
          list.append(el("li", "doc past", el("span", "rank", String(x.n)),
            el("div", "", el("span", "key", x.name), el("span", "year", localTime(x.at)),
              el("div", "dtitle", `${typeof x.filings === "number" ? plural(x.marks, "similar name", "similar names") + (x.filings > x.marks ? ` (${x.filings} filings)` : "") : plural(x.marks, "similar mark", "similar marks")}${x.classes.length ? ` · classes ${x.classes.join(", ")}` : ""}`)),
            el("span", "")));
        }
        p.append(list);
      }
      return;
    }
    if (!s.searches.length) p.append(el("p", "sub", "No sealed search completed in this session."));
    for (const x of s.searches) {
      // A past search folds like any card: the heading is the handle, and it starts open.
      const card = el("details", "card");
      card.open = true;
      card.append(el("summary", "card-head", el("span", "title", `🔍 Search ${x.n}`), el("span", "sub", `${localTime(x.at)} · ${plural(x.documents.length, "document", "documents")}`)));
      if (x.query) card.append(el("div", "card-query", x.query.length > 400 ? `${x.query.slice(0, 400)}…` : x.query));
      const list = el("ol", "docs");
      x.documents.forEach((d, i) => {
        const mark = s.marks[d.key];
        const title = el("div", "dtitle", d.title);
        const row = el("li", "doc past",
          el("span", "rank", String(i + 1)),
          el("div", "", el("span", "key", d.key), d.year ? el("span", "year", String(d.year)) : null, title),
          mark ? el("span", `mark-chip m-${mark}`, mark.replace("-", " ")) : el("span", ""));
        title.addEventListener("click", () => row.classList.toggle("open"));
        list.append(row);
      });
      card.append(list);
      p.append(card);
    }
  }

  function renderHelp() {
    const p = page();
    clear(p);
    // What a name check searches comes only from the index this release pins (/api/tm-index, tm_search.coverage),
    // the same lists the report and the assistant use. No list is typed here: one would contradict the report under
    // another pin. Until the answer arrives, or if it fails, the page points to the report instead.
    const dl = el("li", "", "The search runs on this computer, in a copy of the registers downloaded once. A name is never sent to a trademark register, a search engine or a website. The assistant that reads your notes and writes the report runs on the checked sealed machine.");
    const covered = el("li", "", "The list of registers searched is in each report's coverage section.");
    const nameCheckHelp = el("ul", "", dl, covered,
      el("li", "", "The report lists registered marks that resemble each name and why, and questions to take to a trademark professional. It never says whether you can use or register a name: that is a legal judgement."));
    api("/api/tm-index").then((st) => {
      // download_mb is the pinned file's size (tm_install.INDEX["xz_bytes"], which the download is checked against).
      if (st.download_mb) dl.textContent = dl.textContent.replace("downloaded once.", `downloaded once (about ${st.download_mb} MB).`);
      if ((st.searched || []).length && (st.not_searched || []).length) {
        covered.textContent = `Searched: ${st.searched.join("; ")}. The data dates are shown on the matter page.`;
        covered.after(el("li", "", `Not searched: ${st.not_searched.join(", ")}.`));
      }
    }).catch(() => { /* keep the pointer to the report's coverage section */ });
    const sec = (title, ...nodes) => el("section", "help-section", el("h2", "", title), ...nodes);
    const para = (t) => el("p", "", t);
    const list = (...items) => el("ul", "", ...items.map((t) => el("li", "", t)));
    p.append(el("div", "page-head", el("h1", "", "How Anteriora works"),
      el("p", "sub", "An assistant for founders, for what came before your product: earlier patents, registered trademarks, and the inventions in your own work. It runs on a sealed machine this computer checks before a word is sent.")));
    // Support (Henry, 16 Nov): opens the account's Support page in the browser. That chat is not sealed, so it says so.
    p.append(el("div", "card support-card",
      el("p", "", el("b", "", "A question about the app? "),
        "Ask support: an assistant answers from Anteriora's own pages, and anything it cannot answer goes to the team, who reply by email. That chat is not sealed, so do not paste your invention or your names into it."),
      el("div", "row", button("Ask support", "primary", () => openLocal(SUPPORT_PAGE)))));
    p.append(
      sec("What you can do",
        list("Prior-art survey: describe an invention and the assistant searches about 30.4 million US, European and WIPO patent publications (titles and abstracts, to late October 2026) for the closest earlier ones.",
          "Read a document or a repository: point it at a text file, a folder, a git link or a GitHub repository. It lists each distinct invention it finds and drafts a matter for each, for you to review.",
          "Name check: list the names you are considering for a product. It searches the trademark registers listed under Name check below, on this computer, and reports the registered marks that resemble each name, and why.")),
      sec("1. Create a matter",
        para("A matter is one thing you research: an invention, or the names for a product. It keeps its notes, its sessions and its records in a folder on this computer."),
        list("For an invention: describe it in plain technical terms. Its date bound limits searches to documents published before it; leave today's date until you know your filing date.",
          "For names: say what the product does and list the names. Where you will sell it helps the assistant choose the classes.",
          "Name each matter as you like; put a client or a source in the name if you keep work for several.")),
      sec("2. Start a session",
        para("Start a session from the matter, then open it. Before any text is sent, this computer checks the sealed machine that runs the AI assistant, and for inventions the sealed patent search machine, then seals your text on this computer to them."),
        list("The panel on the right says what was checked, in plain words, with the technical detail one click away. If a check fails, nothing is sent to that machine.",
          "The assistant works in a box. The panel says which kind on this computer: a closed box (no internet, no files beyond the matter's folder), or only partly boxed, with the one-time step that completes it.",
          "The AI can be slow: a survey or a name check usually takes 5 to 15 minutes. You can leave the tab open and come back.")),
      sec("3. Prior-art survey",
        list("Ask for a prior-art survey, or for something more specific: one feature on its own, documents like one it found, or more results.",
          "Before its first patent search the assistant shows you the exact text it wants to send. Nothing is searched until you allow it.",
          "Mark documents as relevant, not relevant or known. Marks save as you click; the assistant reads them to steer its next searches but cannot change them.")),
      sec("4. Name check", nameCheckHelp),
      sec("5. Read a document or a repository",
        list("Choose a folder, a git link or a GitHub repository (connect GitHub to choose a private one). You choose which parts it reads; test code can be left out.",
          "It lists every distinct invention it finds, then writes one draft matter per invention. A large repository can take 30 to 45 minutes.",
          "Drafts are a starting point for you to check, not a finished description.")),
      sec("6. Keep the record",
        list("Export the record from the matter or the session. It opens with “At a glance”: what it holds, and who stands behind each line.",
          "Each patent search in it is signed by the search machine, with the hardware report that identifies it. Anyone can check it without trusting InferRoute: in the record's folder, run python3 verify_record.py with InferRoute's published reference.",
          "The record holds your description in plain text: store it as carefully as the original.")),
      sec("What stays private",
        list("Text sent to the AI assistant or the patent search machine is sealed on this computer to a machine it checked first.",
          "The network carries ciphertext; timing and message sizes remain visible. Software inside the sealed machines handles your text in the clear.",
          "Conversations are kept with the matter on this computer, readable only by your account.")),
      sec("What it can't prove",
        list("Hardware checks do not prove that software inside a machine cannot keep or disclose your text. The cloud platform's own components inside that boundary are part of what you trust.",
          "The AI check measures firmware, start-up and the operating system, not the model-serving software the machine loads after it starts. The search machine's fingerprint matches InferRoute's signed reference; an independent proof from source code to the running image is still missing.",
          "A search finds related documents. It doesn't prove novelty or that nothing else exists, and a name check is not a clearance search. None of this is legal advice.",
          "Browser extensions allowed to read every page can read these pages too. For sensitive work, use a browser profile without extensions.")),
      sec("Limits right now",
        list("Patent search reads each document's title and the start of its abstract, not the full text or the claims. Its ranked results cover US, EP and WO publications to late October 2026. Some search machines also return a short, separate list of patent families from a few further offices, shown under the ranking and labelled there with the offices it covers. Offices beyond US, EP and WO are searched only when that label names them; no other office is searched at all.",
          "There are no filters yet for classification, country or applicant.",
          "The name check covers US, French and EU word marks and international registrations designating France or the EU. The EU marks and the international registrations come from INPI's open-data copy, which misses some; Australian marks are searched only when you say you also file there, and other countries' registers are not searched.")),
      sec("In the terminal",
        para("Everything here also works in a terminal:"),
        list("anteriora new <matter> --priority-date YYYY-MM-DD",
          "anteriora open <matter>   (add --web for the browser)",
          "In a session: /relevant <number>, /not-relevant, /known, /marks, /next <n>, /proof, /quit",
          "anteriora export <matter>, and anteriora proof <matter> for the technical detail")));
  }

  // ── reading a document: the professional gives it, a sealed session reads it, they open what it proposes ──
  //
  // The browser reads the file and posts text to the local home server. The reading session then sends
  // that text encrypted to the checked AI model; it has no patent-search tool.
  function readDocumentDialog() {
    const client = input("text", "e.g. Personal or Acme");
    client.value = "Personal";
    const file = input("file");
    file.accept = ".txt,.md,.text,text/plain,text/markdown";
    const text = input("textarea", "…or paste the document here.");
    text.rows = 8;
    const err = el("p", "form-error");
    const chosen = el("p", "sub");
    let picked = "";
    file.addEventListener("change", async () => {
      const f = file.files && file.files[0];
      if (!f) return;
      err.textContent = "";
      if (!/\.(txt|md|text)$/i.test(f.name)) {
        err.textContent = "Choose a .txt or .md file. For a PDF or Word document, copy its text and paste it below.";
        file.value = "";
        return;
      }
      if (f.size > 16000000) {
        err.textContent = "This file is too large. Choose a smaller text file or paste the relevant section below.";
        file.value = "";
        return;
      }
      try {
        text.value = await f.text();
        picked = f.name;
        chosen.textContent = `${f.name} · ${text.value.length.toLocaleString()} characters`;
      } catch (e) { err.textContent = "Could not open that file. Try choosing it again, or paste its text below."; }
    });
    text.addEventListener("input", () => { err.textContent = ""; text.removeAttribute("aria-invalid"); });
    const go = button("Read it", "primary", async () => {
      err.textContent = "";
      const body = text.value.trim();
      if (!/^[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}$/.test(client.value.trim())) {
        err.textContent = "Enter a client name, for example Personal. Use letters, numbers, spaces, dots, dashes or underscores (up to 64 characters).";
        client.focus(); return;
      }
      if (!body) { err.textContent = "Choose a text file, or paste the document below."; text.setAttribute("aria-invalid", "true"); text.focus(); return; }
      if (text.value.length > 4000000) {
        err.textContent = "This document is too long (maximum 4 million characters). Split it or paste the relevant section.";
        text.setAttribute("aria-invalid", "true"); text.focus(); return;
      }
      // A reading takes a search unit of its own (no matter, so nothing covers it already).
      if (!(await unitsAllow("search", false, (t) => { err.textContent = ""; err.append(noUnitsNote(t)); }))) return;
      go.disabled = true;
      go.textContent = "Staging…";
      try {
        const r = await api("/api/intake", { text: text.value, name: picked || "pasted document", client: client.value.trim() });
        closeDialog();
        location.hash = `#/document/${enc(r.id)}`;
      } catch (e) {
        // No key yet: the card that takes it is on the Matters page. Say so, and take them there.
        if (/(Anteriora|InferRoute) key/.test(e.message)) { closeDialog(); toast(e.message, "error"); location.hash = "#/"; return; }
        err.textContent = `Could not start reading the document. ${e.message}`; go.disabled = false; go.textContent = "Read it";
      }
    });
    dialog("Read a document", [
      el("p", "", "The AI reads your document and creates one draft matter per invention, with a complete summary and supporting passage. "
        + "You review each disclosure and date before searching. No searches start automatically."),
      field("Document", file, "A .txt or .md file. Read locally, then sealed on this computer to the verified AI machine. No patent search runs during reading."),
      chosen,
      field("Or paste it", text),
      err,
    ], [button("Cancel", "ghost", closeDialog), go]);
  }

  function readRepoDialog() {
    const client = input("text", "e.g. Personal or Acme");
    client.value = "Personal";
    const path = input("text", "e.g. ~/code/my-product");
    const url = input("text", "https://github.com/you/project");
    const only = input("text", "optional, e.g. src firmware");
    const commit = input("text", "HEAD");
    commit.value = "HEAD";
    const err = el("p", "form-error");
    const preview = el("div", "sub");
    let seen = "";
    // Ways to name the repository, most convenient first (Henry, 19 Oct): choose it from GitHub (when this
    // version has the App), or choose a folder on this computer; pasting a git link and typing a path are the
    // quiet ones ("manually typing ... at most it should be a third option less highlighted").
    let mode = "folder", chosen = "", ghChosen = "";
    const reset = () => { seen = ""; clear(preview); go.textContent = "Preview files"; };
    for (const f of [path, url, only, commit]) f.addEventListener("input", () => { err.textContent = ""; reset(); });
    for (const f of [path, url, commit]) f.addEventListener("input", () => clear(choicesBox));

    const picked = el("p", "picked");
    const listing = el("div", "picker");
    const where = el("p", "sub");
    // Opening at the home folder meant a list of 90 and more entries to find one repository in (21 Oct audit). It
    // opens where the last repository was chosen from (remembered in this browser), else at a folder where code
    // usually is (the server picks the first that exists), and repositories come first, under a box that filters.
    const LAST_FOLDER = "anteriora-repo-folder";
    const filter = input("text", "Type to filter the folders here");
    filter.className = "picker-filter";
    filter.setAttribute("aria-label", "Filter the folders here");
    let here = null;
    function drawListing() {
      clear(listing);
      const r = here;
      if (!r) return;
      if (r.parent) listing.append(button("↑ Up one folder", "pick up", () => browse(r.parent)));
      if (r.git) listing.append(button("✓ Choose this folder (a git repository)", "pick repo", () => choose(r.path)));
      const q = filter.value.trim().toLowerCase();
      const dirs = r.dirs.filter((d) => !q || d.name.toLowerCase().includes(q));
      // Repositories first, each group in the server's (alphabetical) order.
      for (const d of [...dirs.filter((x) => x.git), ...dirs.filter((x) => !x.git)]) {
        listing.append(d.git ? button(`${d.name} — git repository, choose it`, "pick repo", () => choose(d.path))
                             : button(`${d.name} ›`, "pick", () => browse(d.path)));
      }
      if (!r.dirs.length) listing.append(el("p", "sub", "No folders here."));
      else if (!dirs.length) listing.append(el("p", "sub", "No folder here matches."));
      if (r.truncated) listing.append(el("p", "sub", "Only the first 500 folders are shown."));
    }
    filter.addEventListener("input", drawListing);
    async function browse(dir, fallback) {
      clear(listing); err.textContent = "";
      let r;
      try { r = await api(`/api/fs/dirs?path=${enc(dir || "")}`); }
      catch (e) { if (fallback) { browse(""); return; } err.textContent = e.message; return; }    // a remembered folder that is gone
      here = r;
      filter.value = "";
      where.textContent = tilde(r.path);
      drawListing();
    }
    const startBrowsing = () => {
      let last = "";
      try { last = localStorage.getItem(LAST_FOLDER) || ""; } catch (_) { last = ""; }
      browse(last, Boolean(last));
    };
    function choose(p) {
      try { localStorage.setItem(LAST_FOLDER, here && here.path !== p ? here.path : (here && here.parent) || p); } catch (_) { /* not remembered */ }
      chosen = p; reset(); clear(choicesBox); only.value = ""; err.textContent = "";
      clear(picked); picked.append(el("strong", "", "Repository: "), p, " ",
        button("Change", "link", () => { chosen = ""; clear(picked); folderBox.hidden = false; browse(p); }));
      folderBox.hidden = true;
    }
    const folderBox = el("div", "", where, filter, listing);
    const folderPane = el("div", "", picked, folderBox,
      el("p", "field-hint", "Folders marked git repository can be chosen. Only files tracked in git are read. Environment files, keys, "
        + "credential files, dependencies, build output and anything that looks like a secret are left out."));
    const urlPane = el("div", "", field("Git link", url,
      "Private repositories work when git on this computer is already signed in to them (an SSH key, or GitHub's gh auth login). "
      + "The repository is copied to this computer and read here, the same way as a folder."));
    const pathPane = el("div", "", field("Folder path", path, "The folder of a git repository on this computer."));

    // ── from GitHub: sign in with a short code, then pick from the repositories the App was given ──
    const ghPane = el("div", "");
    let ghPoll = null;
    const stopPoll = () => { if (ghPoll) { clearTimeout(ghPoll); ghPoll = null; } };
    const GH_PAGE = { device: "https://github.com/login/device", install: "https://github.com/apps/anteriora/installations/new" };
    const openOnGitHub = (page) => openLocal(GH_PAGE[page]);
    async function ghRender() {
      stopPoll(); clear(ghPane);
      let st;
      try { st = await api("/api/github"); } catch (e) { ghPane.append(el("p", "form-error", e.message)); return; }
      if (!st.connected) {
        ghPane.append(
          el("p", "", "Connect your GitHub account to choose one of your repositories, private ones included."),
          el("p", "field-hint", "Anteriora gets read-only access, and only to the repositories you choose on GitHub. "
            + "The repository is copied to this computer and read here."),
          el("div", "row actions", button("Connect GitHub", "primary", ghConnect)));
        return;
      }
      ghPane.append(el("p", "sub", `Signed in to GitHub as ${st.login}. `,
        button("Disconnect", "link", async () => { await api("/api/github/disconnect", {}); ghChosen = ""; ghRender(); })));
      ghPicked.hidden = !ghChosen;
      ghPane.append(ghPicked, ghList);
      if (!ghChosen) ghLoad();
    }
    const ghPicked = el("p", "picked");
    const ghList = el("div", "");
    async function ghLoad() {
      clear(ghList);
      ghList.append(el("p", "sub", "Loading your repositories…"));
      let r;
      try { r = await api("/api/github/repos"); } catch (e) { clear(ghList); ghList.append(el("p", "form-error", e.message)); return; }
      clear(ghList);
      const more = el("div", "row", button("Add or remove repositories on GitHub", "link small", () => openOnGitHub("install")),
        button("Refresh the list", "link small", ghLoad));
      if (!r.repos.length) {
        ghList.append(el("p", "", "Anteriora cannot see any of your repositories yet. Choose which ones it may read on GitHub, then come back here."),
          el("div", "row actions", button("Choose repositories on GitHub", "primary", () => openOnGitHub("install")),
            button("Refresh the list", "ghost", ghLoad)));
        return;
      }
      const filter = input("text", "Filter by name");
      const box = el("div", "picker");
      const draw = () => {
        clear(box);
        const q = filter.value.trim().toLowerCase();
        for (const repo of r.repos.filter((x) => !q || x.full_name.toLowerCase().includes(q))) {
          const when = repo.pushed_at ? ` · last push ${repo.pushed_at.slice(0, 10)}` : "";
          box.append(button(`${repo.full_name}${repo.private ? " · private" : ""}${when}`, "pick repo", () => ghChoose(repo.full_name)));
        }
        if (!box.firstChild) box.append(el("p", "sub", "No repository matches."));
      };
      filter.addEventListener("input", draw);
      if (r.repos.length > 8) ghList.append(filter);
      ghList.append(box, more);
      draw();
    }
    function ghChoose(name) {
      ghChosen = name; reset(); clear(choicesBox); only.value = ""; err.textContent = "";
      clear(ghPicked);
      ghPicked.append(el("strong", "", "Repository: "), name, " ",
        button("Change", "link", () => { ghChosen = ""; ghPicked.hidden = true; ghLoad(); }));
      ghPicked.hidden = false; clear(ghList);
    }
    async function ghConnect() {
      let c;
      try { c = await api("/api/github/connect", {}); } catch (e) { err.textContent = e.message; return; }
      clear(ghPane);
      const code = el("p", "code-big", c.user_code);
      ghPane.append(
        el("p", "", "On GitHub, enter this code:"), code,
        el("div", "row actions",
          button("Copy the code", "ghost", async () => {
            try { await navigator.clipboard.writeText(c.user_code); toast("Code copied", "info"); } catch (_) { /* shown above */ }
          }),
          button("Open GitHub", "primary", () => openOnGitHub("device"))),
        el("p", "field-hint", `The page is ${c.device_page}. You can also open it on another device. This window carries on by itself once you approve.`),
        button("Cancel", "link small", () => { stopPoll(); ghRender(); }));
      const tick = async () => {
        if ($("dialog").hidden || mode !== "github") { stopPoll(); return; }
        let r;
        try { r = await api("/api/github/poll", {}); } catch (e) { err.textContent = e.message; return; }
        if (r.status === "connected") { toast(`Connected to GitHub as ${r.login}`, "info"); ghRender(); return; }
        if (r.status === "pending") { ghPoll = setTimeout(tick, Math.max(3, c.interval) * 1000); return; }
        err.textContent = r.status === "denied" ? "GitHub sign-in was declined." : "The code expired. Connect again.";
        ghRender();
      };
      ghPoll = setTimeout(tick, Math.max(3, c.interval) * 1000);
    }

    const segGh = button("From GitHub", "seg", () => setMode("github"));
    segGh.hidden = true;
    const segFolder = button("Folder on this computer", "seg", () => setMode("folder"));
    const urlLink = button("or paste a git link", "link small", () => setMode("url"));
    const typeLink = button("or type a folder path", "link small", () => setMode("path"));
    function setMode(m) {
      mode = m; reset(); clear(choicesBox); err.textContent = "";
      ghPane.hidden = m !== "github";
      folderPane.hidden = m !== "folder"; urlPane.hidden = m !== "url"; pathPane.hidden = m !== "path";
      segGh.classList.toggle("on", m === "github"); segFolder.classList.toggle("on", m === "folder");
      urlLink.hidden = m === "url"; typeLink.hidden = m === "path";
      if (m === "github") ghRender(); else stopPoll();
      if (m === "folder" && !chosen && !listing.firstChild) startBrowsing();
      if (m === "url") url.focus();
      if (m === "path") path.focus();
    }

    // Too large for one reading: each folder with its size, ticked into "Only these folders" with a running
    // total against the limit, instead of a message that names a terminal option.
    const choicesBox = el("div", "choices");
    function showChoices(choices, limit) {
      clear(choicesBox);
      const total = el("p", "choices-total");
      const boxes = [];
      const update = () => {
        const on = boxes.filter((b) => b.box.checked);
        const n = on.reduce((a, b) => a + b.c.chars, 0);
        total.textContent = `Chosen: ${n.toLocaleString()} of ${limit.toLocaleString()} characters`;
        total.classList.toggle("over", n > limit);
        only.value = on.flatMap((b) => b.c.paths).join(" ");
        seen = ""; go.textContent = on.length ? "Preview these folders" : "Preview files";
      };
      for (const c of choices) {
        const box = document.createElement("input");
        box.type = "checkbox";
        box.addEventListener("change", update);
        boxes.push({ box, c });
        choicesBox.append(el("label", "choice", box, el("span", "", c.label),
          el("span", "sub", `${c.chars.toLocaleString()} characters · ${c.files} file${c.files === 1 ? "" : "s"}`)));
      }
      choicesBox.prepend(el("p", "field-label", "Choose what to read"));
      choicesBox.append(total);
      update();
    }

    const go = button("Preview files", "primary", async () => {
      err.textContent = "";
      if (!/^[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}$/.test(client.value.trim())) {
        err.textContent = "Enter a client name, for example Personal. Use letters, numbers, spaces, dots, dashes or underscores (up to 64 characters).";
        client.focus(); return;
      }
      if (choicesBox.firstChild && !only.value.trim()) { err.textContent = "Tick at least one folder to read."; return; }
      const source = mode === "github" ? { github: ghChosen } : mode === "folder" ? { path: chosen }
        : mode === "url" ? { url: url.value.trim() } : { path: path.value.trim() };
      if (mode === "github" && !ghChosen) { err.textContent = "Choose a repository from the list, or connect GitHub first."; return; }
      if (mode === "folder" && !chosen) { err.textContent = "Choose the folder of a git repository."; return; }
      if (mode === "url" && !source.url) { err.textContent = "Paste the git link of the repository."; url.focus(); return; }
      if (mode === "path" && !source.path) { err.textContent = "Enter the folder of a git repository on this computer."; path.focus(); return; }
      const req = { ...source, commit: commit.value.trim() || "HEAD", client: client.value.trim(),
                    only: only.value.trim() ? only.value.trim().split(/\s+/) : [] };
      go.disabled = true;
      try {
        if (!seen) {
          go.textContent = mode === "url" || mode === "github" ? "Getting the repository…" : "Checking…";
          const r = await api("/api/intake/repo", req);
          clear(preview);
          for (const line of r.preview) preview.append(el("p", "", line));
          if (r.choices && r.choices.length) showChoices(r.choices, r.limit);
          if (r.too_large || !r.files) { go.textContent = "Preview files"; go.disabled = false; return; }
          seen = r.commit;
          go.textContent = "Read these files";
        } else {
          // Reading the files takes a search unit; the preview above takes none.
          if (!(await unitsAllow("search", false, (t) => { err.textContent = ""; err.append(noUnitsNote(t)); }))) { go.disabled = false; return; }
          go.textContent = "Staging…";
          const r = await api("/api/intake/repo", { ...req, confirm: true, commit_seen: seen });
          closeDialog();
          location.hash = `#/document/${enc(r.id)}`;
          return;
        }
      } catch (e) {
        if (/(Anteriora|InferRoute) key/.test(e.message)) { closeDialog(); toast(e.message, "error"); location.hash = "#/"; return; }
        err.textContent = e.message; reset();
      }
      go.disabled = false;
    });
    dialog("Read a repository", [
      el("p", "", "The AI reads one commit of your code and creates one draft matter per technical idea it finds, with a summary and the passage it came from. "
        + "Each draft is located in your code and dated from your git history on this computer. You review every draft before searching."),
      el("div", "segs", segGh, segFolder),
      ghPane, folderPane, urlPane, pathPane, el("div", "row", urlLink, typeLink),
      field("Only these folders", only, "Optional. Separate with spaces. Use this for a large repository. Test code is left out unless you name its folder here."),
      field("Commit", commit, "HEAD is the latest commit. Uncommitted changes are never read."),
      preview,
      choicesBox,
      err,
    ], [button("Cancel", "ghost", closeDialog), go]);
    setMode("folder");
    // GitHub first when this version has the App; otherwise the folder picker is the first way.
    api("/api/github").then((st) => { if (st.configured) { segGh.hidden = false; setMode("github"); } }).catch(() => {});
  }

  // Proposals arrive WHILE the session reads, so this view refreshes itself until the reading ends. Keyed in
  // the same map the launch poller uses, so leaving the page stops it (route() clears them all).
  function watchDocument(id) {
    const key = `doc:${id}`;
    if (watching.has(key)) return;
    watching.set(key, setInterval(() => {
      if (location.hash.startsWith(`#/document/${enc(id)}`)) renderDocument(id);
      else { clearInterval(watching.get(key)); watching.delete(key); }
    }, 4000));
  }

  async function renderDocument(id) {
    const p = page();
    let d;
    try { d = await api(`/api/intake?id=${enc(id)}`); } catch (e) { clear(p); p.append(el("p", "form-error", e.message)); return; }
    clear(p);
    p.append(el("div", "crumbs", button("← Matters", "link", () => { location.hash = "#/"; })));
    p.append(el("div", "page-head", el("h1", "", d.meta.source_name),
      el("p", "sub", `${d.meta.chars.toLocaleString()} characters · staged ${localTime(d.meta.staged_at)}`)));
    if (d.finished) {
      // The reading is done: what it made, and what to do next (22 Oct test: nothing changed when it finished).
      const n = (d.drafts || []).length;
      p.append(el("div", "card key-card", el("p", "", el("b", "", `Reading finished at ${localTime(d.finished.at)} · ${n} draft matter${n === 1 ? "" : "s"}. `),
        "Next: open each draft below, check its description against its passage, confirm the priority date, then start a prior-art survey from it.")));
    }
    if (d.running) {
      p.append(launchBox(d.running.matter || `document · ${d.meta.source_name}`, d.running, () => renderDocument(id),
        { finished: Boolean(d.finished) }));
      // What the wait really is (22 Oct test: "a few minutes" against 14 before the first finding).
      const listMin = 5 + Math.round((d.meta.chars || 0) / 4000);
      if (!d.finished) p.append(el("p", "sub", `The AI first lists the inventions it finds (about ${listMin} minutes for ${(d.meta.chars || 0).toLocaleString()} characters), `
        + "then writes one draft every minute or so. You can leave this page: drafts are saved to your matters as they are written, "
        + "and the session shows what it is doing."));
      watchDocument(id);
    }
    if ((d.drafts || []).length) {
      p.append(el("h2", "section", "Draft matters created"));
      for (const draft of d.drafts) {
        const details = el("details", "fold", el("summary", "", "AI description and supporting passage"),
          el("p", "", draft.summary), el("blockquote", "quote", draft.quote));
        p.append(el("div", "card proposal", el("h3", "", draft.title),
          el("p", "sub", draft.needs_review ? "Needs disclosure and date review" : "Reviewed"),
          details, button(draft.needs_review ? "Review draft" : "Open matter", "primary small", () => {
            location.hash = `#/matter/${enc(draft.id)}`;
          })));
      }
    }
    if (d.proposals.length) p.append(el("h2", "section", "Proposed matters"));
    if (!d.proposals.length && !(d.drafts || []).length) {
      if (d.running) {
        p.append(el("p", "sub", "No findings yet."));
      } else if (d.last_launch?.state === "failed") {
        p.append(failureNote("The reading stopped before saving findings.", d.last_launch.message, d.last_launch.detail));
      } else if (d.last_launch?.state === "ended") {
        p.append(el("p", "sub", "The reading session ended without saving findings."));
      } else {
        p.append(el("p", "sub", "No findings were saved for this reading."));
      }
    }
    for (const [i, pr] of d.proposals.entries()) {
      const card = el("div", "card proposal",
        el("div", "card-head", el("span", "title", pr.title),
          pr.priority_date ? el("span", "sub", `priority date ${pr.priority_date}`) : el("span", "sub", "")),
        el("div", "card-body", el("p", "", pr.summary),
          el("blockquote", "quote", pr.quote),
          el("p", "sub", "The supporting passage was matched to the document. Review the AI's summary against it before creating a matter.")),
        el("div", "card-actions", button("Open this as a matter", "primary small", () => openProposalDialog(id, i, pr))));
      p.append(card);
    }
    if (d.dropped) {
      p.append(el("p", "sub", `${plural(d.dropped, "proposal was", "proposals were")} discarded: the quote was not in the document.`));
    }
  }

  function openProposalDialog(id, index, proposal) {
    const client = input("text", "e.g. Acme");
    const matter = input("text", proposal.suggested_matter);
    matter.value = proposal.suggested_matter;
    const date = input("date");
    if (proposal.priority_date) date.value = proposal.priority_date;
    const validation = formErrors({ client, matter, priority_date: date });
    const err = el("p", "form-error");
    const go = button("Open the matter", "primary", async () => {
      err.textContent = "";
      if (!validation.validate()) return;
      go.disabled = true;
      try {
        const r = await api("/api/intake/create", { id, index, client: client.value, matter: matter.value,
                                                    priority_date: date.value });
        closeDialog();
        toast(`Matter ${r.id} opened.`, "info");
        location.hash = `#/matter/${enc(r.id)}`;
      } catch (e) {
        if (Object.keys(e.fields || {}).length) validation.show(e.fields);
        else err.textContent = `Could not create the matter from this proposal. ${e.message}`;
        go.disabled = false;
      }
    });
    dialog(`Open "${proposal.title}" as a matter`, [
      el("p", "", "The AI's draft summary becomes the disclosure, with its source passage. Review it before starting a search."),
      validation.field("matter", "Matter", "Required. You can change the suggested name."),
      validation.field("priority_date", "Priority date", "Only documents published before this date are searched. Check any date suggested by the AI."),
      err,
    ], [button("Cancel", "ghost", closeDialog), go]);
    setTimeout(() => client.focus(), 0);
  }

  // ── sharing a corpus of matters with another Anteriora user ──
  //
  // Nothing secret is ever shown or sent: what leaves this page is a card of PUBLIC keys, and what the
  // other person receives is sealed to their key alone. The one thing a person must do off-screen is read
  // a fingerprint aloud — so the page says that where they will read it, not in a help page.
  async function renderSharing() {
    const p = page();
    let d;
    try { d = await api("/api/sharing"); } catch (e) { clear(p); p.append(el("p", "form-error", e.message)); return; }
    clear(p);
    p.append(el("div", "page-head", el("h1", "", "Sharing"),
      el("p", "sub", "Send a corpus of matters to another Anteriora user — your lawyer, your co-counsel. "
        + "They open it as matters of their own and run their own searches, on their own account.")));

    // The public key used to be a wall of JSON sitting open on the page, with the button that actually does
    // the job small and underneath it. That reads as something you are supposed to understand before you
    // dare touch it. The order is inverted here: one obvious action, the reassurance beside it, and the raw
    // text folded away for whoever wants to look. Nothing about what is sent changed.
    p.append(el("h2", "section", "Your public key"));
    const cardText = JSON.stringify(d.card, null, 1);
    const raw = el("textarea", "card-box", cardText);
    raw.readOnly = true;              // there is nothing here to edit, and an edit could only break it
    raw.spellcheck = false;
    p.append(el("div", "fingerprint-card",
      el("div", "sub", "Your fingerprint — read these four groups aloud to them, and check theirs the same way."),
      el("div", "fingerprint", d.fingerprint),
      el("div", "row",
        button("Copy my public key", "primary", () => navigator.clipboard.writeText(cardText)
          .then(() => toast("Copied — paste it into an email to them.", "info"))
          // A copy that quietly fails is worse than one that refuses: the person emails nothing and does
          // not find out until the other side says the key never arrived.
          .catch(() => toast("Could not reach the clipboard. Open \u201cShow the raw text\u201d below and copy it by hand.", "error")))),
      el("p", "sub", "Send it to them however you like — email is fine. It holds public keys only: anyone "
        + "who reads it learns nothing and can decrypt nothing, and your private keys never leave this computer."),
      el("details", "card-reveal", el("summary", "", "Show the raw text"), raw)));

    // Deliveries — what has actually gone out and come in. Without this the page can seal a corpus and
    // open one while showing no sign that either happened.
    p.append(el("h2", "section", "Deliveries"));
    if (!(d.corpora || []).length) {
      p.append(el("p", "sub", "Nothing sent or received yet. A delivery is matters sealed together with "
        + "the documents that describe them; it keeps its own identity on both sides."));
    }
    for (const c of d.corpora || []) {
      const sent = c.direction === "sent";
      const who = sent ? `to ${c.to || "?"}` : `from ${c.from_name || c.from || "unknown sender"}`;
      // A delivery signed by a key that is not one of your contacts. That IS worth flagging — but the
      // first delivery anyone receives is necessarily from someone they have not added yet, so phrasing it
      // as an alarm makes the expected case look like an attack. It is stated calmly, with the thing to do.
      const unknown = !sent && !c.known_contact;
      const warn = unknown ? el("span", "sub soft-warn", "sender not saved yet") : el("span", "");
      // The detail lines go INSIDE the row: appended to the page they floated under the card, and with
      // two deliveries listed there would be no way to tell which one they described.
      const detail = el("div", "");
      detail.append(el("div", "mono sub", c.id));
      if ((c.files || []).length) detail.append(el("div", "sub", `documents: ${c.files.join(", ")}`));
      if ((c.matters || []).length) detail.append(el("div", "sub", `matters: ${c.matters.join(", ")}`));
      if (unknown) detail.append(el("div", "sub", "The fingerprint beside this is the key that signed it. "
        + "Check it with them by voice, then add them under \u201cPeople you can share with\u201d — you need "
        + "their public key to send anything back."));
      p.append(el("div", "record-row",
        el("span", "", c.name || "(unnamed)"),
        detail,
        el("span", "sub", `${sent ? "sent" : "received"} · ${who}`),
        warn));
    }

    p.append(el("h2", "section", "People you can share with"));
    if (!d.contacts.length) p.append(el("p", "sub", "Nobody yet. Add someone using the public key they sent you."));
    for (const c of d.contacts) {
      const remove = button("Remove", "ghost", async () => {
        remove.disabled = true;
        try {
          await api("/api/sharing/contact/remove", { name: c.name, fingerprint: c.fingerprint });
          toast(`${c.name} removed. You can add their public key again.`);
          await renderSharing();
        } catch (e) {
          toast(e.message, "error");
          remove.disabled = false;
        }
      });
      remove.setAttribute("aria-label", `Remove ${c.name}`);
      remove.title = "Remove this saved contact; existing deliveries are kept";
      p.append(el("div", "record-row", el("span", "", c.name), el("span", "mono sub", c.fingerprint),
        el("span", "sub", `added ${localTime(c.added_at)}`),
        el("div", "row",
          el("span", c.key_valid ? "sub" : "warn-text", c.key_valid ? "✓ Key format checked" : "Key needs attention"),
          remove)));
    }
    p.append(el("div", "row", button("Add someone", "ghost", () => addContactDialog(() => renderSharing())),
      button("Open a delivery sent to you", "ghost", () => openShareDialog())));

    p.append(el("h2", "section", "Send matters"));
    if (!d.contacts.length) {
      p.append(el("p", "sub", "Add someone first: a corpus is sealed to their key, so you need their public key."));
      return;
    }
    let matters = [];
    try { matters = (await api("/api/overview")).matters; } catch (_) { matters = []; }
    if (!matters.length) { p.append(el("p", "sub", "No matters to send yet.")); return; }
    const chosen = new Set();
    const list = el("div", "sessions");
    for (const m of matters) {
      const box = input("checkbox");
      box.addEventListener("change", () => { box.checked ? chosen.add(m.id) : chosen.delete(m.id); });
      list.append(el("label", "record-row pick", box, el("span", "", m.id),
        el("span", "sub", `date bound ${m.date_bound || "—"}`),
        el("span", "sub", plural(m.marks, "mark", "marks"))));
    }
    // Documents that describe the WHOLE corpus — a matter list, a reading guide. They quote every filing,
    // so they travel inside the seal with the matters rather than as attachments to an email.
    const docs = new Set();
    const docBox = el("div", "sessions");
    for (const f of d.documents || []) {
      const box = input("checkbox");
      box.addEventListener("change", () => { box.checked ? docs.add(f.id) : docs.delete(f.id); });
      docBox.append(el("label", "record-row pick", box, el("span", "", f.name),
        el("span", "sub", f.run), el("span", "sub", `${Math.round((f.bytes || 0) / 1000)} KB`)));
    }
    const to = document.createElement("select");
    for (const c of d.contacts) {
      const o = document.createElement("option");
      o.value = c.name;
      o.textContent = `${c.name} · ${c.fingerprint}`;
      to.append(o);
    }
    const note = input("textarea", "A line for them: what this is, and what you want back.");
    note.rows = 2;
    const includeMarks = input("checkbox");
    const result = el("div", "share-result");
    result.hidden = true;
    const go = button("Seal and write the file", "primary", async () => {
      if (!chosen.size) { toast("Choose at least one matter.", "error"); return; }
      go.disabled = true;
      try {
        const r = await api("/api/sharing/share", { to: to.value, matters: [...chosen], note: note.value,
                                                    documents: [...docs], corpus_name: corpusName.value,
                                                    include_marks: includeMarks.checked });
        clear(result);
        result.hidden = false;
        result.append(el("div", "", el("b", "", `${r.matters} matter(s)`
          + (r.documents && r.documents.length ? ` and ${r.documents.length} document(s)` : "")
          + ` ready to send to ${to.value}`),
          ` (${r.to_fingerprint}), signed as ${r.from_fingerprint}.`),
          el("p", "sub", r.marks_shared ? `${plural(r.marks_shared, "mark", "marks")} included as your judgments.` : "No marks included."),
          el("span", "mono", r.path),
          el("p", "", "Saved on this computer; it has not been sent. Send this file by email, a shared folder or USB. "
            + "They save it, then choose Sharing → Open a delivery sent to you in Anteriora."),
          el("p", "sub", "Sealed to their key, with a copy sealed to you so you can reopen what you sent."),
          button("Copy the path", "ghost small", () => navigator.clipboard.writeText(r.path)
            .then(() => toast("Copied.", "info")).catch(() => {})));
      } catch (e) { toast(e.message, "error"); } finally { go.disabled = false; }
    });
    const corpusName = input("text", "e.g. InferRoute cluster — 9 filings + surplus");
    p.append(list);
    if ((d.documents || []).length) {
      p.append(el("h2", "section", "Documents about the whole corpus"),
        el("p", "sub", "These describe the cluster rather than any one matter — a matter list, a reading "
          + "guide. They quote the filings, so they are sealed with the matters, never attached to an email."),
        docBox);
    }
    p.append(field("Send to", to), field("Name this corpus", corpusName), field("A note for them", note),
             el("label", "row", includeMarks, el("span", "", "Include my marks")),
             el("div", "row", go), result);
  }

  // Adding someone was an empty textarea under a paragraph warning about impostors: the one step in this
  // product where a person is asked to handle a key by hand, presented at its least approachable. The box
  // now takes a file or the clipboard as readily as a paste, and answers as soon as it has something — the
  // fingerprint comes back from the server, derived by the same code that will record it, so the number
  // read aloud here is the number stored. The warning has not gone; it moved to the moment it applies,
  // beside a fingerprint the person can actually read out, instead of guarding an empty box.
  function addContactDialog(onAdded) {
    const name = input("text", "e.g. betrancourt");
    const card = input("textarea", "Paste their key here, or drop the file they sent you.");
    card.rows = 5;
    card.spellcheck = false;
    const verdict = el("p", "card-verdict");
    const err = el("p", "form-error");
    const go = button("Add", "primary", async () => {
      err.textContent = "";
      try {
        const r = await api("/api/sharing/contact", { name: name.value, card: card.value });
        closeDialog();
        toast(`Key format checked. ${r.name} saved — fingerprint ${r.fingerprint}`, "info");
        onAdded();
      } catch (e) { err.textContent = e.message; }
    });
    go.disabled = true;               // nothing to add until the box actually holds a key

    // Each check is tagged, because a slow answer about earlier text must not overwrite a newer verdict.
    let token = 0;
    async function check() {
      const mine = ++token;
      const text = card.value.trim();
      clear(verdict);
      verdict.className = "card-verdict";
      go.disabled = true;
      if (!text) return;
      let r;
      try { r = await api("/api/sharing/contact/preview", { card: text }); } catch (_) { return; }
      if (mine !== token) return;
      if (r.ok) {
        verdict.className = "card-verdict good";
        verdict.append(el("b", "", `✓ Key format valid · fingerprint ${r.fingerprint}`),
          " — confirm this fingerprint with them before sending. This checks the key card, not the person's identity.");
        go.disabled = false;
      } else if (r.reason) {
        verdict.className = "card-verdict hint";
        verdict.textContent = r.reason;
      }
    }
    card.addEventListener("input", check);

    function loadFile(f) {
      if (!f) return;
      const rd = new FileReader();
      rd.addEventListener("load", () => { card.value = String(rd.result || ""); check(); });
      rd.readAsText(f);
    }
    const picker = document.createElement("input");
    picker.type = "file";
    picker.accept = ".json,.txt,application/json,text/plain";
    picker.addEventListener("change", () => loadFile(picker.files && picker.files[0]));
    card.addEventListener("dragover", (e) => { e.preventDefault(); card.classList.add("dropping"); });
    card.addEventListener("dragleave", () => card.classList.remove("dropping"));
    card.addEventListener("drop", (e) => {
      e.preventDefault();
      card.classList.remove("dropping");
      loadFile(e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]);
    });

    dialog("Add someone to share with", [
      el("p", "", "They sent you a public key — a block of text, or a small file. Put it here and Anteriora "
        + "will tell you whose it is."),
      el("div", "row",
        button("Paste from clipboard", "ghost small", async () => {
          try { card.value = await navigator.clipboard.readText(); check(); }
          catch (_) { toast("Could not read the clipboard — paste into the box with Ctrl+V.", "error"); card.focus(); }
        }),
        button("Choose a file\u2026", "ghost small", () => picker.click())),
      field("Their key", card),
      verdict,
      field("Name", name, "What you will call them here."),
      err,
    ], [button("Cancel", "ghost", closeDialog), go]);
  }

  function openShareDialog() {
    // The file is chosen with the system's file chooser and read HERE: a page is never given a file's path, so the bytes
    // travel instead. Typing a path remains for anyone who prefers it.
    const path = input("text", "…or type its path, e.g. /home/you/anteriora-corpus-for-you-….probant-share");
    const client = input("text", "e.g. Henry");
    const err = el("p", "form-error");
    const preview = el("div", "share-result");
    preview.hidden = true;
    const chosen = el("p", "sub");
    let picked = null;                       // { name, b64 } once a file has been chosen
    const picker = document.createElement("input");
    picker.type = "file";
    picker.accept = ".probant-share,application/octet-stream";
    picker.addEventListener("change", () => {
      const f = picker.files && picker.files[0];
      if (!f) return;
      err.textContent = "";
      if (f.size > 64000000) {
        err.textContent = "This file is larger than a share is. Check that it is the file you were sent.";
        picker.value = "";
        return;
      }
      const rd = new FileReader();
      rd.addEventListener("load", () => {
        const url = String(rd.result || "");
        picked = { name: f.name, b64: url.slice(url.indexOf(",") + 1) };
        path.value = "";
        chosen.textContent = `${f.name} \u00b7 ${Math.max(1, Math.round(f.size / 1000)).toLocaleString()} KB`;
        clear(preview);
        preview.hidden = true;
      });
      rd.addEventListener("error", () => { err.textContent = "Could not open that file. Try choosing it again."; });
      rd.readAsDataURL(f);
    });
    path.addEventListener("input", () => { if (path.value.trim()) { picked = null; chosen.textContent = ""; picker.value = ""; } });
    // The typed path is the way through when a desktop's file chooser does not work (one hung on a Linux desktop whose file
    // portal was stuck). Most people never need it, so it stays out of sight until asked for.
    const pathField = field("Type its path", path);
    pathField.hidden = true;
    const typeLink = button("Can\u2019t use the chooser? Type the file\u2019s path instead", "ghost small", () => {
      pathField.hidden = false;
      typeLink.hidden = true;
      path.focus();
    });
    const source = (extra) => (picked ? { data_b64: picked.b64, ...extra } : { path: path.value, ...extra });
    const look = button("Look at it", "ghost", async () => {
      err.textContent = "";
      try {
        const r = await api("/api/sharing/open", source({}));
        clear(preview);
        preview.hidden = false;
        preview.append(el("div", "", el("b", "", `Signed by ${r.from_name || "an UNKNOWN sender"}`),
          ` — fingerprint ${r.from}`));
        if (!r.known) {
          preview.append(el("p", "warn-text", "This fingerprint is not one of your contacts. The signature "
            + "proves the matters are as that key wrote them; it does not say whose key it is. Confirm it "
            + "by voice before you rely on this."));
        }
        if (r.note) preview.append(el("p", "", r.note));
        if (r.corpus) preview.append(el("p", "sub", `Corpus: ${r.corpus}`));
        for (const f of r.documents || []) {
          preview.append(el("div", "record-row", el("span", "", f.name),
            el("span", "sub", "describes the whole corpus"),
            el("span", "sub", `${Math.round((f.bytes || 0) / 1000)} KB`), el("span", "")));
        }
        for (const m of r.matters) {
          preview.append(el("div", "record-row", el("span", "", m.matter),
            el("span", "sub", `date bound ${m.date_bound || "—"}`),
            el("span", "sub", `${m.claims} claim(s)`), el("span", "sub", `${m.marks} mark(s) of theirs`)));
        }
      } catch (e) { err.textContent = e.message; }
    });
    const go = button("Open them as my matters", "primary", async () => {
      err.textContent = "";
      go.disabled = true;
      try {
        const r = await api("/api/sharing/open", source({ client: client.value }));
        closeDialog();
        const extra = (r.documents || []).length ? ` and ${r.documents.length} document(s) in ${r.corpus_dir}` : "";
        toast(`Opened ${r.opened.length} matter(s)${extra}.`, "info");
        location.hash = "#/";
      } catch (e) { err.textContent = e.message; go.disabled = false; }
    });
    dialog("Open a share sent to you", [
      el("p", "", "A file someone sealed to your fingerprint. Look at it first: who signed it, and what is "
        + "inside. Opening it creates one matter of your own per matter in the share, each with the date "
        + "bound the sender set."),
      el("div", "row", button("Choose the file\u2026", "ghost small", () => picker.click()), chosen),
      typeLink,
      pathField,
      field("Open them under this client name", client, "Yours to choose — e.g. the sender's name."),
      err, preview,
    ], [button("Cancel", "ghost", closeDialog), look, go]);
  }

  // ── routing ──
  // A new page opens at its top. The page is one scrolling document, so the scroll position of the list was
  // carried into the matter it opened, which then showed its bottom (0.9.124 test). A redraw of the SAME page
  // (coming back to the tab) keeps the place the person was reading.
  let lastRoute = null;
  async function route() {
    if (quitDone) return;
    stopWatching();
    closeDialog();
    clearToasts();
    const h = location.hash || "#/";
    if (h !== lastRoute) { lastRoute = h; window.scrollTo(0, 0); }
    const parts = h.replace(/^#\/?/, "").split("/").map((x) => decodeURIComponent(x));
    const here = parts[0] === "help" ? "#/help" : parts[0] === "sharing" ? "#/sharing" : "#/";
    for (const b of document.querySelectorAll("#nav button")) b.classList.toggle("active", b.dataset.route === here);
    legalFooter().hidden = !(parts[0] === "" || parts[0] === "help");
    refreshUnits();                                     // not awaited: the page never waits on the account service
    // A matter id ("client/matter") travels encoded as ONE segment: #/matter/Acme%2Fcooling.
    if (parts[0] === "matter" && parts[1]) return renderMatter(parts[1]);
    if (parts[0] === "session" && parts[1] && parts[2]) return renderSession(parts[1], parts[2]);
    // From a session page whose session ended (app.js Continue): this session's page, Continue pressed once. The
    // address becomes the plain session page first, so Back does not press it again.
    if (parts[0] === "continue" && parts[1] && parts[2]) {
      history.replaceState(null, "", `#/session/${enc(parts[1])}/${enc(parts[2])}`);
      lastRoute = location.hash;
      return renderSession(parts[1], parts[2], { autoContinue: true });
    }
    if (parts[0] === "document" && parts[1]) return renderDocument(parts[1]);
    if (parts[0] === "sharing") return renderSharing();
    if (parts[0] === "help") return renderHelp();
    return renderMatters();
  }

  // ── Quit Anteriora: stops the local server (and every session it started), then says so. Asked first only
  // when a session is open, because that is the only thing quitting loses; matters and records stay as they are.
  async function quitAnteriora() {
    let open = 0;
    try { open = Number((await api("/api/quit")).open_sessions) || 0; }
    catch (e) { if (e.message !== "no key") toast(e.message, "error"); return; }
    if (open > 0 && !(await confirmBox("Quit Anteriora?", "Open sessions end.", "Quit Anteriora"))) return;
    try { await api("/api/quit", {}); }
    catch (e) { if (e.message !== "no key") toast(e.message, "error"); return; }
    quitDone = true;
    stopWatching();
    closeDialog();
    for (const t of Array.from(shownToasts.values())) { clearTimeout(t.timer); t.drop(); }
    for (const id of ["nav", "units", "units-chip", "read-document", "read-repo", "new-matter", "quit"]) $(id).hidden = true;
    legalFooter().hidden = true;
    const page = $("page");
    clear(page);
    page.append(el("div", "nokey", el("p", "", "Anteriora has stopped. You can close this tab.")));
  }

  function showNoKey() {
    // A second launch reopens the running page on Linux only (0.9.142). The page is served on 127.0.0.1, so the
    // browser showing it runs on the same computer as Anteriora: a Mac browser means the Mac app, where the reopen
    // is not built, and the heading must not promise it (lead, 15 Nov).
    if (/Mac/i.test(navigator.platform || navigator.userAgent || "")) {
      $("nokey").querySelector("h1").textContent = "Close this tab and open Anteriora again.";
    }
    $("nokey").hidden = false;
    $("page").hidden = true;
    $("nav").hidden = true;
    $("new-matter").hidden = true;
    $("read-document").hidden = true;
    $("read-repo").hidden = true;
    $("quit").hidden = true;
  }

  if (!key) { showNoKey(); return; }
  $("page").hidden = false;
  $("nav").hidden = false;
  $("new-matter").hidden = false;
  $("new-matter").addEventListener("click", newMatterDialog);
  $("read-document").hidden = false;
  $("read-document").addEventListener("click", readDocumentDialog);
  $("read-repo").hidden = false;
  $("read-repo").addEventListener("click", readRepoDialog);
  $("quit").addEventListener("click", quitAnteriora);
  // Offered where this server can be quit from its page: not inside the Mac app, which is quit as an app.
  api("/api/quit").then((q) => { if (q && q.offered && !quitDone) $("quit").hidden = false; }).catch(() => {});
  for (const b of document.querySelectorAll("#nav button")) b.addEventListener("click", () => { location.hash = b.dataset.route; });
  window.addEventListener("hashchange", route);
  // Coming back to this tab (from a session's tab, or after a while) reads the matters again, so a card's counts
  // are those of the record as it is now and not of when the page was first drawn. Not while a dialog is open:
  // redrawing would close what the person is typing into.
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible" && $("dialog").hidden && /^#\/(matter\/|$)/.test(location.hash || "#/")) route();
  });
  route();
})();
