/**
 * ir attested session for Pi.
 *
 * Shows the user what this machine verified, in Pi's own UI, for both remote legs:
 *  - the model enclave: a footer status and a proof card, read from ir's local sealed endpoint;
 *  - the search enclave: a footer status and a proof card per search, read from the local search verifier.
 * Verification text is never produced by the model and never sent to it: proof cards are custom entries
 * or tool `details`, which Pi keeps out of model context.
 *
 * Refuses a model request unless the model session is verified and addressed to this session's local
 * endpoint. `prior_art_search` verifies the search enclave, asks the user before the first sealed query to
 * that enclave, and fails on any refused check. Tools outside the launch allowlist are refused.
 */
import type { ExtensionAPI, ExtensionContext, Theme } from "@earendil-works/pi-coding-agent";
import { Box, Text } from "@earendil-works/pi-tui";
import { Type } from "typebox";
import { mkdirSync, readFileSync, realpathSync, writeFileSync, readdirSync } from "node:fs";
import { basename, dirname, join, resolve, relative, sep } from "node:path";
import { createHash } from "node:crypto";

const ENDPOINT = (process.env.IR_ATTESTED_ENDPOINT ?? "").replace(/\/+$/, "");
const SEARCH = (process.env.IR_SEARCH_ENDPOINT ?? "").replace(/\/+$/, "");
// The sealed endpoint belongs to one session and checks a credential; this is that session's key.
const ENDPOINT_KEY = process.env.IR_ATTESTED_KEY ?? "";
const PROVIDER = process.env.IR_ATTESTED_PROVIDER ?? "inferroute";
const NEXT_STEPS_TOOL = "suggest_next_steps";
const TOOLS = new Set((process.env.IR_ATTESTED_TOOLS ?? "").split(",").map((t) => t.trim()).filter(Boolean));
// The one file this tool serves. Mirrors DISCLOSURE in pi_attested.py; the host names it in the contract
// and the tool enforces it, so the two must agree on the spelling.
const DISCLOSURE = "disclosure.md";
const STATUS_KEY = "ir-model-enclave";
const SEARCH_STATUS_KEY = "ir-search-enclave";
const LIFECYCLE_STATUS_KEY = "ir-enclave-lifecycle";
const PROOF_ENTRY = "ir-attested-proof";
const SEARCH_PROOF_ENTRY = "ir-search-proof";
const REFRESH_MS = 30_000;
const MATTER = process.env.IR_REPORT_MATTER ?? "";
const SEARCH_TIMEOUT_MS = 600_000;   // v15: up to 8 queued + 1 surveys x 55 s slot = 495 s before a reply starts

// ───────────────────────── model enclave ─────────────────────────

interface ReceiptCheck {
	ok?: boolean;
	why?: string;
	label?: string;
}

interface Receipt {
	verdict?: string;
	refusal?: string;
	model_short?: string;
	verified_at?: string;
	started_at?: string;
	transport?: string;
	path?: string;
	instance?: { id?: string; gpu_count?: number };
	checks?: Record<string, ReceiptCheck>;
	limitations?: { id?: string; text?: string }[];
	e2ee?: { kem?: string; aead?: string };
}

interface Verdict {
	ok: boolean;
	reason: string;
	model: string;
	verifiedAt: string;
	instance: string;
	gpus: number;
	passed: number;
	total: number;
	checks: { label: string; ok: boolean; why: string }[];
	limitations: string[];
	transport: string;
	receiptPath: string;
	sealing: string;
	readAt: string;
}

function unverified(reason: string): Verdict {
	return {
		ok: false, reason, model: "", verifiedAt: "", instance: "", gpus: 0, passed: 0, total: 0, checks: [],
		limitations: [], transport: "", receiptPath: "", sealing: "", readAt: new Date().toISOString(),
	};
}

function verdictOf(r: Receipt): Verdict {
	const checks = Object.entries(r.checks ?? {}).map(([name, c]) => ({
		label: String(c.label ?? name), ok: c.ok === true, why: String(c.why ?? ""),
	}));
	const passed = checks.filter((c) => c.ok).length;
	const confidential = r.verdict === "confidential";
	const ok = confidential && checks.length > 0 && passed === checks.length;
	const reason = ok ? "" : !confidential
		? `session ${r.verdict ?? "unknown"}${r.refusal ? `: ${r.refusal}` : ""}`
		: checks.length === 0 ? "no checks recorded" : `${checks.length - passed} check(s) failed`;
	return {
		ok, reason,
		model: String(r.model_short ?? ""),
		verifiedAt: String(r.verified_at || r.started_at || ""),
		instance: String(r.instance?.id ?? "").slice(0, 8),
		gpus: Number(r.instance?.gpu_count ?? 0),
		passed, total: checks.length, checks,
		limitations: (r.limitations ?? []).map((l) => String(l.text ?? "")).filter(Boolean),
		transport: String(r.transport ?? ""),
		receiptPath: String(r.path ?? ""),
		sealing: [r.e2ee?.kem, r.e2ee?.aead].filter(Boolean).join(" + "),
		readAt: new Date().toISOString(),
	};
}

async function readVerdict(): Promise<Verdict> {
	if (!ENDPOINT) return unverified("this session was not given a local sealed endpoint");
	try {
		const res = await fetch(`${ENDPOINT}/confidential/receipt`, {
			headers: ENDPOINT_KEY ? { authorization: `Bearer ${ENDPOINT_KEY}` } : {},
			signal: AbortSignal.timeout(5_000),
		});
		if (!res.ok) return unverified(`the local sealed endpoint answered ${res.status}`);
		return verdictOf((await res.json()) as Receipt);
	} catch {
		return unverified("the local sealed endpoint did not answer");
	}
}

// Local wall-clock HH:MM — the user's clock, not UTC.
function hhmm(iso: string): string {
	const d = new Date(iso);
	return Number.isNaN(d.getTime()) ? iso.slice(11, 16) : d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
}

// Plain words first; the checks themselves are one expand away (/proof). Same vocabulary as the launch card
// (probant_trust.py): "sealed machine", "checked at", "nothing is sent".
function statusText(v: Verdict): string {
	if (!v.ok) return `⛔ AI: sealed machine NOT verified, so nothing is sent (${v.reason})`;
	return `🔒 AI: sealed machine, checked at ${hhmm(v.verifiedAt)}`;
}

function showStatus(ctx: ExtensionContext, v: Verdict): void {
	if (!ctx.hasUI) return;
	const theme = ctx.ui.theme;
	ctx.ui.setStatus(STATUS_KEY, theme ? theme.fg(v.ok ? "success" : "error", statusText(v)) : statusText(v));
}

function refuse(ctx: ExtensionContext, why: string): void {
	const msg = `Model request blocked: ${why}`;
	if (ctx.hasUI) ctx.ui.notify(msg, "error");
	else process.stderr.write(`${msg}\n`);
	ctx.abort();
}

function renderModelProof(v: Verdict | undefined, expanded: boolean, theme: Theme) {
	const box = new Box(1, 1, (t) => theme.bg("customMessageBg", t));
	const line = (s: string) => box.addChild(new Text(s, 0, 0));
	if (!v) {
		line(theme.fg("error", "no verification record"));
		return box;
	}
	line(v.ok
		? theme.fg("success", theme.bold(`🔒 The AI runs in a sealed machine this computer checked at ${hhmm(v.verifiedAt)}`))
		: theme.fg("error", theme.bold(`⛔ The AI's sealed machine could NOT be verified (${v.reason}), so nothing is sent to it.`)));
	// THE AI LANE, where a session is not tied to one enclave: it re-pins when its machine stops offering
	// nonces or fails a re-check, and 20% of 955 receipts on one device were served by more than one
	// machine — up to five — while this line said "only that machine". The search lane's version of this
	// sentence is left alone on purpose: it pins expect_lifetime_id and REFUSES any other enclave before
	// sealing, so there the singular is earned.
	if (v.ok) line("Genuine sealed hardware running a build InferRoute has on record. Your text is encrypted here; only a machine this computer has verified can open it — never an unverified one, and the receipt names each one that served.");
	line(theme.fg("dim", "Checked by this computer, not by the AI, and never shown to the AI."));
	if (CONTRACT.modified) {
		line(theme.fg("warning", theme.bold("⚠ contract modified: the mission contract on disk differs from the pinned version.")));
	} else if (CONTRACT.contract_sha) {
		line(`${theme.fg("muted", "contract ")} ${CONTRACT.contract_sha.slice(0, 12)}… (pinned)`);
	}
	if (v.model) line(`${theme.fg("muted", "model    ")} ${v.model}${v.gpus ? ` · ${v.gpus} GPUs` : ""}${v.instance ? ` · instance ${v.instance}` : ""}`);
	if (v.sealing) line(`${theme.fg("muted", "sealing  ")} ${v.sealing}, keys made on this machine`);
	if (v.transport) line(`${theme.fg("muted", "carrier  ")} ${v.transport}`);
	if (v.total) {
		line(`${theme.fg("muted", "checks   ")} ${v.passed}/${v.total} passed${expanded ? "" : " (expand for the technical list)"}`);
		for (const c of v.checks) {
			if (!expanded && c.ok) continue;
			line(`  ${c.ok ? theme.fg("success", "✓") : theme.fg("error", "✗")} ${c.label}${expanded && c.why ? theme.fg("dim", ` · ${c.why}`) : ""}`);
		}
	}
	if (v.limitations.length) {
		line(theme.fg("warning", `not proven (${v.limitations.length})${expanded ? ":" : ", expand to read"}`));
		if (expanded) for (const l of v.limitations) line(theme.fg("dim", `  ○ ${l}`));
	}
	if (v.receiptPath) line(theme.fg("dim", `receipt  ${v.receiptPath}`));
	return box;
}

// ───────────────────────── search enclave ─────────────────────────

interface SearchStep {
	ok: boolean;
	step: string;
	detail: string;
}

interface SearchVerdict {
	ok: boolean;
	reference?: { ok?: boolean; published?: string; key_prefix?: string };
	refusal?: string | null;
	test_roots?: boolean;
	steps: SearchStep[];
	enclave?: {
		measurement?: string;
		image_sha384?: string;
		host_data?: string;
		uvm_svn?: number;
		index_snapshot?: string;
		lifetime_id?: string;
		enclave_key?: string;
		pipeline_version?: string;
	};
	statement?: { hits_n?: number; outcome?: string; refusal?: string; search_seconds?: number; pipeline_version?: string };
	result?: { hits?: { key: string; year?: number; title?: string; score?: number }[]; claim_boundary?: string; candidates?: number;
		asia?: unknown; offices_unindexed?: unknown; offices?: unknown; side_lists?: unknown };
	// Set by ir_search_gate when InferRoute's search service (the gate in front of the machine) refused: an account,
	// permit or service answer, never a verification of the machine. `refusal` then holds the sentence to show.
	gate_refusal?: { status?: number; code?: string; final?: boolean; path?: string };
}

// A refusal from InferRoute's search service, said as what it is. Never "did not verify": the machine was not
// judged, and the person is told what to do (sign in, take a new unit, wait) rather than that something is unsafe.
// search_unavailable on the offer is not here: the verdict calls that "nothing answered", and it reads as offline.
function gateRefusalError(v: SearchVerdict): string | null {
	if (!v.gate_refusal) return null;
	const why = String(v.refusal ?? "").trim() || "InferRoute's search service did not let the search through.";
	return `InferRoute's search service refused this search: ${why} This is about the account or the service, not `
		+ "about the search machine's checks. Do not search again now: tell the user what it says.";
}

interface SearchProof {
	ok: boolean;
	refusal: string;
	testRoots: boolean;
	ours: boolean;
	phase: "verify" | "search" | "declined";
	steps: SearchStep[];
	measurement: string;
	policy: string;
	index: string;
	enclaveKey: string;
	hits: number;
	// The documents themselves, for a surface that shows results (the local browser page). Tool `details`
	// never reach the model; the model gets hitsText in `content`.
	// `score` is the engine's stage-2 relevance for THIS query. It was received and dropped one line
	// below for as long as this file has existed, so the page rendered ten results with nothing to
	// tell them apart — and a fixed k means the last of them are simply the weakest the pool had.
	// Henry, 2026-09-30: "as if they all [have] the same-level relevance". Comparable WITHIN one
	// search only: it is a LambdaRank output, not a calibrated probability, so it does not mean the
	// same thing across two queries and must never be shown as an absolute score.
	//
	// `text` is the ≤1500-char title+abstract the enclave sends with EVERY hit, labelled in its own searcher
	// "for reading". It used to be dropped here, and everything downstream then had only a title: the model
	// was told numbers, years and titles and said so ("nothing from the texts"), and a like-query was
	// composed from ~60 characters of title when 1,227 characters of abstract had already been sealed,
	// transmitted and decrypted on this machine.
	docs: { key: string; year?: number; title?: string; text?: string; alsoIn?: number; score?: number }[];
	// The Asian layer's own list, the offices nothing indexes, and whether no main ranking ran (asia root only;
	// see "the Asian list" below). Kept apart from `docs` so nothing that counts or marks the ranking sees them.
	asia?: AsiaShown;
	asiaUnlabelled?: boolean;
	// The root's other separate lists (side_lists: FR first), each worded on its own; same rule as `asia`.
	side?: SideShown[];
	sideUnlabelled?: boolean;
	officesUnindexed?: string[];
	mainNotRun?: string[];
	// What this search was, as the professional sees it on the card: its number in the session, the feature it
	// covered, the document it looked for neighbours of, and how many references were asked for.
	searchNo?: number;
	feature?: string;
	like?: string;
	// Set on a read_patent's proof, so an unsigned refusal (whose verifier text is the same for both) says "read".
	read?: boolean;
	k?: number;
	at: string;
}

// `depth`, in the words the tool offers the model; the numbers are what the card says, never "a deeper search".
const DEPTH_K: Record<string, number> = { quick: 10, standard: 25, broad: 50 };
// Comfortably inside the page's two-minute silence budget, without being chatty. A survey mode that puts
// one long sealed call depends on this: it is the extension, not the verifier proxy, that owns the phase
// stream, so keeping the page alive through a multi-minute call is this file's job.
const SEARCH_HEARTBEAT_MS = 20_000;

// `checked`: for a search, the verification that preceded it. The search response itself does not repeat the
// reference block; but the search was pinned to that enclave's lifetime and the verifier re-runs the identity
// check on every search, so a successful search on the SAME enclave inherits the identity it was checked under.
// THE SEARCH MACHINE WAS NOT REACHED AT ALL: no answer at its address (it does not resolve, refuses the
// connection, or times out). Same rule as probant_trust.search_offline: the verifier's only step is the
// reachability one, and it says "nothing answered". Something that answered wrongly is still a failed check.
function searchOffline(v: SearchVerdict): boolean {
	const steps = v.steps ?? [];
	return !v.ok && steps.length === 1 && steps[0].step === "search enclave reachable" && !steps[0].ok
		&& String(steps[0].detail ?? "").startsWith("nothing answered");
}
// What the model is told when that happens: one plain line, so it stops and tells the person instead of
// reading "connection-level failure" in the verifier's words and trying four more searches (0.9.124 test).
const SEARCH_OFFLINE_ERROR = "Patent search is offline right now, so this search was not sent to the search machine. Do not search again now: tell the user that patent search is not available yet. The search machine runs only when someone asks for it, and is usually ready 15 to 20 minutes after it is asked for; it may already have been asked for when this session opened, and the search line on the Anteriora home page shows whether it is starting. Work on the disclosure with the user meanwhile, and search once they say it is ready.";

// ── the Asian list ──
//
// On an index root carrying the Asian layer (sealed-research fbe365c), every search result carries `asia`: CN/JP/KR/TW
// DOCDB families with no US/EP/WO member, ranked by dense similarity ALONE — not citation-expanded, not reranked —
// as their OWN list. The main ranking (`hits`) is scoped to US/EP/WO on that root and an Asian row is never in it.
// So this list is carried, worded and shown SEPARATELY, below the ranking, and never folded into `docs`: the marks,
// the "also in" numbering, the results panel and the session's document count all stay about the main ranking.
// On a root without the layer neither key is present and nothing here says anything about Asia at all.
//
// The words are tied to the CLASS of document (what the result's own labels say), never to a count: a number would
// be true of one index only. tests/asia_list_sim.ts runs this block; app.js and probant_export.py use the same
// sentences (tests/test_asia_list.py holds the three together).
const MAIN_OFFICE_CODES = ["US", "EP", "WO"];
interface AsiaDoc { key: string; year?: number; title?: string; score?: number; family?: string[]; familyTotal?: number }
interface AsiaShown {
	offices: string[];        // the subset of CN/JP/KR/TW this list searched; [] = none was requested
	k: number;
	docs: AsiaDoc[];
}
interface AsiaPart {
	asia?: AsiaShown;
	asiaUnlabelled?: boolean;   // an `asia` block without the labels the words below state: not shown
	side?: SideShown[];         // the side lists this client has words for (see "side lists" below)
	sideUnlabelled?: boolean;   // a side list with no words here, or without its labels: not shown
	officesUnindexed?: string[];
	mainNotRun?: string[];      // the offices requested when none of them was US/EP/WO: no main ranking ran
}
const officeCodes = (v: unknown): string[] =>
	Array.isArray(v) ? v.map(String).filter((o) => /^[A-Z]{2}$/.test(o)) : [];
// `requestOffices`: the `offices` scope THIS CLIENT SENT with the search (undefined = none). Whether a main ranking ran
// is read from the request, never from the result: the engine's result schema has no top-level `offices`, so a value
// there is not something the engine attested and must not decide what the reader is told.
const familyDocs = (hits: unknown[]): AsiaDoc[] => (hits as Record<string, unknown>[]).map((h) => ({
	key: String(h?.key), year: typeof h?.year === "number" ? h.year : undefined,
	title: typeof h?.title === "string" ? h.title : undefined,
	score: typeof h?.score === "number" ? h.score : undefined,
	// the member publications this family row stands for (capped by the engine), and their true count
	family: Array.isArray(h?.family_members) ? (h.family_members as unknown[]).slice(0, 64).map(String) : undefined,
	familyTotal: typeof h?.family_members_total === "number" ? h.family_members_total : undefined,
}));
function asiaOf(result: unknown, requestOffices?: unknown): AsiaPart {
	const r = (result ?? {}) as { asia?: unknown; offices_unindexed?: unknown; side_lists?: unknown };
	const side = sideOf(r.side_lists);
	// the older root: no claim about Asia (nor France, when it carries no side list either)
	if (r.asia === undefined || r.asia === null) return side;
	const out: AsiaPart = { ...side };
	const a = r.asia as { kind?: unknown; expanded?: unknown; reranked?: unknown; offices?: unknown; k?: unknown; hits?: unknown };
	if (a.kind === "dense_only" && a.expanded === false && a.reranked === false && Array.isArray(a.hits)) {
		out.asia = {
			offices: officeCodes(a.offices),
			k: typeof a.k === "number" ? a.k : 0,
			docs: familyDocs(a.hits),
		};
	} else {
		out.asiaUnlabelled = true;
	}
	const un = officeCodes(r.offices_unindexed);
	if (un.length) out.officesUnindexed = un;
	const asked = officeCodes(requestOffices);
	if (asked.length && !asked.some((o) => MAIN_OFFICE_CODES.includes(o))) out.mainNotRun = asked;
	return out;
}
const listOf = (xs: string[]) => xs.length > 1 ? `${xs.slice(0, -1).join(", ")} and ${xs[xs.length - 1]}` : (xs[0] ?? "");
const ASIA_HEADING = "Separate list: CN, JP, KR and TW patent families";
const ASIA_SEPARATE = "A separate list, not part of the ranking above, and never merged into it.";
// state (d): there is no ranking above to be apart from
const ASIA_SEPARATE_NO_MAIN = "A separate list; no US, EP or WO ranking ran in this search.";
const ASIA_CLASS = "It holds patent families from CN, JP, KR and TW that have no US, EP or WO member, matched on their English title + abstract (some have a title only).";
// Measured by sealed-research on the asia-2611 root (ann/dates.npy, corpus_sorted.parquet): the row date is the
// family's earliest CN/JP/KR/TW publication; dense through August 2026, then September 9,215 rows (~3%) and October
// 5,006 (~1.7%) of a normal ~300k/month (DOCDB lag). A fact about THAT index only: said only when the answering
// index's identifier names asia-2611, and omitted under any other.
const ASIA_DATES = "Families are dated by their earliest CN/JP/KR/TW publication; the list is dense to August 2026, and September and October 2026 are almost absent (about 3% and under 2% of a normal month), as of index 2611.";
const ASIA_DATES_INDEX = "asia-2611";
// 5: the identifier's row count covers both layers; said to the assistant only
const ASIA_COUNT_NOTE = "The index identifier's row count includes this separate list's families; the ranking's pool is its US/EP/WO part only — do not quote that count as the size of the ranking.";
const ASIA_RANK = "Ranked by dense similarity alone: not citation-expanded and not reranked.";
const ASIA_NOT_REQUESTED = "CN, JP, KR and TW families were not requested in this search, so this list was not searched.";
const ASIA_UNLABELLED = "A separate list came back without the labels this page needs to describe it, so it is not shown.";
const asiaSearched = (offices: string[]) => `Searched for this list: ${listOf(offices)}.`;
const asiaEmpty = (offices: string[]) =>
	`This list is empty for this search: ${listOf(offices)} ${offices.length === 1 ? "was" : "were"} searched and no family came back. That is not evidence that none exists.`;
const officesUnindexedLine = (offices: string[]) =>
	`Not in this index: ${listOf(offices)}. Nothing from ${offices.length === 1 ? "this office" : "these offices"} was searched.`;
const mainNotRunLine = (asked: string[], asiaRan: boolean) =>
	`No US, EP or WO ranking ran: this search asked only for ${listOf(asked)}.${asiaRan ? " Its results are in the separate list below." : ""}`;
function familySize(d: AsiaDoc): number {
	return typeof d.familyTotal === "number" ? d.familyTotal : (d.family?.length ?? 0);
}
// The lines the terminal card and the assistant are given, in the order the page shows them. `numbered` rows
// are "A1.", "A2." — never the main ranking's numbers, so no reader can take one for a ranked result.
// The engine's count covers the family's CN/JP/KR/TW members only (sealed-research build_asia_increment.py aggregates
// those countries alone), so the words say exactly that and never "family of N publications".
const familyBadge = (n: number) => `${n} CN/JP/KR/TW publications in this family`;
// `titleMax` bounds the TITLE before the row is composed, so a narrow surface never cuts the row itself — a cut row
// could end inside the family count and show a wrong number.
function asiaLines(p: AsiaPart, titleMax?: number, indexId?: string): { notes: string[]; rows: string[] } {
	const notes: string[] = [];
	const rows: string[] = [];
	if (p.mainNotRun) notes.push(mainNotRunLine(p.mainNotRun, Boolean(p.asia && p.asia.offices.length) || sideRan(p)));
	if (p.asiaUnlabelled) notes.push(ASIA_UNLABELLED);
	if (p.asia) {
		notes.push(ASIA_HEADING);
		if (!p.asia.offices.length) {
			notes.push(ASIA_NOT_REQUESTED);
		} else if (!p.asia.docs.length) {
			notes.push(asiaEmpty(p.asia.offices));
		} else {
			notes.push(p.mainNotRun ? ASIA_SEPARATE_NO_MAIN : ASIA_SEPARATE, ASIA_CLASS,
				...(String(indexId ?? "").includes(ASIA_DATES_INDEX) ? [ASIA_DATES] : []), ASIA_RANK, asiaSearched(p.asia.offices));
			p.asia.docs.forEach((d, i) => {
				const n = familySize(d);
				const t = titleMax && d.title && d.title.length > titleMax ? `${d.title.slice(0, titleMax).trimEnd()}…` : d.title;
				rows.push(`A${i + 1}. ${d.key}${d.year ? ` (${d.year})` : ""}${t ? ` ${t}` : ""}${n >= 2 ? ` [${familyBadge(n)}]` : ""}`);
			});
		}
	}
	if (p.officesUnindexed) notes.push(officesUnindexedLine(p.officesUnindexed));
	return { notes, rows };
}

// ── side lists (FR first) ──
//
// A root may also carry `side_lists`: name -> one exact, dense-only list of a national office's families with no
// US/EP/WO member (sealed-research open_rank/side_lists.py; `fr` first, on roots whose identifier names fr-2611).
// Every declared list runs on every search; when the request's scope left out its offices, `offices` is [] and it has
// no hits (= not requested). The rules are the Asian list's, exactly: its own heading and numbering ("F1."), never in
// `docs`, the marks or the counts; a block without its labels is not shown. Only a name with words here is shown: a
// list this client cannot describe is unlabelled, never shown under another list's words. An older result with no
// `side_lists` says nothing about France at all.
interface SideShown {
	name: string;
	offices: string[];        // the subset of the list's offices this search asked for; [] = none was requested
	k: number;
	docs: AsiaDoc[];
}
interface SideWords { heading: string; cls: string; dates: string; datesIndex: string; rank: string; notRequested: string; prefix: string; badge: (n: number) => string; list: string }
const FR_HEADING = "Separate list: French patent families";
const FR_SEPARATE = ASIA_SEPARATE;
const FR_CLASS = "It holds French patent families that have no US, EP or WO member, matched on the English title + abstract of a French publication.";
// A fact about index fr-2611 only: said only when the answering index's identifier names it, like ASIA_DATES.
const FR_DATES = "Most were first published between 1970 and 2019, as of index fr-2611.";
const FR_DATES_INDEX = "fr-2611";
const FR_RANK = "Ranked by dense similarity alone, with every family in the list scored: not citation-expanded and not reranked.";
const FR_NOT_REQUESTED = "French families were not requested in this search, so this list was not searched.";
const SIDE_WORDS: Record<string, SideWords> = {
	fr: { heading: FR_HEADING, cls: FR_CLASS, dates: FR_DATES, datesIndex: FR_DATES_INDEX, rank: FR_RANK, notRequested: FR_NOT_REQUESTED, prefix: "F",
	      badge: (n: number) => `${n} French publications in this family`, list: "French patent families" },
};
const sideWordsOf = (name: string): SideWords | undefined =>
	Object.prototype.hasOwnProperty.call(SIDE_WORDS, name) ? SIDE_WORDS[name] : undefined;
function sideOf(v: unknown): { side?: SideShown[]; sideUnlabelled?: boolean } {
	if (v === undefined || v === null) return {};                       // an older result: nothing about France
	if (typeof v !== "object" || Array.isArray(v)) return { sideUnlabelled: true };
	const side: SideShown[] = [];
	let unlabelled = false;
	for (const [name, b] of Object.entries(v as Record<string, unknown>)) {
		const s = (b ?? {}) as { kind?: unknown; exact?: unknown; expanded?: unknown; reranked?: unknown; offices?: unknown; k?: unknown; hits?: unknown };
		if (sideWordsOf(name) && s.kind === "dense_only" && s.exact === true && s.expanded === false && s.reranked === false
			&& Array.isArray(s.hits)) {
			side.push({ name, offices: officeCodes(s.offices), k: typeof s.k === "number" ? s.k : 0, docs: familyDocs(s.hits) });
		} else {
			unlabelled = true;
		}
	}
	return { ...(side.length ? { side } : {}), ...(unlabelled ? { sideUnlabelled: true } : {}) };
}
function sideRan(p: AsiaPart): boolean {
	return (p.side ?? []).some((s) => s.offices.length > 0);
}
// One section per list, in the order the result names them, each like the Asian list's: heading, then its state.
// The unlabelled sentence is said once (not again when the Asian list already said it).
function sideLines(p: AsiaPart, titleMax?: number, indexId?: string): { notes: string[]; rows: string[] }[] {
	const out: { notes: string[]; rows: string[] }[] = [];
	if (p.sideUnlabelled && !p.asiaUnlabelled) out.push({ notes: [ASIA_UNLABELLED], rows: [] });
	for (const s of p.side ?? []) {
		const w = sideWordsOf(s.name);
		if (!w) continue;
		const notes = [w.heading];
		const rows: string[] = [];
		if (!s.offices.length) {
			notes.push(w.notRequested);
		} else if (!s.docs.length) {
			notes.push(asiaEmpty(s.offices));
		} else {
			notes.push(p.mainNotRun ? ASIA_SEPARATE_NO_MAIN : FR_SEPARATE, w.cls,
				...(String(indexId ?? "").includes(w.datesIndex) ? [w.dates] : []), w.rank, asiaSearched(s.offices));
			s.docs.forEach((d, i) => {
				const n = familySize(d);
				const t = titleMax && d.title && d.title.length > titleMax ? `${d.title.slice(0, titleMax).trimEnd()}…` : d.title;
				rows.push(`${w.prefix}${i + 1}. ${d.key}${d.year ? ` (${d.year})` : ""}${t ? ` ${t}` : ""}${n >= 2 ? ` [${w.badge(n)}]` : ""}`);
			});
		}
		out.push({ notes, rows });
	}
	return out;
}
// ── end Asian list ──

/** The key an approval is held under: the SNP measurement, else "tdx:" + the verified TDX image SHA-384, else "". */
export function approvalKey(e: { measurement?: string; image_sha384?: string } | undefined): string {
	const m = String(e?.measurement ?? "").trim();
	if (m) return m;
	const img = String(e?.image_sha384 ?? "").trim().toLowerCase();
	return /^[0-9a-f]{96}$/.test(img) ? `tdx:${img}` : "";
}

function searchProofOf(out: SearchVerdict, phase: SearchProof["phase"], checked?: SearchVerdict, requestOffices?: string[]): SearchProof {
	return {
		ok: out.ok && phase !== "declined",
		refusal: phase === "declined" ? "the user declined to send a sealed query"
			: out.gate_refusal ? `InferRoute's search service refused this search: ${String(out.refusal ?? "")}`
			: String(out.refusal ?? ""),
		testRoots: out.test_roots === true,
		ours: isInferRoutes(out) || Boolean(checked && out.ok && isInferRoutes(checked)
			&& out.enclave?.host_data === checked.enclave?.host_data && out.enclave?.lifetime_id === checked.enclave?.lifetime_id),
		phase,
		steps: out.steps ?? [],
		measurement: String(out.enclave?.measurement ?? ""),
		policy: String(out.enclave?.host_data ?? ""),
		index: String(out.enclave?.index_snapshot ?? ""),
		enclaveKey: String(out.enclave?.enclave_key ?? ""),
		hits: Number(out.statement?.hits_n ?? 0),
		docs: (out.result?.hits ?? []).map((h) => ({ key: String(h.key), year: h.year, title: h.title,
			text: typeof (h as { text?: unknown }).text === "string" ? String((h as { text?: string }).text) : undefined,
			score: h.score })),
		// Never merged into `docs`: a separate list with its own labels (the Asian list, above).
		...asiaOf(out.result, requestOffices),
		at: new Date().toISOString(),
	};
}

// What the model is told a read returned — and, as plainly as the text itself, what it did NOT.
//
// A read returns what this index HOLDS, which today is usually a title and abstract. A model handed a short
// text with no statement of scope will describe it as "the document", and the next sentence is an invented
// specification. So the coverage line goes FIRST, in the model's own context, before the text it qualifies.
function readText(out: SearchVerdict, key: string): string {
	const res = (out.result ?? {}) as { text?: string; coverage?: Record<string, string>; publication_date?: number; country?: string };
	const cov = res.coverage ?? {};
	const says: Record<string, string> = {
		held: "in full", truncated: "truncated", claim_1: "first claim only", not_held: "NOT in this index",
	};
	const parts = ["abstract", "claims", "description"]
		.map((k) => `${k}: ${says[String(cov[k] ?? "")] ?? String(cov[k] ?? "not stated")}`)
		.join(" · ");
	const absent = ["abstract", "claims", "description"].filter((k) => String(cov[k] ?? "") === "not_held");
	return [
		`${key}${res.publication_date ? ` (published ${res.publication_date})` : ""} — read from the sealed index.`,
		`What this index holds for it — ${parts}.`,
		absent.length
			? `You have NOT read the ${absent.join(" or ")}. Say so if asked about ${absent.join(" or ")}; do not supply it from memory.`
			: "",
		"",
		String(res.text ?? ""),
	].filter(Boolean).join("\n");
}

// WHAT THE ASSISTANT GETS WHEN THE SEALED READ CANNOT OPEN A DOCUMENT THE SEARCH ITSELF RETURNED.
//
// Seen live, 5 Oct: the professional marked four results relevant and asked to "look deeper" at them. The
// assistant opened each with read_patent first, every read came back "not in this index" — the enclave's read
// store does not hold every document its search index returns, and a hiccup in the verifier looks the same —
// and it then abandoned the follow-up searches it could have run from text this device already held. The text of
// every returned document comes back WITH the search result, so a failed read is not a reason to know nothing
// about it. What is held is handed over, labelled as exactly that: not a full read, no claims, no description.
const READ_FAILED_BUT_HELD = /is not in this index|did not answer|did not verify/;
function heldInstead(key: string, held: string, why: string): string {
	const reason = why.replace(/[;,]?\s*(so )?(there is )?nothing (was |is )?(sent|to read).*$/i, "").trim() || "no reason given";
	return [
		`${key} — the sealed read could not open it (${reason}).`,
		"What this device already holds for it is the text that came back with the search result that returned it. " +
			"This is NOT a full read: you have not read its claims or its description, and you must not describe them. " +
			"You can still search like this document, or read it against a feature of the disclosure, from this text.",
		"",
		held,
	].join("\n");
}

async function searchCall(path: string, body: unknown, signal: AbortSignal | undefined): Promise<SearchVerdict> {
	const timeout = AbortSignal.timeout(SEARCH_TIMEOUT_MS);
	const res = await fetch(`${SEARCH}${path}`, {
		method: body === undefined ? "GET" : "POST",
		headers: body === undefined ? undefined : { "content-type": "application/json" },
		body: body === undefined ? undefined : JSON.stringify(body),
		signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
	});
	return (await res.json()) as SearchVerdict;
}

interface LifecycleStatus {
	managed?: boolean;
	running?: boolean;
	started_at?: number;
	container_hours?: number;
	cost_estimate?: number;
	budget_hours?: number;
	budget_hours_remaining?: number;
	over_budget?: boolean;
	seconds_until_idle_reap?: number | null;
}

// The enclave lifecycle is host-managed by the verifier. The extension reads it back only to show the
// user the budget and to keep the container warm while they read; it never manages Azure itself.
async function lifecycleCall(path: string, post: boolean): Promise<LifecycleStatus | null> {
	if (!SEARCH) return null;
	try {
		const res = await fetch(`${SEARCH}${path}`, {
			method: post ? "POST" : "GET",
			headers: post ? { "content-type": "application/json" } : undefined,
			body: post ? "{}" : undefined,
			signal: AbortSignal.timeout(10_000),
		});
		return (await res.json()) as LifecycleStatus;
	} catch {
		return null;
	}
}

function lifecycleLine(s: LifecycleStatus): string {
	const hrs = typeof s.container_hours === "number" ? s.container_hours.toFixed(2) : "?";
	const budget = typeof s.budget_hours === "number" ? ` / ${s.budget_hours.toFixed(1)}h ceiling` : "";
	const started = s.started_at ? ` · up since ${new Date(s.started_at * 1000).toLocaleTimeString()}` : "";
	const over = s.over_budget ? " ⚠ over ceiling" : "";
	return `search enclave: ${s.running ? "running" : "not running"}${started} · ${hrs}h used${budget}${over}`;
}

function showLifecycle(ctx: ExtensionContext, s: LifecycleStatus | null): void {
	if (!ctx.hasUI || !s || !s.managed) return;
	const t = ctx.ui.theme;
	const text = lifecycleLine(s);
	ctx.ui.setStatus(LIFECYCLE_STATUS_KEY, t ? t.fg(s.over_budget ? "warning" : "dim", text) : text);
}

// What this session has searched so far, on the same definitions as the matter page's session row
// (probant_home.list_sessions): searches that completed, and the distinct documents they returned. The footer used
// to say the LAST search's hit count ("· 25 results") beside a matter page saying "3 searches · 19 documents" —
// two numbers for one session (21 Oct audit). Set by the search tool as each search completes.
let sessionTotals = { searches: 0, documents: 0 };

function searchStatus(ctx: ExtensionContext, p: SearchProof): void {
	if (!ctx.hasUI) return;
	const t = ctx.ui.theme;
	const totals = sessionTotals.searches
		? ` · ${sessionTotals.searches} search${sessionTotals.searches === 1 ? "" : "es"} · ${sessionTotals.documents} document${sessionTotals.documents === 1 ? "" : "s"} so far`
		: "";
	// AN OUTAGE IS NOT A REFUSAL (rc 0.9.125, D7, shots 40, 43): the status bar said "⛔ Search: the search machine
	// isn't answering" in red while the trust panel and Home said it calmly. Nothing failed a check; the machine
	// was not there. Same words as Home, in the neutral colour.
	const offline = !p.ok && searchIsOffline(p.refusal);
	const text = p.ok
		? p.testRoots
			? `◐ Search: TEST machine, not a real verification`
			: `🔒 Search: ${p.ours ? "InferRoute's sealed machine" : "sealed machine"}, checked at ${hhmm(p.at)}${totals}`
		: offline ? SEARCH_OFFLINE_STATUS : `⛔ Search: ${plainRefusal(p.refusal, p.read ? "read" : "search")}`;
	const colour = p.ok && !p.testRoots ? "success" : p.ok ? "warning" : offline ? "dim" : "error";
	ctx.ui.setStatus(SEARCH_STATUS_KEY, t ? t.fg(colour, text) : text);
}

// Same rule as probant_trust.search_is_inferroutes: the reference is authentic AND this enclave matched it.
function isInferRoutes(v: SearchVerdict): boolean {
	return v.ok && v.reference?.ok === true && (v.steps ?? []).some((s) => s.ok && s.step.startsWith("enclave identity"));
}

function fmtDate(yyyymmdd: number | string): string {
	const d = String(yyyymmdd);
	return /^\d{8}$/.test(d) ? `${d.slice(0, 4)}-${d.slice(4, 6)}-${d.slice(6, 8)}` : d;
}

const SEARCH_OFFLINE_STATUS = "○ Patent search is offline right now";

// The machine was not reached at all: no answer, no connection. Not a failed check.
function searchIsOffline(refusal: string): boolean {
	const r = String(refusal ?? "").toLowerCase();
	return ["did not answer", "unreachable", "connection", "timed out", "timeout", "nothing answered", "offline right now"]
		.some((m) => r.includes(m));
}

// A SIGNED REFUSAL FROM THE MACHINE IS NOT A FAILED CHECK (lead, 19 Nov, for v20's "swap"). The machine verified, the
// sealed query reached it, and it said no: "not verified, so nothing was sent" would be false. The verifier writes
// "the enclave refused the search: '<code>' (signed)" (search_verifier.py); any code, known or not, gets these words.
// Wording cleared by anteriora-lead.
function enclaveRefusal(refusal: string, kind: "search" | "read" = "search"): string | null {
	const text = String(refusal ?? "");
	// AN UNSIGNED REPLY PROVES NOTHING ABOUT WHO SENT IT (lead, 19 Nov). v20 sends "swap" this way: HTTP 200
	// {"refused": "swap", "pad": …}, which the verifier writes as "an unsigned refusal ('<code>')" (search_verifier.py,
	// same step for a search and a read, hence `kind`). The relay or the gate could forge one, so these sentences say
	// only what is certain (turned away, no results) and never "Your query was not searched". Wording cleared by lead.
	const u = /an unsigned refusal \('([^']*)'\)/.exec(text);
	if (u) {
		const code = u[1];
		// Reported as what the REPLY says, never as the machine's statement (privacy, 19 Nov).
		if (code === "busy") return `This ${kind} was turned away; the unsigned reply says the search machine is busy. Try again in a few minutes.`;
		if (code === "swap") {
			return `This ${kind} was turned away and no results came back (unsigned reply, code: swap; the reply says the search machine `
				+ "could not confirm that its memory stays off disk). Try again in a few minutes; if it keeps happening, contact support.";
		}
		return `This ${kind} was turned away and no results came back (unsigned reply, code: ${code}). Try again in a few minutes; `
			+ "if it keeps happening, contact support.";
	}
	const m = /the enclave refused the (search|read): '([^']*)'/.exec(text);
	if (!m) return null;
	const [, what, code] = m;
	if (code === "swap") {
		return `The search machine refused this ${what} because it could not confirm that its memory stays off disk. `
			+ `Your query was not ${what === "read" ? "read" : "searched"}. Try again in a few minutes; if it keeps happening, contact support (code: swap).`;
	}
	return `The search machine refused this ${what} (code: ${code}). Your query was not ${what === "read" ? "read" : "searched"}. `
		+ "Try again in a few minutes; if it keeps happening, contact support.";
}

function plainRefusal(refusal: string, kind: "search" | "read" = "search"): string {
	const r = refusal.toLowerCase();
	if (r.startsWith("inferroute's search service")) return refusal;
	const machine = enclaveRefusal(refusal, kind);
	if (machine) return machine;
	if (["did not answer", "unreachable", "connection", "timed out", "timeout"].some((m) => r.includes(m))) {
		return "the search machine isn't answering; nothing was sent";
	}
	if (r.includes("declined")) return "you declined; nothing was sent";
	return `not verified, so nothing was sent (${refusal})`;
}

function renderSearchProof(p: SearchProof | undefined, expanded: boolean, theme: Theme) {
	const box = new Box(1, 1, (t) => theme.bg("customMessageBg", t));
	const line = (s: string) => box.addChild(new Text(s, 0, 0));
	if (!p) {
		line(theme.fg("error", "no search verification record"));
		return box;
	}
	const passed = p.steps.filter((s) => s.ok).length;
	if (p.ok) {
		line(theme.fg("success", theme.bold(p.phase === "search"
			? `🔒 Sealed search${p.searchNo ? ` ${p.searchNo}` : ""}${p.feature ? ` · ${p.feature}` : ""}${p.like ? ` · like ${p.like}` : ""}: ${p.hits} results, opened on this computer only`
			: "🔒 The search machine is a sealed machine this computer just checked")));
		line(`Genuine sealed hardware running ${p.ours ? "exactly the software InferRoute published (signed reference checked)" : "exactly the software this computer expects"}. The search text was encrypted here; only that machine could open it.`);
	} else {
		line(theme.fg("error", theme.bold(`⛔ Search: ${plainRefusal(p.refusal, p.read ? "read" : "search")}`)));
	}
	if (p.testRoots) line(theme.fg("warning", theme.bold("TEST machine: checked against test keys, not a real verification")));
	line(theme.fg("dim", "Checked by this computer, not by the AI, and never shown to the AI."));
	if (p.measurement) line(`${theme.fg("muted", "utility VM ")} ${p.measurement.slice(0, 24)}…`);
	if (p.policy) line(`${theme.fg("muted", "policy     ")} ${p.policy.slice(0, 24)}…`);
	if (p.index) line(`${theme.fg("muted", "index      ")} ${corpusPhrase(p.index)}`);
	if (p.enclaveKey) line(`${theme.fg("muted", "sealed to  ")} ${p.enclaveKey}…`);
	line(`${theme.fg("muted", "checks     ")} ${passed}/${p.steps.length} passed${expanded ? "" : " (expand for the technical list)"}`);
	for (const s of p.steps) {
		if (!expanded && s.ok) continue;
		line(`  ${s.ok ? theme.fg("success", "✓") : theme.fg("error", "✗")} ${s.step}${expanded ? theme.fg("dim", ` · ${s.detail}`) : ""}`);
	}
	// THE DOCUMENTS THEMSELVES. Without them the terminal showed only the checks, so the only way the
	// professional saw what came back was the model retyping all of it — a minute of typing, and a list it
	// could get wrong. Shown here, from the tool's own result, the model does not have to repeat it.
	const docs = p.docs ?? [];
	if (docs.length) {
		const shown = expanded ? docs : docs.slice(0, 10);
		line("");
		for (const [i, d] of shown.entries()) {
			const mark = d.key;
			line(`  ${String(i + 1).padStart(2)}. ${theme.bold(mark)}${d.year ? theme.fg("muted", ` (${d.year})`) : ""} ${String(d.title ?? "").slice(0, 96)}`);
		}
		if (!expanded && docs.length > shown.length) line(theme.fg("dim", `  … ${docs.length - shown.length} more (expand)`));
		line(theme.fg("dim", "  mark one: /relevant <number> · /not-relevant"));
	}
	// The Asian list, below the ranking and apart from it (asia root only; nothing on an older root).
	const { notes: asiaNotes, rows: asiaRows } = asiaLines(p, 96, p.index);
	if (asiaNotes.length) {
		line("");
		for (const n of asiaNotes) line(theme.fg("muted", `  ${n}`));
		const shownA = expanded ? asiaRows : asiaRows.slice(0, 5);
		for (const r of shownA) line(`  ${r}`);
		if (!expanded && asiaRows.length > shownA.length) line(theme.fg("dim", `  … ${asiaRows.length - shownA.length} more in this list (expand)`));
		if (asiaRows.length) line(theme.fg("dim", "  (these rows cannot be marked)"));
	}
	// The other separate lists (FR first), each its own section after the Asian one, the same way.
	for (const { notes: sNotes, rows: sRows } of sideLines(p, 96, p.index)) {
		line("");
		for (const n of sNotes) line(theme.fg("muted", `  ${n}`));
		const shownS = expanded ? sRows : sRows.slice(0, 5);
		for (const r of shownS) line(`  ${r}`);
		if (!expanded && sRows.length > shownS.length) line(theme.fg("dim", `  … ${sRows.length - shownS.length} more in this list (expand)`));
		if (sRows.length) line(theme.fg("dim", "  (these rows cannot be marked)"));
	}
	return box;
}

// The corpus, said in a way a patent professional reads rather than decodes. "patent1m-epwo+usall@29595902"
// is the signed identifier and stays exactly that everywhere it is verified; this is the sentence beside
// it. Henry, 24 Sep, on seeing the agent repeat the raw string in its answer.
//
// It refuses rather than guesses. An identifier it does not recognise gets no friendly name at all — a
// corpus described as covering territories it does not cover would be worse than one that looks technical.
function corpusName(id: string): string {
	// The scope is split on "+" and EVERY part must be a known US/EP/WO corpus: an identifier carrying any other
	// layer (e.g. "asia-2611", or a digitless "asia") counts that layer's rows too, so a "from the United States,
	// Europe and WIPO" name with that count would be false.
	const m = /^[a-z0-9]+-([a-z0-9+-]+)@(\d+)$/i.exec(String(id || "").trim());
	if (!m) return "";
	const parts = m[1].toLowerCase().split("+");
	// A refresh layer is "usall-<digits>" (US only) or "epwo-<digits>" (EP and WO only), by construction of the refresh
	// pipeline (sealed-research build_refresh.py): it adds rows of the same offices, so the name stays true.
	if (!parts.every((t) => ["usall", "epwo", "us", "ep", "wo"].includes(t) || /^(usall|epwo)-\d+$/.test(t))) return "";
	const where: string[] = [];
	const scope = m[1].toLowerCase();
	if (scope.includes("us")) where.push("the United States");
	if (scope.includes("ep")) where.push("Europe");
	if (scope.includes("wo")) where.push("WIPO");
	if (!where.length) return "";
	const n = Number(m[2]);
	if (!Number.isFinite(n) || n <= 0) return "";
	const count = n >= 1_000_000 ? `${(n / 1_000_000).toFixed(1).replace(/\.0$/, "")} million` : n.toLocaleString("en");
	const places = where.length > 1 ? `${where.slice(0, -1).join(", ")} and ${where[where.length - 1]}` : where[0];
	return `${count} published patents from ${places}`;
}

// Name first, identifier second and never dropped: the name is for reading, the identifier is what a
// statement commits to and what an auditor checks.
function corpusPhrase(id: string): string {
	const name = corpusName(id);
	return name ? `${name} (${id})` : (id || "the index");
}

function hitsText(out: SearchVerdict, label: string, earlier: Map<string, number>, requestOffices?: string[]): string {
	const hits = out.result?.hits ?? [];
	const lines = [
		`${label}: ${hits.length} references surfaced by a sealed search over ${corpusPhrase(String(out.enclave?.index_snapshot ?? ""))}. ` +
		`${out.result?.claim_boundary ?? "It surfaces related art; it does not certify completeness or absence."}`,
		"The professional's screen already lists these documents with their numbers, years and titles, and the " +
		"controls to mark them. Do NOT retype the list. Say what is worth saying about it — which part of the " +
		"disclosure this search covered, what recurs across searches, what is worth looking at next — and cite a " +
		"document by its number when you discuss it.",
		`Each entry below carries the abstract as this index holds it — that is what the search matched on, and ` +
		`it is what you have read of each document. You have NOT read their claims or descriptions: those are not ` +
		`in this index, so do not describe them, and do not fill them in from memory or from the title.`,
	];
	hits.forEach((h, i) => {
		const seen = earlier.get(String(h.key));
		lines.push(`${i + 1}. ${h.key}${h.year ? ` (${h.year})` : ""}${h.title ? ` ${h.title}` : ""}${seen ? ` [also returned by search ${seen}]` : ""}`);
		// THE ABSTRACT WE ALREADY HAVE. It arrives with every hit inside the sealed reply this machine
		// opened, and was being discarded — so the model reported on titles and then had to spend a SECOND
		// sealed request (read_patent) to fetch the same bytes back. Nothing extra goes on the wire for this.
		//
		// Bounded and MARKED when bounded: a deep press is several legs of ten, and an unmarked trim invites
		// the one error a reader cannot catch — a confident sentence about a part that was cut.
		const body = abstractOf(h);
		if (body) lines.push(`    ${body}`);
	});
	// The Asian list (asia root only), AFTER the ranking and in its own words: the assistant must not fold it into
	// the ranking, count it toward it, or describe it as more than it is. Titles only, to bound what a search adds.
	const ap = asiaOf(out.result, requestOffices);
	const { notes, rows } = asiaLines(ap, undefined, String(out.enclave?.index_snapshot ?? ""));
	if (notes.length) {
		lines.push("");
		if (ap.mainNotRun) lines.push("0 references above does not mean nothing was found: no US, EP or WO ranking ran in this search.");
		lines.push(...notes, ...rows);
		if (rows.length) {
			lines.push("Keep this list apart from the ranking: do not merge it into the ranking, renumber it, or count it " +
				"toward the ranking's references. You have been given these rows' titles only — not their abstracts — so " +
				"say nothing about what any of them discloses beyond its title. What the index holds for each is an " +
				"English title + abstract (some have a title only), matched in English; describe it as nothing more, and " +
				"say nothing about where the English text came from. The professional's screen shows this list below the ranking.");
		}
		// The identifier above (e.g. …@88844190) counts both layers; the ranking searched only its US/EP/WO part.
		if (ap.asia) lines.push(ASIA_COUNT_NOTE);
	}
	// The other separate lists (FR first), each after the Asian one and in its own words; same rules.
	for (const { notes: sNotes, rows: sRows } of sideLines(ap, undefined, String(out.enclave?.index_snapshot ?? ""))) {
		lines.push("");
		lines.push(...sNotes, ...sRows);
		if (sRows.length) {
			lines.push("Keep this list apart from the ranking and from any other separate list: do not merge it into the " +
				"ranking, renumber it, or count it toward the ranking's references. You have been given these rows' titles " +
				"only — not their abstracts — so say nothing about what any of them discloses beyond its title. What the " +
				"index holds for each is the English title + abstract of one publication of the family, matched in English; " +
				"describe it as nothing more, and say nothing about where the English text came from. The professional's " +
				"screen shows this list below the ranking.");
		}
	}
	return lines.join("\n");
}

// The held title+abstract for one hit, trimmed at a word with the trim declared. `ABSTRACT_MAX` bounds what
// one search can add to the model's context; the full text is always available through read_patent.
const ABSTRACT_MAX = 900;
function abstractOf(h: { title?: string; text?: unknown }): string {
	let t = typeof h.text === "string" ? h.text.replace(/\s+/g, " ").trim() : "";
	if (!t) return "";
	// The corpus is "Title. Abstract", so the title is already the head of it — do not print it twice.
	const title = String(h.title ?? "").trim();
	if (title && t.startsWith(title)) t = t.slice(title.length).replace(/^[.\s]+/, "");
	if (!t) return "";
	if (t.length > ABSTRACT_MAX) {
		const cut = t.lastIndexOf(" ", ABSTRACT_MAX);
		t = t.slice(0, cut > ABSTRACT_MAX * 0.6 ? cut : ABSTRACT_MAX) + " … (abstract trimmed here; read_patent gives the rest)";
	}
	return t;
}

// A suggested next step is sent as the professional's own message when they choose it. It must never be a
// command or a shell line: "/relevant X" would record a mark as the professional's, and "!…" runs a shell.
// Next steps built from the professional's marks — worded EXACTLY as the page words them (probant_web/app.js),
// so the page can tell which of them the assistant already offered. A test holds the two files together.
const STEP_DEEPER = "Look deeper at the ones I marked relevant: search their features one at a time and find documents like them";
const STEP_LEAVE_OUT = "Continue the survey, leaving out what I marked not relevant";
const STEP_SURVEY = "Run a prior-art survey of the disclosure";
// The deep search. Worded as the professional would ask for it, like every other step: the button SENDS
// this sentence, and the assistant answers it by calling deep_prior_art_search.
const STEP_DEEP = "Search deeply: put the whole disclosure, its features, and my marks to the search machine";
// The SAME action once a press has already run over this description: the disclosure and its parts
// were put then, so what is new is the marks and the press leads with them. It says what the
// professional is asking for, not what the tool will build — if the description has ALSO changed the
// tool plans an ordinary press instead, which is a superset, and the ledger reports which shape ran.
const STEP_DEEP_FOCUSED = "Search deeply again, leading with the documents I marked: read them against the disclosure and find more like them";
const stepLike = (key: string) => `Find documents like ${key}`;
const NEXT_MAX = 4;
// A button sends EXACTLY its text, so a suggestion is never cut: a cut one sends a broken half-instruction
// ("…to deepen the weakly matched endorsemen…", Henry, 19 Sep). One too long to be a button is dropped whole.
const NEXT_LEN = 400;
function cleanSteps(raw: unknown): string[] {
	const out: string[] = [];
	for (const item of Array.isArray(raw) ? raw : []) {
		let t = String(item ?? "").replace(/\s+/g, " ").trim().replace(/^[\/!\s]+/, "").trim();
		if (t.length < 4) continue;
		if (t.length > NEXT_LEN) continue;
		if (!out.includes(t)) out.push(t);
		if (out.length >= NEXT_MAX) break;
	}
	return out;
}

// ───────────────────────── the extension ─────────────────────────

// ───────────────────────── per-session disclosure record ─────────────────────────
//
// The spine of the product, stated for one session: which surface saw what. Written to
// INFERROUTE_HOME/confidential/attested-sessions/<session>.json on shutdown and after each search.

// The record dir the launcher provides (writable under the fs confinement); falls back to the old
// location only when the launcher did not set it.
const RECORD_DIR = process.env.IR_ATTESTED_RECORD_DIR
	?? (process.env.INFERROUTE_HOME ? join(process.env.INFERROUTE_HOME, "confidential", "attested-sessions") : "");
const CONFINED = (process.env.IR_ATTESTED_CONFINE ?? "").trim().toLowerCase() !== "off";
const CONTRACT = {
	contract_sha: process.env.IR_CONTRACT_SHA ?? "",
	preamble_sha: process.env.IR_PREAMBLE_SHA ?? "",
	modified: (process.env.IR_CONTRACT_MODIFIED ?? "0") === "1",
	config_hash: process.env.IR_CONFIG_HASH ?? "",
	pi_version: process.env.IR_PI_VERSION ?? "",
};

interface SearchRecord {
	at: string;
	ok: boolean;
	testRoots: boolean;
	measurement: string;
	policy: string;
	index: string;
	hits: number;
	refusal: string;
}

class SessionRecord {
	sessionId = "";
	startedAt = new Date().toISOString();
	modelOk = false;
	modelChecks = "";
	modelReceipt = "";
	modelCheckList: { label: string; ok: boolean; why: string }[] = [];
	modelLimitations: string[] = [];
	modelDetail: Record<string, unknown> = {};
	searchOffered = false;
	searches: SearchRecord[] = [];
	// One entry per deep-search press: which sub-queries were put, and what became of each. The sealed
	// statements for those queries are already rows in `searches`; this says which press they belonged to
	// and — the part a list of successes cannot say — which sub-queries failed or came back empty.
	fanouts: Record<string, unknown>[] = [];

	// Did the assistant act on the NEXT ROUND briefs this sitting emitted? Computed FROM `fanouts` every
	// time it is read, never stored beside them: a second copy of a count drifts from the rows it counts,
	// and this number exists to be trusted.
	briefFollowThrough() {
		const gen = (f: Record<string, unknown>) => (typeof f.generation === "number" ? f.generation : 1);
		let emitted = 0;
		let followed = 0;
		this.fanouts.forEach((f, i) => {
			if (!f.brief_emitted) return;
			emitted += 1;
			// Followed means a LATER press in this sitting was the next generation — not merely that
			// another press happened, which a professional pressing the button again would also produce.
			if (this.fanouts.slice(i + 1).some((g) => gen(g) === gen(f) + 1)) followed += 1;
		});
		return { briefs_emitted: emitted, briefs_followed: followed,
		         note: emitted
		           ? "how often a press that asked for another round got one, in this sitting. A brief that "
		             + "is emitted and not followed means the assistant did not act on it."
		           : "no press asked for another round in this sitting" };
	}

	surfaces() {
		return {
			this_device: "opened everything: the conversation, the model's replies, and the sealed search results",
			model_enclave: this.modelOk
				? "saw the conversation content, inside an enclave this device verified; nothing else could read it in transit"
				: "not verified; no request was sent to it",
			search_enclave: this.searches.length
				? `saw ${this.searches.length} query(ies), each sealed on this device to a key its hardware report committed to; not their surrounding conversation`
				: "saw nothing (no sealed search ran)",
			inferroute_and_cloud_hosts: "saw ciphertext, message sizes and timing only — never the words",
			user_extensions: "saw nothing: extension discovery was disabled for this session",
			network: CONFINED
				? "the agent's process tree was confined to the two local verifying proxies (see the residual in the model panel)"
				: "not confined this session",
		};
	}

	toJSON() {
		return {
			schema: "inferroute.attested-session/1",
			session_id: this.sessionId,
			// Which screen the professional used ("terminal" or "browser"), for the home page's history.
			surface: process.env.IR_PROBANT_SURFACE ?? "",
			started_at: this.startedAt,
			written_at: new Date().toISOString(),
			contract: {
				contract_sha: CONTRACT.contract_sha,
				preamble_sha: CONTRACT.preamble_sha,
				modified: CONTRACT.modified,
				config_hash: CONTRACT.config_hash,
				pi_version: CONTRACT.pi_version,
				index_snapshot: this.searches[0]?.index ?? "",
			},
			model_lane: {
				verified: this.modelOk, checks: this.modelChecks, receipt: this.modelReceipt,
				check_list: this.modelCheckList, limitations: this.modelLimitations, ...this.modelDetail,
			},
			search_lane: { offered: this.searchOffered, searches: this.searches, deep_searches: this.fanouts,
			               deep_brief_follow_through: this.briefFollowThrough() },
			which_surface_saw_what: this.surfaces(),
			note: "A per-surface disclosure record for one attested session. Each line is a checked fact, not a promise.",
		};
	}

	write(): string | null {
		const rec = this.toJSON();
		// D1: when there is a host verifier, IT writes the record to a file outside the sandbox — the agent
		// can neither reach this endpoint (no HTTP tool) nor write that file (confinement). We only post the
		// content, composed from the model receipt and search proofs the agent does not control.
		if (SEARCH) {
			fetch(`${SEARCH}/record`, {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({ record: rec }),
				signal: AbortSignal.timeout(5_000),
			}).catch(() => {});
			return `${SEARCH}/record (host-written)`;
		}
		// No search enclave (developer model-only session): fall back to a local file, agent-writable —
		// there is no host verifier to own it. Not the path a Probant matter takes.
		if (!RECORD_DIR || !this.sessionId) return null;
		try {
			mkdirSync(RECORD_DIR, { recursive: true });
			const path = join(RECORD_DIR, `${this.sessionId}.json`);
			writeFileSync(path, `${JSON.stringify(rec, null, 1)}\n`);
			return path;
		} catch {
			return null;
		}
	}
}

export default function (pi: ExtensionAPI) {
	let timer: ReturnType<typeof setInterval> | undefined;
	const disclosure = new SessionRecord();
	// In-session memory of searches: which search first returned each document, each document's returned text
	// (for `like`), and the last next steps offered (for /next).
	let searchNo = 0;
	// Approval questions in flight, by machine measurement — shared by searches issued at the same instant.
	const approvals = new Map<string, Promise<boolean>>();
	const firstSeen = new Map<string, number>();
	const docText = new Map<string, string>();
	// Documents this matter's searches returned in EARLIER sessions (the launcher writes them; numbers and public
	// titles only), so "like" and the marks note work for them too — not only for this session's results.
	const priorDocs = new Map<string, string>();
	// Keys that came back ONLY in a search's separate CN/JP/KR/TW list (this session). They are not in any ranking,
	// so a read or a `like` on one must say that, not "not returned by any search".
	const asiaKeys = new Set<string>();
	// the same for the other separate lists (FR first): key -> the list's name, as the professional sees it
	const sideKeys = new Map<string, string>();
	const asiaKeyRefusal = (key: string) =>
		`${key} is in a search's separate CN/JP/KR/TW list, not in a ranking. Those rows cannot be opened or used as a 'like' seed here; nothing was sent. Tell the professional so.`;
	const sideKeyRefusal = (key: string, list: string) =>
		`${key} is in a search's separate list of ${list}, not in a ranking. Those rows cannot be opened or used as a 'like' seed here; nothing was sent. Tell the professional so.`;
	try {
		const f = process.env.IR_MATTER_DOCS;
		if (f) for (const [k, t] of Object.entries(JSON.parse(readFileSync(f, "utf8")) as Record<string, string>)) priorDocs.set(k, String(t));
	} catch {
		/* no earlier documents is a normal state, never a failure */
	}
	let lastSteps: string[] = [];

	pi.registerEntryRenderer<Verdict>(PROOF_ENTRY, (entry, { expanded }, theme) => renderModelProof(entry.data, expanded, theme));
	pi.registerEntryRenderer<SearchProof>(SEARCH_PROOF_ENTRY, (entry, { expanded }, theme) => renderSearchProof(entry.data, expanded, theme));

	async function record(ctx: ExtensionContext): Promise<Verdict> {
		const v = await readVerdict();
		showStatus(ctx, v);
		pi.appendEntry<Verdict>(PROOF_ENTRY, v);
		disclosure.modelOk = v.ok;
		disclosure.modelChecks = v.total ? `${v.passed}/${v.total}` : "";
		disclosure.modelReceipt = v.receiptPath;
		// The full check list and the receipt's own stated limitations, so the export can show exactly what
		// was and was not proven for the model lane — not just a pass count.
		disclosure.modelCheckList = v.checks.map((c) => ({ label: c.label, ok: c.ok, why: c.why }));
		disclosure.modelLimitations = [...v.limitations];
		disclosure.modelDetail = { model: v.model, verified_at: v.verifiedAt, instance: v.instance, gpus: v.gpus,
			transport: v.transport, sealing: v.sealing, reason: v.reason };
		disclosure.write();
		return v;
	}

	pi.on("session_start", async (_event, ctx) => {
		if (TOOLS.size) pi.setActiveTools(pi.getActiveTools().filter((t) => TOOLS.has(t)));
		try {
			disclosure.sessionId = ctx.sessionManager.getSessionId() ?? "";
		} catch {
			disclosure.sessionId = "";
		}
		disclosure.searchOffered = Boolean(SEARCH);
		if (CONTRACT.modified && ctx.hasUI) {
			ctx.ui.notify("The mission contract on disk differs from the pinned version — running as modified. This is recorded.", "warning");
		}
		await record(ctx);
		if (SEARCH && ctx.hasUI) {
			const t = ctx.ui.theme;
			const text = "Search: checking the sealed machine…";
			ctx.ui.setStatus(SEARCH_STATUS_KEY, t ? t.fg("dim", text) : text);
			// A real check now, so the footer never implies a search machine that isn't there. Not awaited:
			// the offer fetch can take seconds and the user should be able to type meanwhile.
			searchCall("/enclave", undefined, undefined)
				.then((v) => searchStatus(ctx, searchProofOf(v, "verify")))
				.catch(() => searchStatus(ctx, searchProofOf({ ok: false, refusal: "the local search verifier did not answer", steps: [] }, "verify")));
			showLifecycle(ctx, await lifecycleCall("/lifecycle", false));
		}
		// The terminal gets a how-to; the browser page has its own welcome, and "/quit" means nothing there.
		if (ctx.hasUI && MATTER && process.env.IR_PROBANT_SURFACE !== "browser") {
			ctx.ui.notify(
				[`Matter ${MATTER}.`,
					"Ask for a prior-art survey of the disclosure in this folder.",
					"Mark results: /relevant <number> (also /not-relevant, /marks). Send a suggested next step: /next <n>. Show the checks again: /proof.",
					`Leave with /quit, then keep the record: anteriora export ${MATTER}`].join("\n"),
				"info",
			);
		}
		if (timer) clearInterval(timer);
		timer = setInterval(async () => showStatus(ctx, await readVerdict()), REFRESH_MS);
		timer.unref?.();
	});

	pi.on("session_shutdown", async () => {
		if (timer) clearInterval(timer);
		timer = undefined;
		disclosure.write();
	});

	pi.registerCommand("disclosure", {
		description: "Show and write this session's record of which surface saw what",
		handler: async (_args, ctx) => {
			const path = disclosure.write();
			if (!ctx.hasUI) return;
			const s = disclosure.surfaces();
			const lines = Object.entries(s).map(([k, v]) => `  ${k.replace(/_/g, " ")}: ${v}`);
			ctx.ui.notify(
				["Which surface saw what, this session:", ...lines, path ? `written to ${path}` : "(not written: no session id or home)"].join("\n"),
				"info",
			);
		},
	});

	pi.on("turn_end", async (_event, ctx) => {
		showStatus(ctx, await readVerdict());
	});

	pi.on("turn_start", async (_event, ctx) => {
		// User input is activity: keep the container warm and refresh the budget line. Best-effort.
		if (SEARCH) showLifecycle(ctx, await lifecycleCall("/activity", true));
	});

	pi.registerCommand("proof", {
		description: "Re-check the model enclave's verification and show the proof card",
		handler: async (_args, ctx) => {
			await record(ctx);
		},
	});

	pi.on("before_provider_request", async (_event, ctx) => {
		const model = ctx.model as { provider?: string; baseUrl?: string } | undefined;
		const base = String(model?.baseUrl ?? "").replace(/\/+$/, "");
		if (!ENDPOINT || model?.provider !== PROVIDER || base !== `${ENDPOINT}/v1`) {
			refuse(ctx, "this session sends model requests only to its verified local sealed endpoint");
			return;
		}
		const v = await readVerdict();
		showStatus(ctx, v);
		if (!v.ok) refuse(ctx, v.reason);
	});

	pi.on("model_select", async (event, ctx) => {
		if (event.model.provider === PROVIDER) return;
		if (ctx.hasUI) ctx.ui.notify("That model is not the verified enclave; its requests would be blocked. Switching back.", "error");
		if (event.previousModel?.provider === PROVIDER) await pi.setModel(event.previousModel);
	});

	// ONE NEXT-STEPS OFFER PER TURN, ENFORCED.
	//
	// Live, 2026-10-01: eight suggest_next_steps calls and fourteen assistant turns for two user messages,
	// with read_patent called twice for the same document — Henry: "it seems to be looping". Zero faults on
	// the page, so nothing was retrying: the agent was doing this by itself.
	//
	// The rule that causes it is self-triggering. The contract says to end an answer that reports or
	// discusses search results by calling this tool; calling it returns a result, the model then produces
	// another answer, that answer also discusses search results, so the rule fires again. A fixpoint with no
	// terminator. The tool's own result already says "Your answer is complete — end your turn with no further
	// text" and the model called it anyway, which is the lesson: a loop cannot be closed by asking the model
	// not to loop. The cap is enforced where a call can actually be refused.
	//
	// PER ROUND, NOT PER TURN. The first version reset on before_agent_start, which fires for every agent
	// turn — and the model simply took three turns, so Henry saw three next-steps panels in a row after one
	// survey. Throttled, not closed. A ROUND is one question from the professional, and `input` is the
	// event that marks one; everything between two inputs is the answer to a single question, however many
	// turns the model spends on it. One offer per question is what the panel means.
	let nextStepsThisRound = 0;

	// WRITES STAY IN THE MATTER, enforced by the tool rather than by the kernel.
	//
	// Reading was already fenced here — `read` and `grep` are withheld for `read_matter_file`, and there is
	// no shell, so there is no second route to a file. Writing was not: `edit` and `write` are Pi's
	// built-ins and this hook only checked the allowlist, so what actually stopped a write outside the
	// matter was LANDLOCK. That is Linux-only (`confinement.apply` raises on anything else), which is why
	// macOS looked like a platform to refuse rather than one missing a backstop. Henry, 2026-10-01: "cant
	// we just limit read access at the agent level?" — most of it already was; this is the half that wasn't.
	//
	// RESOLVED FIRST, always: `../` and a symlink out are the whole attack, and an allowlist checked on an
	// unresolved path is not an allowlist. read_matter_file learned this already.
	//
	// What the agent legitimately writes: files in the matter workspace, and nothing else. The contract
	// never asks it to write a file at all — every "write" there means "write prose in your answer" — and
	// the one real case is the professional asking it to edit their own disclosure, which lives in the
	// workspace. Pi's own state goes to its config dir without passing through these tools.
	const WRITE_TOOLS = new Set(["edit", "write"]);
	function insideMatter(target: string): boolean {
		try {
			const root = realpathSync(process.cwd());
			const abs = resolve(root, target);
			// Resolve the NEAREST EXISTING ANCESTOR and re-attach the rest. A file about to be created has
			// no realpath of its own, and neither does a new subfolder two levels down — resolving only the
			// target, or only its immediate parent, refuses "sub/new.md" in a matter that has no sub/ yet.
			// Resolving the string alone would be worse: it would miss a symlinked ancestor entirely, which
			// is the escape this check exists for.
			let existing = abs;
			const rest: string[] = [];
			for (;;) {
				try { existing = realpathSync(existing); break; } catch { /* not there yet; climb */ }
				const parent = dirname(existing);
				if (parent === existing) return false;          // climbed to the root and found nothing real
				rest.unshift(basename(existing));
				existing = parent;
			}
			const full = rest.length ? resolve(existing, ...rest) : existing;
			return full === root || full.startsWith(root + sep);
		} catch {
			return false;                      // cannot resolve it ⇒ cannot vouch for it ⇒ refuse
		}
	}

	pi.on("tool_call", async (event) => {
		if (TOOLS.size && !TOOLS.has(event.toolName)) {
			return { block: true, reason: `${event.toolName} is not available in an attested session` };
		}
		if (WRITE_TOOLS.has(event.toolName)) {
			const target = String((event as { input?: { path?: unknown } }).input?.path ?? "");
			if (process.env.IR_GENERAL !== "1" && (!target || !insideMatter(target))) {
				return { block: true, reason: `refused: ${event.toolName} may only touch files in this `
					+ `matter's folder, and ${target || "(no path given)"} is outside it. Nothing was written.` };
			}
		}
		if (event.toolName === NEXT_STEPS_TOOL) {
			nextStepsThisRound += 1;
			if (nextStepsThisRound > 1) {
				// BLOCKED, not politely acknowledged. The professional already has their buttons; a second
				// panel would replace them with a worse one written after the answer was over, and the model
				// gets a refusal rather than another turn to fill.
				return { block: true, reason: "next steps were already offered for this question — this call is refused. End your turn now with no further text." };
			}
		}
	});

	// ── a stopped reply stays in the conversation ──
	// Pi drops every assistant message that ended "aborted" or "error" from what it sends the model next time
	// (pi-ai transformMessages: "Skip errored/aborted assistant messages entirely"). After Stop, the next request
	// therefore carries two user messages in a row — the stopped question and the new one — and the model
	// answers both: asked "in one sentence, the core idea?" after stopping a 12-feature list, it wrote the list
	// again (reproduced 3 of 3, 23 Oct). Here the interrupted reply is kept as what it was: the text it had
	// written, with a note that it was stopped. Its thinking and any half-written tool call are dropped, since
	// neither was finished and a tool call nobody ran must not be replayed. Only the copy sent to the model
	// changes; the session file keeps the message as Pi recorded it.
	const STOPPED_NOTE = "[The professional stopped this reply here, before it was finished.]";
	const FAILED_NOTE = "[This reply ended here on an error, before it was finished.]";
	function closeInterruptedReplies<M>(messages: M[]): M[] {
		let changed = false;
		const out = messages.map((m) => {
			const a = m as { role?: string; stopReason?: string; content?: unknown };
			if (a?.role !== "assistant" || (a.stopReason !== "aborted" && a.stopReason !== "error")) return m;
			changed = true;
			const blocks = Array.isArray(a.content) ? (a.content as { type?: string; text?: unknown }[]) : [];
			const text = blocks.filter((b) => b?.type === "text" && typeof b.text === "string").map((b) => b.text as string).join("").trimEnd();
			const note = a.stopReason === "aborted" ? STOPPED_NOTE : FAILED_NOTE;
			const { errorMessage: _dropped, ...rest } = a as { errorMessage?: unknown };
			return { ...rest, stopReason: "stop", content: [{ type: "text", text: text ? `${text}\n\n${note}` : note }] } as M;
		});
		return changed ? out : messages;
	}
	pi.on("context", async (event) => {
		const messages = closeInterruptedReplies(event.messages);
		return messages === event.messages ? undefined : { messages };
	});
	// ── end stopped reply ──

	// ── name check (a name matter) ──
	// Registered only for a name matter. The search runs on the host against the local trademark index; the
	// host route is behind this session's key, and nothing about the name goes to a register or a website.
	if (process.env.IR_TM_SEARCH === "1") {
		// ── trademark search tool ── (tests/tm_search_tool_sim.ts runs this block: what the assistant is shown)
		type TmHit = { register: string; number: string; text: string; status: string; classes: string[];
			filed: string; reasons: string[]; overlapping_classes: string[];
			also?: { register: string; number: string; text: string; status: string; classes: string[]; filed?: string }[] };
		// The filing date, when the register gives one (15 Nov: it decides which mark is earlier, and nothing showed
		// it). "filing date", not "filed": "filed" is a status word the report check below reads after a number.
		const filingDate = (f: { filed?: string }) => (f.filed ? `, filing date ${f.filed}` : "");
		// Every mark a trademark search in this session returned to the assistant, by "US 12345678": what the
		// report may cite (see the report check below).
		const tmReturned = new Map<string, { status: string; classes: string[] }>();
		pi.registerTool({
			name: "trademark_search",
			label: "Trademark search",
			description: "Search registered trademarks close to ONE name, on this computer, in the local copy of public " +
				"registers. Give the name and, when known, the Nice classes the product falls in. Returns marks close in " +
				"spelling, sound or words, each with the reasons it resembles the name and whether its classes overlap. " +
				"Search each variant of a name separately. The result lists marks; it is not an opinion on availability. " +
				"Set also to [\"AU\"] and/or [\"IT\"] only when the person says they also file, sell or plan to trade in " +
				"Australia or Italy (an Italian national mark can also be raised against an EU filing): those marks are " +
				"otherwise left out, since neither can be raised against a French filing.",
			promptSnippet: "Search registered trademarks close to one name (locally)",
			parameters: Type.Object({ name: Type.String(), classes: Type.Optional(Type.Array(Type.String())),
				limit: Type.Optional(Type.Number()), also: Type.Optional(Type.Array(Type.String())) }),
			async execute(_toolCallId, params, signal) {
				const response = await fetch(`${ENDPOINT}/probant/tm/search`, {
					method: "POST", signal,
					headers: { "content-type": "application/json", authorization: `Bearer ${ENDPOINT_KEY}` },
					body: JSON.stringify(params),
				});
				const result = await response.json() as { error?: string; name?: string; classes?: string[];
					data_date?: string; sources?: string; marks_searched?: number; hits?: TmHit[]; more?: number;
					searched?: string[]; not_searched?: string[]; filings?: number; attribution?: string[]; cautions?: string[] };
				if (!response.ok || !result.hits) throw new Error(result.error ?? "The trademark search did not answer.");
				// A name's other filings are returned to the assistant too (under "also"), so the report may cite them.
				for (const h of result.hits) for (const f of [h, ...(h.also ?? [])])
					tmReturned.set(`${f.register} ${f.number}`, { status: f.status, classes: f.classes });
				const head = `Searched ${result.sources} (${(result.marks_searched ?? 0).toLocaleString("en")} live word marks, ` +
					`data as of ${result.data_date}) for "${result.name}"` +
					(result.classes?.length ? `, classes ${result.classes.join(", ")}` : "") + ". Searched on this computer." +
					(result.not_searched?.length ? `\nNot searched: ${result.not_searched.join("; ")}.` : "") +
					// a licence's credit line, to be carried into the report's data sources wherever these marks were searched
					(result.cautions?.length ? `\nCaution: ${result.cautions.join(" ")}` : "") +
					(result.attribution?.length ? `\nData credit (put it in the report's data sources): ${result.attribution.join(" ")}` : "");
				const lines = result.hits.map((h) => `- ${h.text.length > 120 ? `${h.text.slice(0, 119)}…` : h.text} ` +
					`(${h.register} ${h.number}, ${h.status}, classes ${h.classes.join(", ") || "none recorded"}${filingDate(h)}` +
					`${h.overlapping_classes.length ? `; overlaps ${h.overlapping_classes.join(", ")}` : ""}): ${h.reasons.join("; ")}` +
					// The same name filed again (again, or in another register) is one hit with its other filings here;
					// without this line the assistant was told to read "also" and never shown it.
					(h.also?.length ? `\n  also filed as: ${h.also.slice(0, 6).map((a) => `${a.register} ${a.number} (${a.status}, classes ${a.classes.join(", ") || "none recorded"}${filingDate(a)})`).join("; ")}` +
						(h.also.length > 6 ? `; and ${h.also.length - 6} more` : "") : ""));
				const text = [head, ...(lines.length ? lines : ["No close registered word marks found in this data."]),
					...(result.more ? [`(${result.more} more ${result.more === 1 ? "name" : "names"}, less close)`] : []),
					...(typeof result.filings === "number" && result.filings > result.hits.length + (result.more ?? 0)
						? [`(${result.filings} filings under these names in all)`] : [])].join("\n");
				return { content: [{ type: "text", text }],
					details: { name: result.name, hits: result.hits.length, more: result.more ?? 0,
						...(typeof result.filings === "number" ? { filings: result.filings } : {}) } };
			},
			renderResult(result, _options, theme) {
				const d = result.details as { name?: string; hits?: number; more?: number; filings?: number } | undefined;
				const box = new Box(1, 0, (t) => theme.bg("customMessageBg", t));
				// Names, then the filings under them (all of them, the "more" names' too), in one unit each.
				const names = (d?.hits ?? 0) + (d?.more ?? 0);
				box.addChild(new Text(theme.bold("Trademark search") + `  “${d?.name ?? ""}” · ${d?.hits ?? 0} close name(s)` +
					(d?.more ? ` (+${d.more})` : "") + (typeof d?.filings === "number" && d.filings > names ? ` (${d.filings} filings)` : "") +
					" · on this computer", 0, 0));
				return box;
			},
		});
		// ── end trademark search tool ──

		// ── report reminder ──
		// Measured 19 Oct on a Mac (0.9.119, sealed model): seven searches, then "Now writing the report to
		// name-check.md." and the turn ENDED with nothing written. The person sees a promise and an idle screen.
		// So once per question: if this round searched and did not write name-check.md, ask for it, as the
		// person would. Once, so a model that will not write cannot loop the session.
		// ── report check ──
		// rc 0.9.125 e2e (D2, shots 16, 25): the first draft of name-check.md carried mark details no search had
		// returned; the assistant noticed in its next reply, told the founder "I fabricated mark details in my first
		// draft", and that sentence stayed in the record. The cause was the draft being written from memory of the
		// results rather than from the result lines. So the report is checked against what the searches in this
		// session actually returned BEFORE it is written: a cited number no search returned, or a status or class
		// that differs from the search, refuses the write, and the refusal tells the assistant what to correct and
		// not to narrate it. The founder sees one report, written once it agrees with the searches.
		// EU marks are cited as EU, EUIPO, EUTM or "EU trade mark"; the index holds their numbers without EUIPO's
		// leading zeros (EU 275933 is EUIPO's 000275933), so an EU number is compared without them. A bare register
		// word needs five digits or more, so "EU 27 member states" is not a citation; after a token that can only
		// name the EU register any number is one, so an invented "EUTM 4321" is refused rather than let through.
		// International registrations (WIPO Madrid) are cited as WO or IR (five digits or more, so a patent's
		// "WO 2020/123456" is not one) or as WIPO or "international registration" (any number), compared without
		// leading zeros as EU numbers are.
		const TM_CITE = /\b(?:(US|USPTO|FR|INPI|EU|WO|IR|AU)[\s-]*(?:No\.?\s*|n°\s*)?(\d{5,9})|(EUIPO|EUTM|EU\s+trade\s?mark|WIPO|international\s+registration|IP\s+Australia)[\s-]*(?:No\.?\s*|n°\s*)?(\d{1,9})|(IT|UIBM)[\s-]*(?:No\.?\s*|n°\s*)?(\d{11,15}))\b/gi;
		const TM_REGISTER: Record<string, string> = { us: "US", uspto: "US", fr: "FR", inpi: "FR", eu: "EU", euipo: "EU",
			eutm: "EU", eutrademark: "EU", wo: "WO", ir: "WO", wipo: "WO", internationalregistration: "WO", au: "AU",
			ipaustralia: "AU", it: "IT", uibm: "IT" };
		const tmKey = (register: string, number: string) =>
			`${register} ${register === "EU" || register === "WO" ? number.replace(/^0+(?=\d)/, "") : number}`;
		const TM_STATUS = /\b(international registration|registered \(per UIBM\)|pending \(per UIBM\)|registered|pending|filed|expired|dead|abandoned|cancelled)(?!\w)/i;
		const TM_CLASSES = /\bclass(?:es)?\s+((?:\d{1,2}(?:\s*(?:,|\/|and|&)\s*)?)+)/i;
		function tmReportProblems(report: string, returned: Map<string, { status: string; classes: string[] }>): string[] {
			const found = [...report.matchAll(TM_CITE)];
			const out: string[] = [];
			found.forEach((m, i) => {
				const key = tmKey(TM_REGISTER[(m[1] ?? m[3] ?? m[5]).toLowerCase().replace(/\s+/g, "")], m[2] ?? m[4] ?? m[6]);
				const hit = returned.get(key);
				if (!hit) { out.push(`${key}: no search in this session returned this number`); return; }
				const at = (m.index ?? 0) + m[0].length;
				const end = i + 1 < found.length ? (found[i + 1].index ?? report.length) : report.length;
				const near = report.slice(at, Math.min(end, at + 80)).split("\n")[0];
				const st = TM_STATUS.exec(near);
				if (st && st[1].toLowerCase() !== String(hit.status).toLowerCase()) {
					out.push(`${key}: the search gives its status as ${hit.status}, the report says ${st[1].toLowerCase()}`);
				}
				const cl = TM_CLASSES.exec(near);
				if (cl) {
					const real = new Set(hit.classes.map((c) => String(Number(c))));
					const said = (cl[1].match(/\d{1,2}/g) ?? []).map((c) => String(Number(c)));
					const wrong = said.filter((c) => !real.has(c));
					if (wrong.length) {
						out.push(`${key}: class ${wrong.join(", ")} is not among its classes in the search (${hit.classes.join(", ") || "none recorded"})`);
					}
				}
			});
			return [...new Set(out)];
		}
		pi.on("tool_call", async (event) => {
			if (event.toolName !== "write" && event.toolName !== "edit") return;
			const input = (event.input ?? {}) as { path?: unknown; content?: unknown; edits?: unknown; newText?: unknown };
			// trademark-search-report.md is the APP's document for a trademark professional, written from the search log
			// (tm_report.py, 15 Nov): no model text in it. The assistant may not write or edit it.
			if (/(^|[\\/])trademark-search-report\.md$/i.test(String(input.path ?? ""))) {
				return { block: true, reason: "Not written: trademark-search-report.md is written by the Anteriora app " +
					"from the searches, not by you. Write your report to name-check.md." };
			}
			if (!/(^|[\\/])name-check\.md$/.test(String(input.path ?? ""))) return;
			const text = event.toolName === "write" ? String(input.content ?? "")
				: [...(Array.isArray(input.edits) ? input.edits as { newText?: unknown }[] : []), { newText: input.newText }]
					.map((e) => (typeof e?.newText === "string" ? e.newText : "")).join("\n");
			const problems = tmReportProblems(text, tmReturned);
			if (!problems.length) return;
			return { block: true, reason: "Not written: name-check.md must say only what the searches in this session " +
				"returned, and this draft does not:\n- " + problems.join("\n- ") + "\nCopy each mark's register, number, " +
				"status and classes from the trademark_search result lines above (search again if you need a mark you do not " +
				"have), then write the whole file again. This check is between you and the app: do not mention it, the " +
				"draft or any correction to the founder; your answer describes only the report as written." };
		});
		// ── end report check ──
		// ── notes guard ── (tests/notes_guard_sim.ts runs this block)
		// names.md asks the assistant to save into disclosure.md what the founder answers in the conversation (what the
		// product is, the markets), so the next session does not ask again (Henry, 15 Nov). The home page writes those
		// notes in three headed blocks and reads them back by the headings (home.js composeNameNotes / parseNameNotes,
		// app.js productBlock), so a change may fill a block but never rewrite the file or take a heading away.
		const NOTE_HEADINGS = ["Names being considered (one per line):", "The product, in one or two sentences:",
			"Where you will sell it (for example France, the EU, the US):"];
		pi.on("tool_call", async (event) => {
			if (event.toolName !== "write" && event.toolName !== "edit") return;
			const input = (event.input ?? {}) as { path?: unknown; edits?: unknown; oldText?: unknown; newText?: unknown };
			if (!/(^|[\\/])disclosure\.md$/.test(String(input.path ?? ""))) return;
			if (event.toolName === "write") {
				return { block: true, reason: "Not written: disclosure.md holds the founder's notes and is never rewritten whole. " +
					"Use edit to fill in only the block that was empty (for example the line under \"The product, in one or two " +
					"sentences:\"), keeping every heading and everything else exactly as it is." };
			}
			const edits = [...(Array.isArray(input.edits) ? input.edits as { oldText?: unknown; newText?: unknown }[] : []),
				...(input.oldText !== undefined ? [{ oldText: input.oldText, newText: input.newText }] : [])];
			const lost = NOTE_HEADINGS.filter((h) => edits.some((e) => String(e?.oldText ?? "").includes(h) && !String(e?.newText ?? "").includes(h)));
			if (!lost.length) return;
			return { block: true, reason: `Not saved: this change would remove the heading "${lost[0]}" from the founder's notes. ` +
				"Keep every heading as it is and change only the text under it." };
		});
		// ── end notes guard ──

		const TM_REMIND = "(Anteriora) The searches are done but name-check.md has not been written yet. Please write it " +
			"now in the matter folder, from the searches you ran, with the structure your instructions give; then " +
			"summarise it in two or three sentences.";
		let tmSearched = 0, tmWrote = false, tmReminded = false;
		pi.on("input", async (event) => {
			if (event.text === TM_REMIND) return;
			tmSearched = 0; tmWrote = false; tmReminded = false;
		});
		pi.on("tool_call", async (event) => {
			if (event.toolName === "trademark_search") tmSearched += 1;
			const target = String((event.input ?? {}).path ?? "");
			if ((event.toolName === "write" || event.toolName === "edit") && /(^|[\\/])name-check\.md$/.test(target)) {
				tmWrote = true;
			}
		});
		// agent_settled, not agent_end: it fires only once no retry, compaction or queued message will run, so a
		// round that is about to retry is not mistaken for one that stopped.
		pi.on("agent_settled", async () => {
			if (!tmSearched || tmWrote || tmReminded) return;
			tmReminded = true;
			try {
				pi.sendUserMessage(TM_REMIND);
			} catch {
				pi.sendUserMessage(TM_REMIND, { deliverAs: "followUp" });
			}
		});
		// ── end report reminder ──
	}

	// ── reading a document and proposing matters (intake) ──
	// Registered only when the launcher staged a document. The agent PROPOSES; the professional creates the
	// matter from the page. Each proposal must quote the document, and the host drops any quote it cannot
	// find there — the one error a reader of a summary cannot catch is an invented passage.
	const intakeOut = process.env.IR_INTAKE_OUT ?? "";
	if (intakeOut && process.env.IR_INTAKE_CREATE_DRAFTS === "1") {
		pi.registerTool({
			name: "create_draft_matter",
			label: "Create a draft matter",
			description: "Create one draft matter from this uploaded document, under the client selected by the professional. " +
				"Give a title, complete technical summary, the invention's technical features and an exact supporting source " +
				"passage (20–8000 characters). Each feature is a sentence or clause copied EXACTLY from the document, one per " +
				"feature the summary describes; the summary restates them in complete sentences, in the document's terms, and " +
				"calls nothing optional or alternative unless the document does. The host refuses a feature it cannot find in " +
				"the document and a summary that stops mid-sentence; correct and call again. " +
				"An optional source label may name a section; it cannot select another file. The host checks the passage, " +
				"preserves the summary and avoids overwriting or duplicating existing drafts. " +
				"A priority date is only a suggestion when explicitly stated in the source. Nothing is searched automatically.",
			promptSnippet: "Create a draft matter for each distinct invention, with its supporting passage",
			parameters: Type.Object({ title: Type.String(), summary: Type.String(), features: Type.Optional(Type.Array(Type.String())),
				quote: Type.String(), priority_date: Type.Optional(Type.String()), source: Type.Optional(Type.String()) }),
			async execute(_toolCallId, params, signal) {
				const response = await fetch(`${ENDPOINT}/probant/intake/create-draft`, {
					method: "POST", signal,
					headers: { "content-type": "application/json", authorization: `Bearer ${ENDPOINT_KEY}` },
					body: JSON.stringify(params),
				});
				const result = await response.json() as { error?: string; draft?: { id: string; title: string; already_created: boolean } };
				if (!response.ok || !result.draft) throw new Error(result.error ?? "The draft could not be created; nothing was confirmed.");
				const draft = result.draft;
				return {
					content: [{ type: "text", text: `${draft.already_created ? "Already created" : "Created"}: ${draft.id}. ` +
						"This draft needs the professional's disclosure and date review before searching. Keep reading the document." }],
					details: { id: draft.id, title: draft.title, already_created: draft.already_created },
				};
			},
			renderResult(result, _options, theme) {
				const draft = result.details as { id?: string } | undefined;
				const box = new Box(1, 0, (t) => theme.bg("customMessageBg", t));
				box.addChild(new Text(theme.bold("Draft matter") + `  ${draft?.id ?? ""} · needs review`, 0, 0));
				return box;
			},
		});
	}
	if (intakeOut) {
		pi.registerTool({
			name: "propose_matter",
			label: "Propose a matter",
			description:
				"Propose ONE invention found in the document as a matter the professional may open. Call it once per " +
				"distinct invention, as you find them, and keep reading afterwards — do not wait until the end. `title` " +
				"names the invention in the professional's language; `summary` is a self-contained technical description " +
				"a prior-art search could be run from, in your own words, not a table of contents entry; `quote` is a " +
				"VERBATIM passage from the document that shows the invention (copy it exactly, 20 characters or more — a " +
				"quote that is not in the document is discarded and your proposal with it); `priority_date` only when the " +
				"document states one, as YYYY-MM-DD. Proposing a matter does not create anything: the professional " +
				"decides, names it, and opens it.",
			promptSnippet: "Propose one invention from the document as a matter (quote the document)",
			parameters: Type.Object({
				title: Type.String(),
				summary: Type.String(),
				quote: Type.String(),
				priority_date: Type.Optional(Type.String()),
				source: Type.Optional(Type.String()),
			}),
			async execute(_toolCallId, params) {
				const row = {
					title: String(params.title ?? "").trim(),
					summary: String(params.summary ?? "").trim(),
					quote: String(params.quote ?? "").trim(),
					priority_date: String(params.priority_date ?? "").trim(),
					// Which document the quote is from. With several in the directory the host checks each
					// quote against THIS file, so a passage from another one cannot be attributed here.
					source: String(params.source ?? "").trim(),
					at: new Date().toISOString().replace(/\.\d+Z$/, "Z"),
				};
				if (!row.title || !row.summary || row.quote.length < 20) {
					throw new Error("propose_matter needs a title, a self-contained summary, and a verbatim quote of 20 characters or more from the document; nothing was recorded");
				}
				try {
					mkdirSync(intakeOut.replace(/\/[^/]*$/, ""), { recursive: true });
					writeFileSync(intakeOut, JSON.stringify(row) + "\n", { flag: "a", mode: 0o600 });
				} catch (e) {
					throw new Error(`the proposal could not be recorded on this computer: ${(e as Error).message}`);
				}
				return {
					content: [{ type: "text", text: `Recorded: "${row.title}". The professional will see it with your quote and decide. Keep reading the document.` }],
					details: { title: row.title },
				};
			},
			renderResult(result, _options, theme) {
				const title = (result.details as { title?: string } | undefined)?.title ?? "";
				const box = new Box(1, 0, (t) => theme.bg("customMessageBg", t));
				box.addChild(new Text(theme.bold("Proposed matter") + (title ? `  ${title}` : ""), 0, 0));
				return box;
			},
		});
	}

	// ── recording many findings at once ──
	// One call per finding costs a model turn per finding: measured 20 Sep, 31 findings from 60 KB took
	// thirteen minutes, ~25 s each, while the reading itself was three calls. Over a 3 MB cluster that is
	// eleven hours of round trips for work the model has already done. This takes them in one call.
	const batchOut = process.env.IR_INTAKE_OUT ?? "";
	if (batchOut) {
		pi.registerTool({
			name: "record_findings",
			label: "Record findings",
			description:
				"Record EVERY finding you have for the part you just read, in ONE call: `findings` is an array of " +
				"{title, summary, quote, source, priority_date?}. Same rules as one at a time — the quote must be " +
				"VERBATIM from the document named in `source`, twenty characters or more, and a finding whose quote " +
				"is not in that document is discarded. Prefer this over calling propose_matter repeatedly: it is the " +
				"same work in one round trip. Call it as you finish each part of the document rather than saving " +
				"everything for the end.",
			promptSnippet: "Record all findings for this part in one call",
			parameters: Type.Object({
				findings: Type.Array(Type.Object({
					title: Type.String(),
					summary: Type.String(),
					quote: Type.String(),
					source: Type.Optional(Type.String()),
					priority_date: Type.Optional(Type.String()),
				}), { minItems: 1 }),
			}),
			async execute(_toolCallId, params) {
				const at = new Date().toISOString().replace(/\.\d+Z$/, "Z");
				const rows = (params.findings ?? []).map((f) => ({
					title: String(f.title ?? "").trim(),
					summary: String(f.summary ?? "").trim(),
					quote: String(f.quote ?? "").trim(),
					source: String(f.source ?? "").trim(),
					priority_date: String(f.priority_date ?? "").trim(),
					at,
				})).filter((r) => r.title && r.summary && r.quote.length >= 20);
				if (!rows.length) {
					throw new Error("record_findings needs at least one finding with a title, a summary and a verbatim quote of 20 characters or more; nothing was recorded");
				}
				try {
					mkdirSync(batchOut.replace(/\/[^/]*$/, ""), { recursive: true });
					writeFileSync(batchOut, rows.map((r) => JSON.stringify(r)).join("\n") + "\n", { flag: "a", mode: 0o600 });
				} catch (e) {
					throw new Error(`the findings could not be recorded on this computer: ${(e as Error).message}`);
				}
				const dropped = (params.findings ?? []).length - rows.length;
				return {
					content: [{ type: "text", text: `Recorded ${rows.length} finding(s)${dropped ? `, ${dropped} incomplete and skipped` : ""}. Carry on reading; call this again for the next part.` }],
					details: { n: rows.length },
				};
			},
			renderResult(result, _options, theme) {
				const n = (result.details as { n?: number } | undefined)?.n ?? 0;
				const box = new Box(1, 0, (t) => theme.bg("customMessageBg", t));
				box.addChild(new Text(theme.bold("Findings recorded") + `  ${n}`, 0, 0));
				return box;
			},
		});
	}

	// ── clustering a cluster, round after round ──
	// One call per cluster, each naming the candidates it holds. The host checks the partition (every
	// candidate exactly once), compares it with the previous round's, and decides whether it has converged:
	// an agent asked "have you converged?" says yes, and a partition compared with its predecessor cannot.
	// ── the synthesis pass: every finding in the cluster, in one context ──
	// The corpus itself does not fit any context on this lane (measured 20 Sep: 2.46 M tokens against a 1 M
	// ceiling). What it ASSERTS does — roughly 90 k tokens of findings — so this is the step that genuinely
	// sees the whole cluster at once, and every theme it draws must name the findings it rests on.
	const clusterOut = process.env.IR_CLUSTER_OUT ?? "";
	if (clusterOut) {
		pi.registerTool({
			name: "propose_cluster",
			label: "Propose a theme",
			description:
				"Record ONE theme or matter of the cluster per call, until every finding worth placing is in exactly one of them. `label` names it in a few words; `thesis` is one sentence saying what the " +
				"members have in common that matters technically — not a category name, the actual claim; `members` is " +
				"the list of candidate ids (c1, c2 …) exactly as given; `why` is what made you put these together and " +
				"leave others out. Do not invent ids, do not leave a candidate out because it fits badly — put it where " +
				"it fits least badly and say so in `why`, or give it a cluster of its own. " +
				"When the cluster has a register, also give `register` (the ids it covers, e.g. P3, TA-L3), " +
				"`aspects` (the features that matter to a claim, one short line each) and `detail` (anything a reader " +
				"would want beside them — variants, dependencies, what it does NOT cover — kept compact).",
			promptSnippet: "Group the candidates into themes (one call per cluster, all candidates covered)",
			parameters: Type.Object({
				label: Type.String(),
				thesis: Type.String(),
				members: Type.Array(Type.String(), { minItems: 1 }),
				why: Type.Optional(Type.String()),
				// Optional, so a cluster without a register keeps working exactly as before.
				register: Type.Optional(Type.Array(Type.String())),
				aspects: Type.Optional(Type.Array(Type.String())),
				detail: Type.Optional(Type.String()),
			}),
			async execute(_toolCallId, params) {
				const row = {
					label: String(params.label ?? "").trim(),
					thesis: String(params.thesis ?? "").trim(),
					members: (params.members ?? []).map((m) => String(m).trim()).filter(Boolean),
					why: String(params.why ?? "").trim(),
					register: (params.register ?? []).map((m) => String(m).trim()).filter(Boolean),
					aspects: (params.aspects ?? []).map((m) => String(m).trim()).filter(Boolean),
					detail: String(params.detail ?? "").trim(),
					at: new Date().toISOString().replace(/\.\d+Z$/, "Z"),
				};
				if (!row.label || !row.members.length) {
					throw new Error("propose_cluster needs a label and at least one candidate id; nothing was recorded");
				}
				try {
					mkdirSync(clusterOut.replace(/\/[^/]*$/, ""), { recursive: true });
					writeFileSync(clusterOut, JSON.stringify(row) + "\n", { flag: "a", mode: 0o600 });
				} catch (e) {
					throw new Error(`the cluster could not be recorded on this computer: ${(e as Error).message}`);
				}
				return {
					content: [{ type: "text", text: `Recorded "${row.label}" with ${row.members.length} candidate(s). Continue until every candidate is in exactly one cluster.` }],
					details: { label: row.label, n: row.members.length },
				};
			},
			renderResult(result, _options, theme) {
				const d = result.details as { label?: string; n?: number } | undefined;
				const box = new Box(1, 0, (t) => theme.bg("customMessageBg", t));
				box.addChild(new Text(theme.bold("Cluster") + `  ${d?.label ?? ""} (${d?.n ?? 0})`, 0, 0));
				return box;
			},
		});
	}

	// REGISTERED BEFORE THE SEARCH-ONLY HALF, since 3 Oct. This tool sat below the `if (!SEARCH) return;`
	// that follows, so a matter session with no search machine configured never got it — while `read` and
	// `grep` were already withheld in its favour. Such a session could not read its own disclosure at all.
	// It is what the ADE test on 2 Oct ran into ("listed the matter folder, then said it could not read
	// disclosure.md"), and the first tool-using run through the VM harness reproduced it exactly: the model
	// was offered `edit` and `write` and nothing that reads. Reading the disclosure has nothing to do with
	// whether a search machine exists.
	// READING IS SCOPED IN THE MATTER FLOW. Pi's built-in `read` and `grep` are withheld here (see
	// MATTER_TOOLS) and replaced by this, so "only the disclosure" is enforced by the tool rather than
	// asked for in the prompt. On 2026-09-30 an assistant read a disclosure.md.bak from the previous day
	// and called it "useful matter context": the survey then ran partly on text the professional had
	// revised away. A contract line alone would have been advice; this refuses.
	//
	// It is a real boundary here, unusually: the attested session has NO shell tool, so there is no second
	// route to a file. `grep` goes too — it returns matching LINES, which is reading by another name.
	//
	// Intake is untouched: reading an arbitrary document IS the task there, and it has no search tool, so
	// nothing can leave while a whole document is in context.
	pi.registerTool({
		name: "read_matter_file",
		label: "Read a matter file",
		description:
			"Read a file from the matter workspace. `disclosure.md` is the disclosure and is always readable — read it " +
			"first and search from it. ANY OTHER FILE IS REFUSED unless the professional has named it for this session: " +
			"a backup, an earlier draft, an export or a file whose name merely begins with \"disclosure\" is not the " +
			"disclosure, and a survey steered by a superseded draft searches for an invention they are no longer " +
			"describing. If you think another file bears on the matter, NAME IT AND ASK rather than trying to read it.",
		promptSnippet: "Read the disclosure",
		parameters: Type.Object({
			path: Type.Optional(Type.String({
				description: "File name inside the matter workspace. Omit it to read disclosure.md, which is what this tool is for.",
			})),
		}),
		// (toolCallId, params) — Pi passes the call id FIRST. This was declared as (params) alone, so `params` was the call
		// id string, `params.path` was always undefined, and every call returned disclosure.md whatever file was asked for:
		// the allowlist below never saw a path, and a named notes file "read" back as the disclosure (Henry, 5 Oct).
		execute: async (_toolCallId: string, params: { path?: string }) => {
			const root = process.cwd();
			// NO PATH MEANS THE DISCLOSURE. This tool exists to read disclosure.md; its own promptSnippet is
			// "Read the disclosure". A model that takes that literally calls it with no argument, and before
			// this default that produced `resolve(root, "")` === root, so rel === "" and the guard threw
			// "undefined is outside the matter workspace" — an error that is both wrong and unactionable,
			// because the path it names does not exist and the workspace was never the problem.
			// It blocked a real session on 2026-09-30. A required argument whose only correct value is a
			// constant is not a parameter, it is a trap.
			const asked = String(params.path ?? "").trim() || DISCLOSURE;
			const want = resolve(root, asked);
			const rel = relative(root, want);
			// Outside the workspace, or reached by climbing out of it, is refused before the allowlist is
			// even consulted — an allowlist checked on an unresolved path is not an allowlist.
			if (rel.startsWith("..") || rel === "" || resolve(root, rel) !== want) {
				throw new Error(`${asked} is outside the matter workspace; nothing was read`);
			}
			const allowed = new Set(
				[DISCLOSURE, ...String(process.env.IR_ATTESTED_READABLE ?? "").split(",")]
					.map((x) => x.trim()).filter(Boolean),
			);
			if (!allowed.has(rel)) {
				throw new Error(
					`${rel} is not the disclosure and has not been named for this session, so it was not read. ` +
					`disclosure.md is the disclosure. If ${rel} bears on this matter, tell the professional it is ` +
					`there and ask whether to include it — do not read it on your own judgement.`,
				);
			}
			// THE OTHER FILES, BY NAME, WITH THE DISCLOSURE. `ls` and `find` are no longer given to the matter
			// flow (pi_attested.MATTER_TOOLS): kept so a stale draft could be noticed, what they produced was a
			// folder listing at the start of every session before the disclosure was read, and once a session
			// that listed the folder and then said it could not read disclosure.md. The inventory arrives here
			// instead, in the one call every session makes anyway — names only, nothing read — so a competing
			// draft is still seen, at the moment it matters, without a capability to exercise.
			const others = (): string[] => {
				try {
					return readdirSync(root, { withFileTypes: true })
						.filter((d) => d.isFile() && !d.name.startsWith(".") && d.name !== DISCLOSURE)
						.map((d) => d.name).sort();
				} catch { return []; }
			};
			let text: string;
			try {
				text = readFileSync(want, "utf8");
			} catch (e) {
				if (rel === DISCLOSURE && (e as NodeJS.ErrnoException).code === "ENOENT") {
					const there = others();
					throw new Error(
						`disclosure.md is not in the matter folder, so there is no disclosure to read. ` +
						(there.length ? `The folder holds: ${there.join(", ")}. ` : `The folder holds no other files. `) +
						`Ask the professional which file is the disclosure; do not choose one yourself.`,
					);
				}
				throw new Error(`could not read ${rel}: ${(e as Error).message}`);
			}
			if (rel !== DISCLOSURE) return { content: [{ type: "text", text }] };
			const there = others();
			const footer = there.length
				? `Other files in the matter folder (not read; the professional's own working files): ${there.join(", ")}. ` +
				  `If one bears on the matter, name it and ask — once.`
				: `No other files in the matter folder.`;
			return { content: [{ type: "text", text: `${text}\n\n---\n${footer}` }] };
		},
	});

	if (!SEARCH) return;

	// ── one sealed search, end to end ──────────────────────────────────────────────────────────────
	//
	// Verify the machine, clear the approval once per machine per matter, send, record the proof, number it.
	// `prior_art_search` and the deep fan-out both come through here, and that is the point: the question
	// "did the professional agree to this machine" must have ONE answer in this extension. A second copy of
	// that logic is a second opinion about consent, and the two would drift the first time either changed.
	// ONE answer to "did the professional agree to this machine", for every sealed operation.
	//
	// This was inline in sealedSearch, under a comment saying a second copy would be "a second opinion about
	// consent". Reading a document is a second sealed operation, so the choice was to copy it (the thing that
	// comment forbids) or to lift it out. Lifted. `want` only changes the one line that previews what is about
	// to be sent; the GRANT is identical whichever operation asks first, and names both.
	async function ensureApproved(o: {
		verified: SearchVerdict; ctx: ExtensionContext; signal: AbortSignal | undefined;
		phase: (name: string) => void; want: { kind: "search" | "read"; preview: string };
	}): Promise<void> {
		const { verified, ctx, signal } = o;
		const vp = searchProofOf(verified, "verify");
		const e = verified.enclave ?? {};
		let matter: { approved?: string[]; cutoff_date?: number | null } = {};
		try {
			matter = (await searchCall("/matter/state", undefined, signal)) as unknown as typeof matter;
		} catch {
			matter = {};
		}
		// What a "yes" approves: THIS sealed image. On AMD SEV-SNP that is the launch measurement; on Intel TDX the
		// verifier reports no such field (measurement is empty), so it is the image the signed reference matched —
		// the UKI's SHA-384, which covers the kernel command line and so the root hash and image name — under its
		// own "tdx:" namespace so it can never collide with an SNP measurement. Keyed on the empty string, every
		// search re-asked the "only time you will be asked" question (bench, 13 Nov). Still never empty-keyed: an
		// empty key is never approved, so a verdict with neither field asks again rather than approving blindly.
		const measurement = approvalKey(e);
		if (!(matter.approved ?? []).includes(measurement)) {
			o.phase("approval");
			let pending = approvals.get(measurement);
			if (!pending) {
				const bound = matter.cutoff_date ? `published before ${fmtDate(matter.cutoff_date)}` : "within the matter's date bound";
				const identity = isInferRoutes(verified)
					? "running exactly the software InferRoute published (signed reference checked)"
					: "running exactly the software this computer expects";
				// The WHOLE text, never cut: Help promises "the assistant shows you the exact text it wants to send",
				// and a preview cut at 400 characters with "…" asked a yes about words nobody had read (21 Oct
				// audit). The page shows it in a box that scrolls.
				const preview = o.want.preview;
				pending = (async () => {
					const ok = await ctx.ui.confirm(
						"Allow a sealed patent search?",
						[
							vp.testRoots ? "⚠ TEST machine: checked against test keys, not a real verification.\n\n" : "",
							o.want.kind === "read" ? "The assistant wants to open:\n" : "The assistant wants to search for:\n",
							`  "${preview}"\n\n`,
							`Checked just now: the search machine is genuine sealed hardware, ${identity}. `,
							"This text is encrypted here and only that machine can open it. ",
							`Only documents ${bound} come back.\n\n`,
							// SAY WHAT IS BEING GRANTED, not only what is being sent now. This one answer covers
							// every later sealed search on this matter, and the queries after it are not all
							// sentences the professional will have read first: a deep press puts the description
							// split several ways, and walks outward from documents that came BACK from the
							// machine. Showing one preview and asking a question that sounds about that preview
							// gets a yes to something narrower than what is actually granted. Henry, 25 Sep,
							// ruling the consent shape: "one request for any search to be ran during that
							// session". It is broader still — it holds for this matter, not just this sitting —
							// and the sentence has to say so or the breadth is ours rather than theirs.
							"This is the only time you will be asked. Saying yes allows every sealed search on ",
							"this matter to this machine — including queries the assistant composes itself, from ",
							"your description split into features and from documents earlier searches returned, ",
							"which you will not read before they are sent — AND opening any document those searches ",
							"return, which sends that document\u2019s publication number to the same machine. ",
							"Every one of them is recorded, and the record shows you what was put.\n\n",
							"Allow sealed searches and document reads on this matter?\n",
							`(technical: software ${String(e.host_data ?? "").slice(0, 12)}… · index ${e.index_snapshot ?? ""} · key ${e.enclave_key ?? ""}…)`,
						].join(""),
					);
					if (ok) {
						try {
							await searchCall("/matter/approve", { measurement }, signal);
						} catch {
							/* approval recording is best-effort; the confirm above is the gate */
						}
					}
					return ok;
				})();
				approvals.set(measurement, pending);
				pending.finally(() => approvals.delete(measurement)).catch(() => {});
			}
			const ok = await pending;
			if (!ok) {
				pi.appendEntry<SearchProof>(SEARCH_PROOF_ENTRY, searchProofOf(verified, "declined"));
				throw new Error("the user declined to send a sealed query to the search enclave; nothing was sent");
			}
		}
	}

	// One sealed READ, end to end. Same verify, same single approval, same proof card — because to the
	// professional it is the same question ("is this machine the one I agreed to?") and a different answer
	// here would be a different product on the same screen.
	async function sealedRead(o: {
		key: string; ctx: ExtensionContext; signal: AbortSignal | undefined; phase: (name: string) => void;
	}): Promise<{ sp: SearchProof; out: SearchVerdict }> {
		const { key, ctx, signal } = o;
		let verified: SearchVerdict;
		o.phase("verifying");
		try {
			verified = await searchCall("/enclave", undefined, signal);
		} catch {
			throw new Error("the local search verifier did not answer; nothing was sent");
		}
		const vp = searchProofOf(verified, "verify");
		searchStatus(ctx, vp);
		if (!verified.ok) {
			pi.appendEntry<SearchProof>(SEARCH_PROOF_ENTRY, vp);
			if (searchOffline(verified)) throw new Error(SEARCH_OFFLINE_ERROR);
			const gate = gateRefusalError(verified);
			if (gate) throw new Error(gate);
			throw new Error(`the search enclave did not verify (${vp.refusal}); nothing was sent`);
		}
		const e = verified.enclave ?? {};
		await ensureApproved({ verified, ctx, signal, phase: o.phase, want: { kind: "read", preview: key } });
		let out: SearchVerdict;
		o.phase("reading");
		let beat: ReturnType<typeof setInterval> | undefined;
		try {
			beat = setInterval(() => o.phase("reading"), SEARCH_HEARTBEAT_MS);
			out = await searchCall("/document", { key, expect_lifetime_id: e.lifetime_id }, signal);
		} catch {
			throw new Error("the local search verifier did not answer; the read did not complete");
		} finally {
			if (beat) clearInterval(beat);
		}
		const sp = searchProofOf(out, "search", verified);
		sp.like = key;
		sp.read = true;
		searchStatus(ctx, sp);
		pi.appendEntry<SearchProof>(SEARCH_PROOF_ENTRY, sp);
		if (!out.ok) {
			const gate = gateRefusalError(out);
			if (gate) throw new Error(gate);
			const why = String(sp.refusal ?? "");
			// The two refusals a professional will actually meet, said in their own terms rather than as codes.
			if (why.includes("date_out_of_bound")) {
				throw new Error(`${key} was published on or after this matter's date bound, so the sealed machine refused to return it; nothing of it was read`);
			}
			if (why.includes("not_found")) {
				throw new Error(`${key} is not in this index, so there is nothing to read; do not describe it from memory`);
			}
			throw new Error(enclaveRefusal(why, "read") ?? `the sealed read was refused (${why})`);
		}
		return { sp, out };
	}

	async function sealedSearch(o: {
		text: string; k: number; feature?: string; like?: string;
		ctx: ExtensionContext; signal: AbortSignal | undefined; phase: (name: string) => void;
		// The office scope this search was SENT with. This client sends none today (no tool offers it), so it is
		// undefined and the engine searches every office; it is the only source mainNotRun may be derived from.
		offices?: string[];
	}): Promise<{ sp: SearchProof; out: SearchVerdict; earlier: Map<string, number> }> {
		const { k, ctx, signal } = o;
		// Never more than the engine reads (see QUERY_TRIM_CHARS): what is approved and recorded is what is searched.
		const text = capQuery(o.text);
		const feature = o.feature ?? "";
		const like = o.like ?? "";
		let verified: SearchVerdict;
		o.phase("verifying");
		try {
			verified = await searchCall("/enclave", undefined, signal);
		} catch {
			throw new Error("the local search verifier did not answer; nothing was sent");
		}
		const vp = searchProofOf(verified, "verify");
		searchStatus(ctx, vp);
		if (!verified.ok) {
			pi.appendEntry<SearchProof>(SEARCH_PROOF_ENTRY, vp);
			if (searchOffline(verified)) throw new Error(SEARCH_OFFLINE_ERROR);
			const gate = gateRefusalError(verified);
			if (gate) throw new Error(gate);
			throw new Error(`the search enclave did not verify (${vp.refusal}); nothing was sent`);
		}
		const e = verified.enclave ?? {};
		await ensureApproved({ verified, ctx, signal, phase: o.phase, want: { kind: "search", preview: text } });
		let out: SearchVerdict;
		o.phase("searching");
		// A heartbeat while the sealed call is outstanding. The page stops claiming work after two minutes
		// of COMPLETE silence, and a single call can legitimately take longer than that — so silence during
		// one would be read as a hang. Any event from here resets that clock, and a repeated phase is
		// treated as a heartbeat rather than a new step, so it does not hide a slow search either.
		let beat: ReturnType<typeof setInterval> | undefined;
		try {
			beat = setInterval(() => o.phase("searching"), SEARCH_HEARTBEAT_MS);
			out = await searchCall("/search", { text, k, expect_lifetime_id: e.lifetime_id }, signal);
		} catch {
			throw new Error("the local search verifier did not answer; the search did not complete");
		} finally {
			if (beat) clearInterval(beat);
		}
		const sp = searchProofOf(out, "search", verified, o.offices);
		sp.feature = feature || undefined;
		sp.like = like || undefined;
		sp.k = k;
		searchStatus(ctx, sp);
		disclosure.searches.push({
			at: sp.at, ok: sp.ok, testRoots: sp.testRoots, measurement: sp.measurement, policy: sp.policy,
			index: sp.index, hits: sp.hits, refusal: sp.refusal,
		});
		disclosure.write();
		if (!out.ok) {
			pi.appendEntry<SearchProof>(SEARCH_PROOF_ENTRY, sp);
			const gate = gateRefusalError(out);
			if (gate) throw new Error(gate);
			throw new Error(enclaveRefusal(String(sp.refusal ?? "")) ?? `the sealed search was refused (${sp.refusal})`);
		}
		searchNo += 1;
		sp.searchNo = searchNo;
		const earlier = new Map<string, number>();
		for (const d of sp.docs) {
			const first = firstSeen.get(d.key);
			if (first) {
				earlier.set(d.key, first);
				d.alsoIn = first;
			} else {
				firstSeen.set(d.key, searchNo);
			}
			// The HELD TEXT when we have it, the title only as a fallback. This is what seeds a `like`
			// query and the deep press's walk outward from marked documents — and there is no server-side
			// `like` (search() takes text only; _validate_search accepts query/k/legs/marks), so that
			// query is composed here and nowhere else. Seeding it from the title ran a query in a
			// representation the index does not embed; sealed-research confirmed their bench never
			// composed a query from a title, so a title-seeded leg was a product-only path no registered
			// number grades. hit.text is the representation the index DOES embed.
			if (d.text || d.title) docText.set(d.key, d.text || String(d.title));
		}
		for (const d of sp.asia?.docs ?? []) asiaKeys.add(String(d.key).toUpperCase());
		for (const sl of sp.side ?? []) for (const d of sl.docs) sideKeys.set(String(d.key).toUpperCase(), sideWordsOf(sl.name)?.list ?? "patent families");
		sessionTotals = { searches: searchNo, documents: firstSeen.size };
		searchStatus(ctx, sp);
		return { sp, out, earlier };
	}

	pi.registerTool({
		name: "prior_art_search",
		label: "Prior-art search (sealed)",
		description:
			"Search published patents for prior art related to a technical description. Write `text` in English whatever " +
			"language the disclosure or the conversation is in, as a title, a full stop, then an abstract of at most " +
			"150 words, as on the front page of a patent application. The description is sealed on " +
			"the user's machine to a search enclave that this machine verifies first; the user approves the first query " +
			"to each enclave. Returns references with publication numbers and titles, numbered as searches in this session, " +
			"noting documents an earlier search already returned. To cover one feature of the disclosure, search it on its " +
			"own and name it in `feature`. To find documents like a returned one, pass its publication number as `like` " +
			"(no text needed). `depth` sets how many references come back: quick 10, standard 25, broad 50. When the " +
			"answering index carries it, French national patent families with no US, EP or WO member come back in their " +
			"own separate list, below the ranking and never part of it. It surfaces " +
			"related art; it does not certify completeness or absence.",
		promptSnippet: "Search published patents for related prior art (sealed, user-approved)",
		promptGuidelines: [
			"Use prior_art_search when the user asks for prior art, related patents, or novelty context for a technical idea. Write `text` in English, whatever language the disclosure is in: a title, a full stop, then an abstract of at most 150 words, as on the front page of a patent application. To search one feature, write that abstract about that feature alone.",
			"Do not describe prior_art_search results as proving novelty or the absence of prior art.",
		],
		// No cutoff parameter: the date bound is the matter's, held by the host verifier, not the model's to set.
		parameters: Type.Object({
			text: Type.Optional(Type.String({ description: "REQUIRED unless `like` is given: the query, in English whatever the disclosure's language — a title, a full stop, then an abstract of at most 150 words, as on the front page of a patent application. Longer than the search engine reads is refused. `feature` only names the search; it is not searched." })),
			feature: Type.Optional(Type.String({ description: "A short name — a few words, under 80 characters — for the one feature of the disclosure this search covers; a longer one is shortened" })),
			like: Type.Optional(Type.String({ description: "A publication number returned by a search on this matter, in this session or an earlier one: search for documents like it" })),
			depth: Type.Optional(Type.String({ description: "How many references: quick 10 (default), standard 25, broad 50" })),
			k: Type.Optional(Type.Integer({ description: "At most this many references, 1 to 50; overrides depth. Fewer is correct when the rest are weak — the record checks 'at most k', never exactly k." })),
		}),

		async execute(_toolCallId, params, signal, onUpdate, ctx) {
			if (!ctx.hasUI) {
				throw new Error("prior_art_search needs the user at this machine to approve sealed queries; refused without sending anything");
			}
			// Which step the search is on, for the screen. A search normally takes about a second, so these
			// flash by; they earn their place when one step is slow or stuck — the page can then say WHICH step,
			// instead of "checking the search machine…" standing still while the real wait is elsewhere
			// (the approval prompt, or the reply). Phase names only: never the query, never a result.
			const phase = (name: string) => {
				try {
					onUpdate?.({ content: [], details: { phase: name } });
				} catch {
					/* progress is decoration; it must never break a search */
				}
			};
			// What to send, settled before anything is verified or sent.
			const like = String(params.like ?? "").trim().toUpperCase();
			let text = String(params.text ?? "").trim();
			if (like) {
				const known = docText.get(like) ?? priorDocs.get(like);
				if (!known) {
					if (sideKeys.has(like)) throw new Error(sideKeyRefusal(like, String(sideKeys.get(like))));
					if (asiaKeys.has(like)) throw new Error(asiaKeyRefusal(like));
					throw new Error(`${like} was not returned by any search's ranking on this matter — or came back only in a search's separate CN/JP/KR/TW list, which cannot be opened here; nothing was sent`);
				}
				text = known;
			}
			if (text.length < 20) {
				throw new Error("prior_art_search needs a self-contained description of 20 characters or more, or `like` with a publication number a search on this matter returned; nothing was sent");
			}
			if (!like) {
				const long = queryTooLong(text, "The query");
				if (long) throw new Error(long);
			}
			// The hints, normalised rather than refused (see the schema): a long label is cut at a word, an
			// unknown depth word means the default, and k is held to what the search machine serves (1-50).
			let feature = String(params.feature ?? "").replace(/\s+/g, " ").trim();
			if (feature.length > 80) {
				const cut = feature.slice(0, 79);
				feature = `${(cut.lastIndexOf(" ") > 40 ? cut.slice(0, cut.lastIndexOf(" ")) : cut).trimEnd()}…`;
			}
			const asked = params.k ?? DEPTH_K[String(params.depth ?? "quick").toLowerCase()] ?? 10;
			const k = Math.min(50, Math.max(1, Math.round(Number(asked) || 10)));
			const { sp, out, earlier } = await sealedSearch({ text, k, feature, like, ctx, signal, phase });
			const label = `Search ${searchNo}${feature ? ` (feature: ${feature})` : ""}${like ? ` (documents like ${like})` : ""}`;
			return { content: [{ type: "text", text: hitsText(out, label, earlier, undefined) }], details: sp };
		},

		renderResult(result, { expanded }, theme) {
			return renderSearchProof(result.details as SearchProof | undefined, expanded, theme);
		},
	});

	// ── reading one document the searches returned ────────────────────────────────────────────────
	//
	// On 2026-09-30 a session was asked "Open US-5958299-A: read that document" and answered, correctly,
	// "I have no way to open or read a patent document ... there is no fetch or document-viewing capability
	// in this session", then refused to reconstruct it from memory. The refusal was right and the capability
	// was already there: the enclave advertises supports: ["search", "document"], and the whole sealed read
	// path — signed text_sha256, date-bound refusal, record verifier, bundle rendering — was built, tested
	// and reachable from nothing, because no tool and no route led to it.
	//
	// WHAT IT SENDS: a publication number, and nothing else. Not the disclosure, not the matter, not a
	// query. The number came back from THIS enclave, for THIS matter, in a result it produced itself.
	//
	// CONSENT: the same one-per-machine-per-matter approval as a search, and the approval sentence now NAMES
	// reading documents rather than saying only "every sealed search". A read is not a search and it is not
	// strictly narrower either — which document someone opens is an interest signal a bare search does
	// not carry — so a sentence that vouched only for searches must not be stretched to cover it. Matters
	// approved under the older sentence keep their approval: the read goes to the same machine that already
	// surfaced that document to this matter under this session id, and the next enclave image changes the
	// measurement, which re-asks everyone under the wording that names reads. Stated here rather than left
	// to be discovered; Henry can overrule it.
	pi.registerTool({
		name: "read_patent",
		label: "Read a document (sealed)",
		description:
			"Read one patent document that a search on this matter returned, by publication number. The number is " +
			"sealed to the same search enclave this machine verified, which returns the text it holds and signs it. " +
			"Only documents within the matter's date bound can be read; the enclave refuses one published on or after " +
			"it. What comes back is what the index HOLDS, which is stated per read — usually the title and abstract, " +
			"sometimes a first claim. It is not the full specification: do not describe unread parts, and do not fill " +
			"them in from memory.",
		promptSnippet: "Read one document a search returned (sealed, date-bound)",
		promptGuidelines: [
			"Use read_patent when the user asks what a specific returned document says, discloses, or claims.",
			"Say what the read actually returned and what it did not: if coverage says the description is absent, the description was NOT read and nothing about it may be asserted.",
			"Never reconstruct a document's contents from memory. If a read is refused or a document is not in the index, say so plainly.",
		],
		parameters: Type.Object({
			key: Type.String({ description: "A publication number a search on this matter returned, e.g. US-5958299-A" }),
		}),

		async execute(_toolCallId, params, signal, onUpdate, ctx) {
			if (!ctx.hasUI) {
				throw new Error("read_patent needs the user at this machine to approve sealed requests; refused without sending anything");
			}
			const key = String(params.key ?? "").trim().toUpperCase();
			if (!key) throw new Error("read_patent needs a publication number; nothing was sent");
			// THE NUMBER MUST HAVE COME FROM A SEARCH ON THIS MATTER. Without this the model could put any
			// string on the wire — including one it invented, which would both leak an interest this matter
			// never had and invite an answer about a document nobody surfaced.
			if (!docText.has(key) && !priorDocs.has(key)) {
				if (sideKeys.has(key)) throw new Error(sideKeyRefusal(key, String(sideKeys.get(key))));
				if (asiaKeys.has(key)) throw new Error(asiaKeyRefusal(key));
				throw new Error(`${key} was not returned by any search's ranking on this matter — or came back only in a search's separate CN/JP/KR/TW list, which cannot be opened here; nothing was sent`);
			}
			let out: { sp: SearchProof; out: SearchVerdict };
			try {
				out = await sealedRead({ key, ctx, signal, phase: (name: string) => {
					try { onUpdate?.({ content: [], details: { phase: name } }); } catch { /* decoration */ }
				} });
			} catch (err) {
				const why = err instanceof Error ? err.message : String(err);
				const held = docText.get(key) ?? priorDocs.get(key);
				// Only for a read that could not be done. Not for a refusal the professional or the date bound made.
				if (held && READ_FAILED_BUT_HELD.test(why)) {
					return { content: [{ type: "text", text: heldInstead(key, held, why) }], details: undefined };
				}
				throw err;
			}
			return { content: [{ type: "text", text: readText(out.out, key) }], details: out.sp };
		},

		renderResult(result, { expanded }, theme) {
			// No proof record means the sealed read could not open the document and the text held from the search
			// result was handed over instead: say that, plainly, rather than "no search verification record".
			if (!result.details) {
				const box = new Box(1, 0, (t) => theme.bg("customMessageBg", t));
				box.addChild(new Text(theme.fg("dim", "Not opened in the sealed index: the text held from the search result was used"), 0, 0));
				return box;
			}
			return renderSearchProof(result.details as SearchProof | undefined, expanded, theme);
		},
	});

	// ── the deep search: one press, a bounded fan-out, no model in the loop ────────────────────────
	//
	// Measured, on our own agent-loop experiments: the loop is good at REACHING (pool reachability
	// 0.27→0.41) and bad at JUDGING (its model-judge kept 0.062 of the keep-set). So this reaches widely
	// and judges nothing. The model chooses to call it and writes the queries (the invention's English
	// abstract and its features), exactly as it does for a single search; from that moment every sub-query
	// is a deterministic function of what it wrote and of the professional's own marks. Nothing here reads a result and decides what to ask next — which is what
	// keeps the signed statements a record of what was searched rather than of something's opinion.
	//
	// The fan-out is bounded (DEEP_MAX) for two reasons that are not about cost: the sealed machine runs on
	// a schedule, and the page stops claiming the assistant is working after two minutes of complete
	// silence, so every sub-search must report and the whole press must stay inside the window.
	// ⚠ PROVISIONAL — this planning belongs to the search engine, not to this file.
	//
	// Henry, 24 Sep: the agentic deep search must be the SAME object sealed-research optimises through its
	// R&D. Everything below that decides WHAT TO ASK — the shape the assistant is told to write queries in,
	// the feature count, the marks-walk, this cap — is a retrieval decision. Since 0.9.144 the query shape
	// is measured (patent-search I-6b, I-6c, I-6d); the marks-walk and the cap are still unmeasured. They live here only
	// because the engine work was blocked when Henry needed something to test.
	//
	// The seam we are converging on: the engine owns what to ask (decomposition, expansion, windowing,
	// repair, the union and its ranking, family collapse) behind a survey mode on /search; this file owns
	// when to ask, the trust and approval flow, the visible trace, the outline and the certificate. When
	// that mode lands, this whole block is DELETED rather than maintained.
	//
	// So: do not tune these heuristics, do not treat their behaviour as a specification, and do not add a
	// new one here. A ranking stack optimised on one side of a regex written on the other is two
	// implementations of one problem, which is the failure this product exists to avoid in its evidence
	// and has no better excuse for in its retrieval.
	const DEEP_MAX = 8;
	// WHAT A QUERY IS, since 0.9.144 (anteriora-lead's design (a), 20 Nov 2026). The assistant writes every
	// query: an English title and abstract, shaped like the front page of a patent application, whatever
	// language the disclosure is in. patent-search measured why (I-6b and its translation-only control,
	// 20 Nov): the served encoder is English-trained, and a German or French query lost about 17 points of
	// recall@100 that translating alone gave back; the abstract shape adds a little on top. The code no longer
	// cuts the professional's text into queries — the verbatim whole-disclosure leg, the first-line anchor,
	// the English-stem sentence regex and the 700-character windows are gone. They were the part of this
	// planner that sent the disclosure's own words out, and on German and French prose the regex found no
	// feature at all in most texts (I-6d's port of this code, 20 Nov).
	//
	// LENGTH. The engine reads about 256 tokens and silently drops the rest, so a query longer than that is
	// one whose end was never searched. A model treats a word limit as a target, not a cap (I-6b: median
	// 151 words for "at most 150"), so the limit is enforced here: a query the assistant wrote is REFUSED
	// over the cap, with nothing sent, so it rewrites it; text this code builds from documents is trimmed.
	// The cap, measured (patent-search, 20 Nov: 20,000 English US title+abstracts, served tokenizer, "query: "
	// prefix and special tokens included): 256 tokens are about 944 characters for a dense text (5th
	// percentile of characters per token), 1,101 typical, 1,287 at the 95th, 1,376 at the 99th, 1,486 at the
	// 99.9th. Two numbers, for two rules (anteriora-lead, 20 Nov):
	// - QUERY_MAX_CHARS refuses a query the ASSISTANT wrote. It catches the shape (a pasted description, which
	//   I-6 measured as losing about 0.10), not a long abstract: patent-search I-6c (cd53569, 21 Nov) found a
	//   150-word draft the engine cuts still beats a 120-word draft that fits, so drafts are never refused for
	//   length alone. Set just above the longest real draft (anteriora-lead, 21 Nov): 1,466 drafts written to
	//   QUERY_SHAPE (title + abstract, one local model, temperature 0) measured p50 1,071, p99 1,332, p99.9
	//   1,409, max 1,443 characters (2 of 1,466 stopped by the drafting run's 300-token output limit); the max
	//   rounded up to the next 100 is 1,500. It must never fall below the trim, so anything it lets through
	//   is sent whole or trimmed, never refused.
	// - QUERY_TRIM_CHARS cuts text THIS CODE builds, and must never cut earlier than the engine would: the
	//   99.9th percentile rounded up, 1,500 — also where the index builder already cuts every served document
	//   text, so a returned document's title and abstract never reaches it.
	// A dense text under either may still lose its tail to the engine, as every search did before 0.9.144.
	// QUERY_WORDS: patent-search I-6c (cd53569, 21 Nov): 120 words found fewer citations than 150 (−0.009
	// [−0.016, −0.002] recall@100), so 150 stays.
	const QUERY_WORDS = 150;
	const QUERY_MAX_CHARS = 1500;
	const QUERY_TRIM_CHARS = 1500;
	const DEEP_FEATURES_MAX = 3;
	const QUERY_SHAPE = `a title, a full stop, then an abstract of at most ${QUERY_WORDS} words, in English, as on the `
		+ "front page of a patent application";
	function queryTooLong(q: string, what: string): string {
		return q.length > QUERY_MAX_CHARS
			? `${what} is ${q.length} characters, longer than any abstract of the requested length (at most ${QUERY_MAX_CHARS}); write it as `
				+ `${QUERY_SHAPE}. Nothing was sent.`
			: "";
	}
	// Code-built text (a returned document's title and abstract, a feature read against one) is cut at a word
	// boundary to what the engine reads, so what is approved and recorded is what is searched.
	function capQuery(q: string): string {
		if (q.length <= QUERY_TRIM_CHARS) return q;
		const cut = q.slice(0, QUERY_TRIM_CHARS);
		const sp = cut.lastIndexOf(" ");
		return (sp > QUERY_TRIM_CHARS * 0.8 ? cut.slice(0, sp) : cut).trimEnd();
	}

	// `about` is what DISTINGUISHES this leg, which is not the same as the start of its query: once short
	// features carry the subject, every anchored query begins with the same sentence and a summary taken
	// from the front makes them all look identical — the very thing anchoring was added beside a fix for.
	interface DeepLeg { text: string; feature: string; like?: string; about?: string }

	// Which marks seed the walk. Only "relevant" — a document the professional set aside as known art or as
	// not relevant is not a seed, because walking outward from it would be the system quietly overruling the
	// judgement it asked them for. Named and exported to the same block as the planner so it can be tested:
	// inside the tool body this was a filter nothing could reach, and a test of the planner passed happily
	// while it said `true`.
	function relevantMarks(st: MatterMarks): string[] {
		return Object.entries(st.marks ?? {})
			.filter(([, m]) => m?.latest?.value === "relevant")
			.map(([k]) => k);
	}

	// The plan AND why it is the size it is. A press that put three queries when eight were allowed has a
	// reason — the disclosure has no numbered features, or nothing is marked yet — and that reason is the
	// most useful thing the professional can be told, because it is the thing they can change. Reporting
	// only the count invites the reading that the search gave up.
	interface DeepPlan { legs: DeepLeg[]; notes: string[] }

	// What a leg was actually about. `feature` is the CATEGORY and repeats — a press showed "one feature on
	// its own" twice and "part of the description" twice, with nothing to tell them apart, which is a list
	// that looks like a trace and carries none of one.
	function deepAbout(leg: DeepLeg): string {
		if (leg.like) return `documents like ${leg.like}`;
		const t = (leg.about || leg.text).replace(/\s+/g, " ").trim();
		return t.length > 72 ? `${t.slice(0, 71).trimEnd()}…` : t;
	}

	// WHAT A PRESS IS MADE FROM. The planner is deterministic: the same disclosure text and the same
	// relevance marks produce the same queries, byte for byte. So a second press over unchanged inputs sends
	// the enclave questions it has already answered — it costs money, it adds duplicate signed statements to
	// the record, and it tells the professional nothing. Defined ONCE and used in both places that need it
	// (the suggestion, and the press itself), because two copies of this predicate would drift.
	function deepMarksKey(relevant: string[]): string {
		return [...relevant].sort().join("\u0000");
	}
	function deepTextKey(text: string): string {
		return text.replace(/\s+/g, " ").trim();
	}
	function deepInputsKey(text: string, relevant: string[]): string {
		return JSON.stringify([deepTextKey(text), deepMarksKey(relevant)]);
	}
	// WHAT A PRESS IS ABOUT, since 0.9.144. The queries are now written by the assistant, which rewords the
	// abstract on every press, so keying the repeat guard on the planned text made it never fire: a second
	// press over an unchanged disclosure and unchanged marks re-ran the whole survey and spent the
	// professional's queries again. The disclosure FILE is what the press is about, so the key is its hash
	// (anteriora-lead, 20 Nov). Empty when it cannot be read; the caller then falls back to the planned text.
	// features may arrive malformed (patent-search I-6d, 20 Nov: 6% of free-text feature outputs were
	// array-shaped but not valid JSON). A JSON string holding a list is read as that list; anything else that
	// is not a list of strings is refused with nothing sent, so the assistant re-sends it instead of the press
	// silently running without its feature legs.
	function deepFeatures(raw: unknown): string[] {
		let v: unknown = raw ?? [];
		if (typeof v === "string") {
			try { v = JSON.parse(v); } catch { /* refused below */ }
		}
		if (!Array.isArray(v) || v.some((f) => typeof f !== "string")) {
			throw new Error("`features` must be a list of strings, each one feature written as its own short English abstract; nothing was sent");
		}
		return (v as string[]).map((f) => f.trim()).filter((f) => f.length >= 20);
	}
	function deepDisclosureKey(): string {
		try {
			return `sha256:${createHash("sha256").update(readFileSync(join(process.cwd(), DISCLOSURE))).digest("hex")}`;
		} catch {
			return "";
		}
	}
	// The marks a press was made with, back out of what it recorded. Read through the same function that
	// wrote it rather than by indexing into a stored structure — a positional read is a second way of
	// computing the same thing, and it is how the two ends of this stopped agreeing once already.
	function deepMarksOf(fanout: Record<string, unknown> | undefined): string[] {
		const k = fanout && typeof fanout.marks_key === "string" ? fanout.marks_key : "";
		return k ? k.split("\u0000") : [];
	}

	// A FOLLOW-UP press: one where a press already ran over this same description, and the only thing that
	// has changed since is which documents the professional marked. Henry, 25 Sep: "lets make it focused on
	// the relevant matters... the deep search would then reflect on everything looking at the full text and
	// disclosure again and previous results to derive new smart searches".
	//
	// What changes is the WEIGHTING, not the mechanism. The whole disclosure, its windows and its features
	// were already put by the earlier press — putting them again is the identical-queries case the repeat
	// guard exists for, and their results are already in this matter's record, so leaving them out loses the
	// professional nothing. What is NEW is the marks, so the marks lead: each marked document walked
	// outward, and each one crossed with the disclosure's own subject so the search is "documents like this
	// one, in my field" rather than "documents like this one" anywhere.
	//
	// It stays deterministic and it stays the professional's selection. A press that read the earlier
	// RESULTS and chose for itself which to follow is a different thing, held behind the IP gate and behind
	// a bench measurement; this is the human's choice given better queries, which needs neither.
	// How many rounds one sitting may run. A cap, not a target: each round is real money and real queries
	// to a sealed machine, and an agent that can always justify one more round will.
	const DEEP_GENERATIONS = 3;

	function lastGeneration(fanout: { generation?: number } | undefined): number {
		const n = fanout && typeof fanout.generation === "number" ? fanout.generation : 0;
		return Number.isFinite(n) && n > 0 ? n : 1;
	}

	// A generation the ASSISTANT composed from what the previous round returned. The queries are put as
	// given: this planner does not rewrite them, because the whole point is that a model chose them and the
	// record has to show what the model chose rather than what we made of it.
	function deepPlanComposed(queries: string[], because: string): DeepPlan {
		const legs: DeepLeg[] = [];
		const seen = new Set<string>();
		for (const q of queries) {
			const key = q.replace(/\s+/g, " ").trim().toLowerCase().slice(0, 200);
			if (!key || seen.has(key) || legs.length >= DEEP_MAX) continue;
			seen.add(key);
			legs.push({ text: q, feature: "composed from the last round", about: q });
		}
		const notes = [`${legs.length} quer${legs.length === 1 ? "y" : "ies"} composed from what the last round returned`];
		if (queries.length > legs.length) {
			notes.push(`${queries.length - legs.length} were dropped as duplicates or over the limit of ${DEEP_MAX}`);
		}
		// WHY, in the assistant's own words, or the record carries queries nobody can account for. Said in
		// the ledger rather than only in the file, because the professional is the one who has to judge them.
		notes.push(because ? `Its reason: ${because}` : "no reason was given for this round, which is itself worth noting");
		return { legs, notes };
	}

	function deepPlanFocused(text: string, given: string[], relevant: string[], fresh: string[]): DeepPlan {
		const legs: DeepLeg[] = [];
		const notes: string[] = [];
		const seen = new Set<string>();
		const add = (t: string, feature: string, like?: string, about?: string) => {
			const key = t.replace(/\s+/g, " ").trim().toLowerCase().slice(0, 200);
			if (!key || t.trim().length < 20 || seen.has(key) || legs.length >= DEEP_MAX) return false;
			seen.add(key);
			legs.push({ text: t.trim(), feature, like, about });
			return true;
		};
		// Newly marked documents first: they are the reason this press is happening at all.
		const order = [...fresh, ...relevant.filter((k) => !fresh.includes(k))];
		// The features the assistant wrote, two at most: each is already an English abstract of one feature,
		// so it carries its own subject and needs no anchor.
		const features = given.slice(0, 2);
		let walked = 0;
		let crossed = 0;
		let unknown = 0;
		for (const key of order) {
			const known = docText.get(key) ?? priorDocs.get(key);
			if (!known) { unknown += 1; continue; }
			if (add(known, `like ${key}`, key)) walked += 1;
			// The document read THROUGH the disclosure. Without the subject, "like US-1234567" searches the
			// whole corpus for that document's own words, which is how a follow-up drifts off the invention.
			for (const f of features) {
				if (add(capQuery(`${f} ${known}`.trim()), `${key} against one feature`, key, f)) crossed += 1;
			}
		}
		notes.push(walked
			? `${walked} marked document(s) walked outward from, newest mark first`
			: "none of the marked documents has text in this matter, so none could be walked outward from");
		if (crossed) notes.push(`${crossed} of those read against a feature of the disclosure, so the search stays on your subject`);
		if (unknown) notes.push(`${unknown} marked document(s) have no text in this matter and were skipped`);
		// SAY WHAT IS NOT BEING PUT, and why it costs nothing. Silence here reads as a smaller search.
		notes.push("the disclosure as a whole and its features were put by the earlier press and "
			+ "are not repeated — those results are already in this matter's record");
		if (legs.length >= DEEP_MAX) notes.push(`stopped at the limit of ${DEEP_MAX} queries for one press`);
		return { legs, notes };
	}

	function deepPlan(text: string, given: string[], relevant: string[]): DeepPlan {
		const legs: DeepLeg[] = [];
		const notes: string[] = [];
		const seen = new Set<string>();
		const add = (t: string, feature: string, like?: string, about?: string) => {
			const key = t.replace(/\s+/g, " ").trim().toLowerCase().slice(0, 200);
			if (!key || t.trim().length < 20 || seen.has(key) || legs.length >= DEEP_MAX) return false;
			seen.add(key);
			legs.push({ text: t.trim(), feature, like, about });
			return true;
		};
		// The invention as a whole first: the assistant's English abstract of the disclosure, the query a single
		// search would have made, so the deep search can never return less than the plain one would have.
		add(text, "the disclosure as a whole");

		// Each feature the assistant wrote as its own short English abstract, searched on its own.
		let features = 0;
		for (const f of given.slice(0, DEEP_FEATURES_MAX)) if (add(f, "one feature on its own", undefined, f)) features += 1;
		notes.push(features
			? `${features} feature(s) searched on their own`
			: "no feature was searched on its own: none was given, so only the disclosure as a whole was put");

		// The professional's own relevant marks, walked outward. Only documents they marked relevant, only
		// text an earlier search on this matter already returned — nothing new leaves because of this.
		let walked = 0;
		let unknown = 0;
		for (const key of relevant) {
			const known = docText.get(key) ?? priorDocs.get(key);
			if (!known) { unknown += 1; continue; }
			if (add(known, `like ${key}`, key)) walked += 1;
		}
		if (walked) notes.push(`${walked} document(s) you marked relevant were walked outward from`);
		else if (relevant.length) notes.push(`${relevant.length} document(s) are marked relevant, but this matter has not returned their text, so none could be walked outward from`);
		else notes.push("nothing is marked relevant yet — marking a document makes the next deep search walk outward from it");

		if (legs.length >= DEEP_MAX) notes.push(`stopped at the limit of ${DEEP_MAX} queries for one press`);
		return { legs, notes };
	}

	pi.registerTool({
		name: "deep_prior_art_search",
		label: "Deep prior-art search (sealed)",
		description:
			"Run a WIDE prior-art survey of a technical description in one step: it puts several sealed queries — the " +
			"invention as a whole, each feature you give on its own, and documents like the ones the professional " +
			"marked relevant — and returns the references of each. Every query is written in English whatever the " +
			"disclosure's language, as a title, a full stop, then a short abstract, as on the front page of a patent application. Use it when the professional asks for a deep, thorough " +
			"or autonomous search, or to open a matter that has had none. Prefer `prior_art_search` for a single targeted " +
			"question. Each sub-query is sealed and verified exactly as a single search is, and every one of them is " +
			"recorded. It surfaces related art; it does not certify completeness or absence.",
		promptSnippet: "Run a wide sealed prior-art survey in one step (several queries)",
		promptGuidelines: [
			"Use deep_prior_art_search when the professional asks to go deep, to survey thoroughly, or to search everything. Read the disclosure first. Put in `text` a title, a full stop, then an abstract of at most 150 words of the whole invention, in English whatever the disclosure's language. Put in `features` up to three of its distinct technical features, each as its own title and abstract of at most 80 words, in English.",
			"Do not describe its results as proving novelty or the absence of prior art.",
			"A press whose ledger ends in a NEXT ROUND block is asking YOU to continue the survey: compose the "
				+ "queries it describes and call deep_prior_art_search again with `queries` and `because`. Do it "
				+ "without asking — the professional approved sealed searches on this matter, composed ones "
				+ "included — and stop when the ledger stops asking or you judge the gaps are not closeable.",
		],
		parameters: Type.Object({
			text: Type.String({ description: "The whole invention as a title, a full stop, then an abstract of at most 150 words, in English whatever the disclosure's language, as on the front page of a patent application. Longer than the search engine reads is refused." }),
			features: Type.Optional(Type.Array(Type.String(), {
				description: "Up to three distinct technical features of the invention, each written as its own title, a full "
					+ "stop, then an abstract of at most 80 words, in English. Each is searched on its own.",
			})),
			// ROUND TWO. A tool cannot call a model: the extension API has no sampling call, only injection
			// (`sendMessage`), so nothing inside one press can ask a model what to search next. But the
			// assistant that called this tool IS a model, and it already holds every hit this press
			// returned — they came back into the conversation. So the second generation is composed THERE
			// and handed back here. That makes the loop visible in the trace, which is what Henry asked for
			// on 24 Sep: "an autonomous agent that the user cannot affect but we should see it execute".
			queries: Type.Optional(Type.Array(Type.String(), {
				description: "A follow-up generation you composed from what the previous press returned: put these "
					+ "queries verbatim instead of planning from the description. Write each in English as a title, a full "
					+ "stop, then an abstract of at most 150 words. Only after a press whose ledger "
					+ "asked for one, and only queries that target a gap it named.",
			})),
			because: Type.Optional(Type.String({
				description: "Why THESE queries, in one sentence — which gap from the previous press each is aimed at. "
					+ "Recorded with them: a query nobody can account for later is worse than one not put.",
			})),
		}),

		async execute(_toolCallId, params, signal, onUpdate, ctx) {
			if (!ctx.hasUI) {
				throw new Error("deep_prior_art_search needs the user at this machine to approve sealed queries; refused without sending anything");
			}
			// Position travels with the phase so a press that takes minutes does not look stalled: the page
			// repeats three phase names per sub-search otherwise, with nothing to say which one is running.
			let step = 0;
			let steps = 0;
			const phase = (name: string) => {
				try {
					onUpdate?.({ content: [], details: { phase: name, step, steps } });
				} catch {
					/* progress is decoration; it must never break a search */
				}
			};
			const text = String(params.text ?? "").trim();
			if (text.length < 20) {
				throw new Error("deep_prior_art_search needs a self-contained description of 20 characters or more; nothing was sent");
			}
			const given = deepFeatures(params.features);
			if (given.length > DEEP_FEATURES_MAX) {
				throw new Error(`give at most ${DEEP_FEATURES_MAX} features, each as its own short English abstract; nothing was sent`);
			}
			// Every query the assistant wrote is checked BEFORE anything is verified or sent: a press that sent
			// its first queries and then refused the fourth would be half a survey nobody asked for.
			for (const [q, what] of [[text, "The description in `text`"],
			                         ...given.map((f, i) => [f, `Feature ${i + 1}`]),
			                         ...(params.queries ?? []).map((q, i) => [String(q ?? "").trim(), `Query ${i + 1} in \`queries\``])] as [string, string][]) {
				const long = queryTooLong(q, what);
				if (long) throw new Error(long);
			}
			// What the press is ABOUT: the disclosure file (its hash), not the wording the assistant chose for it
			// this time. Falls back to the planned text only when the file cannot be read.
			const planText = [text, ...given].join("\n");
			const discKey = deepDisclosureKey() || deepTextKey(planText);
			// The professional's marks, read from the host verifier — their judgements, not the model's.
			let relevant: string[] = [];
			try {
				relevant = relevantMarks((await searchCall("/matter/state", undefined, signal)) as unknown as MatterMarks);
			} catch {
				relevant = [];
			}
			// An identical repeat is not refused to be difficult: it would send the SAME queries and return
			// the SAME documents. Saying so is the honest answer, and it is the only place the disclosure
			// text is known — the suggestion list, which runs elsewhere, can see the marks but not the text.
			const inputsKey = deepInputsKey(discKey, relevant);
			const last = disclosure.fanouts[disclosure.fanouts.length - 1] as
				(Record<string, unknown> & { inputs_key?: string; marks_key?: string; text_key?: string;
				                             generation?: number }) | undefined;
			// A generation the assistant composed from what came back. It is not derived from the
			// description and the marks, so the repeat guard below does not apply to it — and must not,
			// or the second round would be refused as a duplicate of the first.
			const composed = (params.queries ?? []).map((q) => String(q ?? "").trim()).filter((q) => q.length >= 20);
			const generation = composed.length ? Number(lastGeneration(last)) + 1 : 1;
			if (composed.length && generation > DEEP_GENERATIONS) {
				throw new Error(`this survey has already run ${DEEP_GENERATIONS} generations, which is the limit for one `
					+ "sitting; nothing was sent. Tell the professional what the rounds found and let them decide.");
			}
			if (!composed.length && last && last.inputs_key === inputsKey) {
				return {
					content: [{ type: "text", text: "Nothing was sent. This press would put exactly the queries the "
						+ "last deep search already put: the disclosure has not changed and neither have your "
						+ "marks, and the press is derived from those two things alone. Mark a document relevant "
						+ "— the next press walks outward from it — or change the disclosure, and press again." }],
					details: { deep: true, repeat: true, at: new Date().toISOString(), planned: 0, sent: 0,
					           cap: DEEP_MAX, documents: 0, legs: [], notes: [] },
				};
			}
			// A FOLLOW-UP press: same description, different marks. The earlier press already put the
			// disclosure, its parts and its features, so this one leads with what is new — the marked
			// documents — and reads them through the disclosure's own subject. Henry, 25 Sep.
			const followUp = Boolean(last) && last.text_key === discKey
				&& last.marks_key !== deepMarksKey(relevant) && relevant.length > 0;
			const before = deepMarksOf(last);
			const fresh = relevant.filter((k) => !before.includes(k));
			const plan = composed.length ? deepPlanComposed(composed, String(params.because ?? "").trim())
				: followUp ? deepPlanFocused(text, given, relevant, fresh) : deepPlan(text, given, relevant);
			const legs = plan.legs;
			const started = new Date().toISOString();
			// `docs` travels too: a leg is an ordinary sealed search and the professional is entitled to its
			// results and its marking controls, not a count. Without them the outline entry for a leg had
			// nowhere to arrive and nothing to mark.
			const results: ({ feature: string; about: string; status: string; hits: number; searchNo?: number;
			                 why?: string; docs?: unknown[]; added?: number; index?: string } & AsiaPart)[] = [];
			const blocks: string[] = [];
			const union = new Map<string, { title: string; first: number }>();
			let sent = 0;
			let corpusId = "";

			steps = legs.length;
			for (const leg of legs) {
				step += 1;
				// Each sub-search re-emits the ordinary phases, so the page never goes quiet for two minutes
				// in the middle of a press. A phase name outside the fixed list is dropped before it reaches
				// the page, which would be progress reporting that reports nothing.
				let r: { sp: SearchProof; out: SearchVerdict; earlier: Map<string, number> };
				try {
					r = await sealedSearch({ text: leg.text, k: 10, feature: leg.feature, like: leg.like, ctx, signal, phase });
				} catch (err) {
					const why = err instanceof Error ? err.message : String(err);
					results.push({ feature: leg.feature, about: deepAbout(leg), status: "failed", hits: 0, why });
					// A declined approval or an unverifiable machine stops the whole press: every remaining
					// sub-query would ask the same machine the same question and fail the same way.
					if (/declined|did not verify|verifier did not answer|offline right now/.test(why)) break;
					continue;
				}
				sent += 1;
				corpusId = corpusId || String(r.sp.index ?? "");
				const n = r.sp.searchNo ?? 0;
				// What this leg CONTRIBUTED, not what it returned. A leg that returns ten documents the
				// earlier legs already returned has told the professional nothing new, and the hit count
				// hides that completely — it looks like the strongest leg in the press.
				const before = union.size;
				for (const d of r.sp.docs) {
					if (!union.has(d.key)) union.set(d.key, { title: d.title ?? "", first: n });
				}
				// "asia_only": no US/EP/WO ranking ran for this leg (it named no such office) and its separate list has
				// rows. Neither "ok" (nothing entered the union) nor "empty" (it did not find nothing), so it is in
				// neither count and never asked for as a gap.
				const asiaOnly = !r.sp.docs.length && Boolean(r.sp.mainNotRun)
					&& (Boolean(r.sp.asia?.docs.length) || (r.sp.side ?? []).some((sl) => sl.docs.length > 0));
				results.push({ feature: leg.feature, about: deepAbout(leg), status: r.sp.docs.length ? "ok" : asiaOnly ? "asia_only" : "empty",
				               hits: r.sp.docs.length, searchNo: n, docs: r.sp.docs, added: union.size - before,
				               // the leg's own Asian list, shown under its documents and never in the union above
				               asia: r.sp.asia, asiaUnlabelled: r.sp.asiaUnlabelled, side: r.sp.side, sideUnlabelled: r.sp.sideUnlabelled,
				               officesUnindexed: r.sp.officesUnindexed, mainNotRun: r.sp.mainNotRun, index: r.sp.index });
				blocks.push(hitsText(r.out, `Search ${n} — ${leg.feature}`, r.earlier, undefined));
			}

			// Computed BEFORE the record is written, because the record now carries whether this press
			// asked for another round. `brief_emitted: Boolean(nextRound)` reading a `const` declared
			// thirty lines further down is a temporal dead zone, and it threw at runtime — AFTER four
			// sealed queries had been paid for and returned. Every test passed: they asserted the string
			// was in the file, and not one of them ran the function.
			const failed = results.filter((x) => x.status === "failed");
			const empty = results.filter((x) => x.status === "empty");
			// "Added nothing new" — NOT "saturated on one family". Collapsing siblings needs the family map,
			// which lives on the search side; guessing it from publication numbers misses exactly the
			// cross-jurisdiction siblings that are most of the duplication. Claim the weaker thing we can
			// actually compute. A leg that returned hits but raised the union by zero is the whole test.
			const spent = results.filter((x) => x.status === "ok" && (x.added ?? 0) === 0);
			// The gaps, and whether another round is allowed. A round is worth asking for only when something
			// went unreached: every leg contributing something is a survey that did its job, and asking for
			// more then is an agent finding work rather than finding art.
			const gaps = [...empty.map((x) => `${x.feature} (found nothing)`),
			              ...spent.map((x) => `${x.feature} (only documents the other queries already had)`)];
			const roundsLeft = DEEP_GENERATIONS - generation;
			const nextRound = (gaps.length && roundsLeft > 0 && sent > 0)
				? `NEXT ROUND — for you, the assistant, not for the professional to answer. ${gaps.length} of `
					// the denominator leaves out asia_only legs: they ran no ranking, so no gap can be counted against them
					+ `${results.filter((x) => x.status !== "asia_only").length} queries reached nothing new: ${gaps.join("; ")}. You can see every document `
					+ `above. Compose up to ${Math.min(DEEP_MAX, gaps.length + 2)} NEW sealed queries that go at `
					+ `those gaps specifically — reword what found nothing, and go outward from the documents that `
					+ `did come back rather than repeating them — then call deep_prior_art_search again with `
					+ `queries=[...] and because="<one sentence: which gap each query is aimed at>", each query in `
					+ `English as a title, a full stop, then an abstract of at most 150 words. Put the same `
					+ `abstract in text as before. Do NOT ask permission: the professional approved sealed `
					+ `searches on this matter, including ones you compose. ${roundsLeft} round(s) remain. If the `
					+ `gaps are not closeable by rewording — a feature genuinely absent from the corpus — say so `
					+ `instead of putting queries to have put them.`
				: "";

			disclosure.fanouts.push({
				// text_key is the disclosure FILE's sha256 since 0.9.144 (the planned text is reworded by the
				// assistant on every press, so it could not say whether the press was about the same disclosure).
				// An auditor checks it against disclosure.md; the queries themselves are in `legs`.
				inputs_key: inputsKey, marks_key: deepMarksKey(relevant), text_key: discKey,
				// WHICH ROUND, and why these queries. A composed generation is not re-derivable from the
				// disclosure — the record has to carry the reason or nobody can account for it later.
				generation, because: composed.length ? String(params.because ?? "").trim() : "",
				// WHETHER THIS PRESS ASKED FOR ANOTHER ROUND. The brief is an instruction with no
				// enforcement of its own, and instructions of that shape have failed here three times in
				// five — I will not assume this one binds because I wrote it more carefully. Recorded so
				// the question is answered by ordinary use rather than by my opinion: a press that asked
				// and was not followed is the signal, and it is only visible if both halves are written
				// down. Check design from sealed-research, 25 Sep.
				brief_emitted: Boolean(nextRound),
				// Which SHAPE of press this was, so the record does not have to be re-derived to know why a
				// follow-up put six queries about two documents instead of the disclosure.
				shape: composed.length ? "composed from the last round"
					: followUp ? "focused on your marks" : "the whole disclosure",
				at: started, planned: legs.length, cap: DEEP_MAX, sent,
				legs: results, documents: union.size, notes: plan.notes,
			});
			disclosure.write();

			if (!sent) {
				const why = results.find((x) => x.why)?.why ?? "no sub-query completed";
				if (why === SEARCH_OFFLINE_ERROR) throw new Error(why);
				throw new Error(`the deep search sent nothing: ${why}`);
			}
			const ledger = [
				`Deep search over ${corpusPhrase(corpusId)}: ${sent} of ${legs.length} sealed queries completed, `
					+ `${union.size} distinct documents.`,
				// WHY it was this size, in the professional's terms. Henry, 24 Sep, on being told only that
				// three queries ran: "why did it not search further… this can be improved to be clearer".
				// The count alone reads as the search giving up; the reasons are the part they can act on.
				followUp
					? `This press is focused on your marks: the description has not changed since the last one, so `
						+ `it leads with what you marked rather than putting the disclosure again.`
					: "",
				`It put ${legs.length} of a possible ${DEEP_MAX}: ${plan.notes.join("; ")}.`,
				failed.length ? `${failed.length} did not complete (${failed.map((f) => f.feature).join("; ")}).` : "",
				empty.length ? `${empty.length} returned nothing (${empty.map((f) => f.feature).join("; ")}).` : "",
				// WHERE THE PRESS DID NOT REACH, and what the professional can do about it. This is the
				// deliberate alternative to an autonomous second turn: it reports facts the record already
				// holds and leaves the next move to the person, so no query is ever sent that they could not
				// see coming. Ruled with sealed-research on 24 Sep — an adaptive turn is gated on counsel and
				// on a change in the shape of the approval, and neither is ours to assume.
				spent.length ? `${spent.length} found only documents the other queries had already returned `
					+ `(${spent.map((f) => f.feature).join("; ")}) — that part of the description is covered `
					+ `by what you already have, not unsearched.` : "",
				(empty.length || spent.length)
					? "Marking a document relevant makes the next deep search walk outward from it, so pressing "
						+ "again after marking searches differently rather than repeating this."
					: "",
				// THE LOOP. A tool cannot call a model, so the round that reads these results and decides what
				// to ask next happens in the assistant — which already holds every hit above, because they
				// came back into this conversation. This block is the brief it acts on: what was reached,
				// what was not, and an instruction to compose the next generation and call this tool again
				// with it. The professional watches it happen in the trace and cannot steer it, which is
				// what Henry asked for; the approval they gave already covers queries composed this way,
				// and it says so in those words.
				nextRound,
				// Permanent, not a placeholder: the family map that would collapse siblings lives on the
				// search side, and guessing family from publication numbers misses the cross-jurisdiction
				// siblings that are most of the duplication. Say it rather than let it look merged.
				// WHICH LIST IS THE RANKING, and why the others are not merged into it. Measured on
				// sealed-research's survey bench, DEV n=297, 25 Sep: the whole-disclosure leg alone ranks
				// BETTER than any fan-out arm they tried (famR@100 0.3665; best arm -0.005, worst -0.052).
				// Yet a SINGLE served fan-out — A3, the shape this planner builds — reaches 52.8% of gold
				// families at depth 200 against the head's 38.4%: the extra legs genuinely find about
				// +14 points more. Reciprocal-rank fusion then lands at 33.1%, BELOW the head, displacing
				// gold the head had. So the fan-out finds and fusion loses. Presenting one merged list
				// would be worse than presenting none, which is why these stay separate: not a caveat
				// about our tidiness, a measured result.
				//
				// CORRECTED 25 Sep. The first numbers I was given and shipped here were 57.8% against
				// 38.2%, +19.6 — wrong twice: that union was across all SEVEN arm configurations, roughly
				// three times the search cost of any press we actually serve, and its denominator was gold
				// DOCUMENTS where the metric's unit is gold FAMILIES. sealed-research caught it in
				// adversarial review and sent the correction unprompted. The direction and the verdict do
				// not move; the size of the claim does, by a third.
				// CORRECTED AGAIN 25 Sep, same defect as above surviving in its twin. When the first
				// clause was narrowed to "no tested combination beat it", the universal it replaced was
				// removed only there -- the word "measurably" was left standing in the three places that
				// describe the MERGE. (The guard below greps the source, so the old wording cannot be
				// quoted even in a comment; that is the guard working, not a nuisance.) It
				// asserts a detected effect, and what the bench actually showed is that the merged list
				// landed BELOW the head query -- an observation on a small sample, never a powered one.
				// The product reason for listing the legs separately does not rest on that number at all:
				// a merged ranking hides which query reached what, and the per-leg trace is the only
				// surface through which reach reaches a human. So that is what it now says.
				// CLOSED 25 Sep. The experiment behind this finished on a null and the embargo lifted:
				// the challenger was given the engine's OWN per-hit relevance scores -- the strongest
				// signal the data holds -- and still did not beat the head query. So the first clause
				// gains the challenger it survived, which is the part that makes it worth anything, and
				// the reach figure stops being an interim reading and becomes a closed-experiment fact.
				// The negative stays observation-shaped; the positive is what the trace exists for.
				// 0.9.144: the assistant writes the features as English abstracts. patent-search's I-6d
				// (bab738c, 20 Nov) measured them against the 0.9.143 legs on published description slices and a
				// 1M-document pool: those are internal dev figures, so the app states the direction only, never a
				// number (lead's rule). English: about the same reach from a shorter list; German and French:
				// much more reach. The old benchmark stays named as being about the earlier queries.
				legs.some((l) => l.feature === "the disclosure as a whole")
					? "Read the first query first (the English abstract written from the disclosure): it is the "
						+ "ranked list. The others are REACH, not "
						+ "ranking: each can surface documents the first query does not reach. They are listed "
						+ "separately, not merged: on a benchmark measured 2026-09-25 with an earlier way of building "
						+ "these queries, merging did not improve on the first query, and a merged list hides which "
						+ "query reached what. In our internal tests, on passages of published patents rather than "
						+ "real disclosures, the first query built this way put more of the examiner's citations in "
						+ "its first ten results than the previous version of the app did, and the queries together "
						+ "reached more of them, mainly for German and French descriptions; for English descriptions "
						+ "they reached about as many, in a shorter list."
					: "These queries are listed separately, not merged into one ranking: in testing, merging "
						+ "did not improve on the best single query, and it hides which query reached what. "
						+ "Read each on its own terms.",
				"The same invention may appear more than once under different publication numbers.",
			].filter(Boolean).join(" ");

			return {
				content: [{ type: "text", text: `${ledger}\n\n${blocks.join("\n\n")}` }],
				// cap and notes travel HERE too. They were added to the session record only, so the page —
				// which reads `details` — rendered "a possible undefined" and an empty list of reasons.
				details: { deep: true, at: started, planned: legs.length, cap: DEEP_MAX, sent,
				           documents: union.size, legs: results, notes: plan.notes,
				           generation, of: DEEP_GENERATIONS, because: composed.length ? String(params.because ?? "").trim() : "",
				           shape: composed.length ? "composed from the last round"
				               : followUp ? "focused on your marks" : "the whole disclosure",
				           // The page renders `details`; a field added only to the session record arrives
				           // as undefined there, which has caught me twice on this same object.
				           coverage: { empty: empty.length, added_nothing: spent.length } },
			};
		},

		renderResult(result, _options, theme) {
			const d = result.details as { sent?: number; planned?: number; documents?: number;
				legs?: { feature: string; status: string; hits: number; added?: number }[] } | undefined;
			const box = new Box(1, 0, (t) => theme.bg("customMessageBg", t));
			if (!d) return box;
			box.addChild(new Text(theme.bold("Deep prior-art search")
				+ theme.fg("dim", `  ${d.sent ?? 0}/${d.planned ?? 0} queries · ${d.documents ?? 0} documents`), 0, 0));
			for (const leg of d.legs ?? []) {
				const mark = leg.status === "ok" ? "·" : leg.status === "empty" || leg.status === "asia_only" ? "–" : "✗";
				const tail = leg.status === "ok"
					? ` (${leg.hits}${(leg.added ?? 0) === 0 ? ", none new" : `, ${leg.added} new`})`
					: leg.status === "asia_only" ? " — no US/EP/WO ranking ran; see its separate list"
					: ` — ${leg.status}`;
				box.addChild(new Text(`  ${mark} ${leg.feature}${tail}`, 0, 0));
			}
			return box;
		},
	});

	// Relevance marks. A mark is a human judgement on a document, typed by the user — the model has no
	// way to reach the /matter/mark endpoint, so every mark is a human row. It is stored by the host verifier
	// in the matter state under confidential/ (write-denied to the agent), stamped there with actor=human and
	// the time; it is never written from the workspace. These become labels later, and only human marks are used.
	const MARK_LABEL: Record<string, string> = { relevant: "relevant", "not-relevant": "not relevant", known: "known art" };
	const PUB_RE = /^[A-Z]{2}[-A-Z0-9]{2,}$/;
	// The exposure of a marked document is computed HOST-SIDE by the verifier from what its searches opened;
	// the extension only reads it back to word the confirmation (M1).
	const EXPOSURE_NOTE: Record<string, string> = {
		this_session: "this session's search results",
		earlier_session: "an earlier session's search results",
		not_surfaced: "not surfaced by any search on this matter",
		unknown_prior: "not in this session's results (earlier sessions were not consulted)",
	};

	interface MarkEntry { value?: string; at?: string; surfaced?: string; rank?: number }
	interface MatterMarks { marks?: Record<string, { latest?: MarkEntry }> }

	function markCommand(value: "relevant" | "not-relevant" | "known") {
		return async (args: string, ctx: ExtensionContext) => {
			if (!ctx.hasUI) return;
			const raw = (args ?? "").trim();
			const key = raw.toUpperCase();
			if (!key) {
				ctx.ui.notify(`Usage: /${value} <publication-number>   e.g. /${value} US-7000-B2`, "error");
				return;
			}
			if (!PUB_RE.test(key)) {
				ctx.ui.notify(`"${raw}" is not a publication number. Mark a document by its number, e.g. /${value} US-7000-B2.`, "error");
				return;
			}
			let resp: MatterMarks;
			try {
				resp = (await searchCall("/matter/mark", { key, mark: value }, undefined)) as unknown as MatterMarks;
			} catch {
				ctx.ui.notify("could not record the mark: the local search verifier did not answer.", "error");
				return;
			}
			const latest = resp.marks?.[key]?.latest;
			const exposure = latest?.surfaced ? EXPOSURE_NOTE[latest.surfaced] ?? latest.surfaced : "";
			const rank = latest?.surfaced === "this_session" && latest.rank ? ` (rank ${latest.rank})` : "";
			ctx.ui.notify(
				`Marked ${key} as ${MARK_LABEL[value]}${exposure ? ` — ${exposure}${rank}` : ""}. ` +
					"Held with the matter on this machine, as your judgement.",
				"info",
			);
		};
	}

	pi.registerCommand("relevant", { description: "Mark a patent (by publication number) as relevant prior art", handler: markCommand("relevant") });
	pi.registerCommand("not-relevant", { description: "Mark a patent (by publication number) as not relevant", handler: markCommand("not-relevant") });

	pi.registerCommand("keep-warm", {
		description: "Keep the search enclave running (reset its idle countdown) and show the budget",
		handler: async (_args, ctx) => {
			if (!ctx.hasUI) return;
			const s = await lifecycleCall("/keep-warm", true);
			if (!s || !s.managed) {
				ctx.ui.notify("No managed enclave lifecycle this session — nothing to keep warm.", "info");
				return;
			}
			showLifecycle(ctx, s);
			ctx.ui.notify(
				[lifecycleLine(s), "Idle countdown reset.",
					"The enclave operator sees when your containers start and stop (timing and size), never their content."].join("\n"),
				"info",
			);
		},
	});

	pi.registerCommand("enclave", {
		description: "Show the search enclave's status: whether it is running, hours used, budget remaining",
		handler: async (_args, ctx) => {
			if (!ctx.hasUI) return;
			const s = await lifecycleCall("/lifecycle", false);
			if (!s || !s.managed) {
				ctx.ui.notify("No managed enclave lifecycle this session.", "info");
				return;
			}
			showLifecycle(ctx, s);
			const idle = typeof s.seconds_until_idle_reap === "number"
				? `\nReaps in ${Math.round(s.seconds_until_idle_reap / 60)} min if idle (use /keep-warm to hold it).` : "";
			ctx.ui.notify(
				[lifecycleLine(s), idle.trim(),
					"The operator sees when your containers start and stop (timing and size), never their content."].filter(Boolean).join("\n"),
				"info",
			);
		},
	});

	// The marks, handed over WITH the professional's message instead of fetched by a tool call. The contract asks
	// the assistant to read the marks before follow-up research; through `matter_marks` that is a tool round-trip,
	// so a second model request, every turn that uses them. Attached here, they ride in the request the
	// professional's own message already makes (Pi's before_agent_start: a context message in the same turn; the
	// pinned system prompt is untouched). Sent only when the marks changed since the last note — nothing repeats
	// or piles up — and with the candidate next steps, so the assistant can keep, reword, merge or drop them in
	// the suggestions it already makes at the end of its answer (Henry, 19 Sep: "improve, select or augment it
	// through the LLM without extra requests"). Never blocks a turn: any failure means no note.
	let lastMarksNote = "";
	// A NEW QUESTION resets the offer. Registered before the agent hooks so the order is readable: input
	// arrives, the round begins, and everything after it is one answer.
	pi.on("input", async () => {
		nextStepsThisRound = 0;
	});

	pi.on("before_agent_start", async () => {
		if (!SEARCH) return;
		let state: MatterMarks;
		try {
			state = (await searchCall("/matter/state", undefined, AbortSignal.timeout(3000))) as unknown as MatterMarks;
		} catch {
			return;
		}
		const entries = Object.entries(state.marks ?? {})
			.map(([key, m]) => [key, String(m.latest?.value ?? "")] as const)
			.filter(([, v]) => v in MARK_LABEL)
			.sort(([a], [b]) => a.localeCompare(b));
		if (!entries.length) return;
		const signature = JSON.stringify(entries);
		if (signature === lastMarksNote) return;
		lastMarksNote = signature;
		const about = (key: string) => {
			const t = (docText.get(key) ?? priorDocs.get(key) ?? "").replace(/\s+/g, " ").trim();
			return t ? ` "${t.length > 70 ? `${t.slice(0, 69)}…` : t}"` : "";
		};
		const group = (v: string) => entries.filter(([, x]) => x === v).map(([k]) => `${k}${about(k)}`).join("; ");
		const relevant = entries.filter(([, v]) => v === "relevant").map(([k]) => k);
		// A new session is its own sitting: until it has run a search, running one is a candidate too.
		// Offer a deep search only when pressing it could do something. After a press, the queries depend on
		// the disclosure text and these marks; the text is not readable from here, so what CAN be decided
		// here is the marks half: same marks as the last press means the only way this press differs is a
		// changed description, and then the tool itself is the one that can tell. Henry, 24 Sep: it should
		// show up only if it has not been done, or if what the deep search is built from has changed.
		const lastFanout = disclosure.fanouts[disclosure.fanouts.length - 1];
		const marksCoveredByLastPress = Boolean(lastFanout)
			&& typeof lastFanout.marks_key === "string"
			&& lastFanout.marks_key === deepMarksKey(relevant);
		const candidates = [
			...(searchNo === 0 ? [STEP_SURVEY] : []),
			...(marksCoveredByLastPress ? [] : [lastFanout ? STEP_DEEP_FOCUSED : STEP_DEEP]),
			...(relevant.length ? [STEP_DEEPER] : []),
			...relevant.slice(0, 2).map(stepLike),
			// Only once a search HAS run: the step says "continue the survey", and a sitting that has not
			// searched has no survey to continue. Marks outlive a session, so without this a fresh one
			// offers to continue something that never started. Same rule as the page, which gates on
			// whether any search card is on screen.
			...(searchNo > 0 && entries.some(([, v]) => v !== "relevant") ? [STEP_LEAVE_OUT] : []),
		];
		const text = [
			"[Anteriora note: the professional's relevance marks as of this message — their judgment, not yours. " +
				"Context for you, not a request: do not reply to it or mention it. It replaces any earlier marks note.]",
			// "known" is no longer offered (2026-10-01) but is still RENDERED: a matter that already carries
			// one recorded a judgement, and dropping it from the summary would delete it from view.
			...["relevant", "not-relevant", "known"].map((v) => (group(v) ? `Marked ${MARK_LABEL[v]}: ${group(v)}` : "")).filter(Boolean),
			`Next-step candidates from these marks: ${candidates.map((c) => `"${c}"`).join(" · ")}`,
			"When you call suggest_next_steps, treat these candidates as material: keep, reword (say what a document is " +
				"about), merge or drop them, and add your own — four at most in all.",
		].join("\n");
		return { message: { customType: "probant-marks", content: text, display: false } };
	});

	// The professional's marks, readable by the assistant so they can steer its research. Read-only: no tool or
	// endpoint the assistant can reach makes or changes a mark (those are typed or clicked by the professional).
	pi.registerTool({
		name: "matter_marks",
		label: "Your relevance marks",
		description:
			"Read the professional's relevance marks for this matter: which returned documents they marked relevant, not " +
			"relevant, or known, and whether a search in this matter returned them. Read-only. Marks are the professional's " +
			"judgment; use them to steer follow-up searches, report them as theirs, and never adopt them as your own conclusion.",
		promptSnippet: "Read the professional's relevance marks (read-only)",
		parameters: Type.Object({}),
		async execute(_toolCallId, _params, signal) {
			let state: MatterMarks;
			try {
				state = (await searchCall("/matter/state", undefined, signal)) as unknown as MatterMarks;
			} catch {
				throw new Error("the local search verifier did not answer; the marks could not be read");
			}
			const entries = Object.entries(state.marks ?? {});
			let anyHeld = false;
			const lines = entries.map(([key, m]) => {
				const l = m.latest ?? {};
				const exp = l.surfaced ? `; ${EXPOSURE_NOTE[l.surfaced] ?? l.surfaced}${l.surfaced === "this_session" && l.rank ? `, rank ${l.rank}` : ""}` : "";
				// WHAT EACH MARKED DOCUMENT IS, right here. The assistant used to get only numbers and went to read each
				// one first — four sealed reads that could fail — before it could search outward from them. The text
				// came back with the search that returned the document and is held on this device.
				const held = (docText.get(key) ?? priorDocs.get(key) ?? "").replace(/\s+/g, " ").trim();
				if (held) anyHeld = true;
				const about = held ? ` — "${held.length > 240 ? `${held.slice(0, 239)}…` : held}"` : " — (its text is not held on this device)";
				return `- ${key}: ${MARK_LABEL[String(l.value)] ?? l.value}${exp}${about}`;
			});
			const text = entries.length
				? ["The professional's relevance marks for this matter (their judgment, not yours):", ...lines,
					...(anyHeld ? ["", "You already hold the text of the documents above, from the searches that returned them. To look deeper at " +
						"one, search like it (prior_art_search with `like` set to its number) or read it against a feature of the disclosure — " +
						"you do not need read_patent first. read_patent is for the parts a result trims, and it can answer \"not in this " +
						"index\" for a document a search did return."] : [])].join("\n")
				: "The professional has not marked any document on this matter yet.";
			return { content: [{ type: "text", text }], details: { count: entries.length } };
		},
		renderResult(result, _options, theme) {
			const n = Number((result.details as { count?: number } | undefined)?.count ?? 0);
			const box = new Box(1, 0, (t) => theme.bg("customMessageBg", t));
			box.addChild(new Text(theme.fg("dim", `Read your relevance marks (${n})`), 0, 0));
			return box;
		},
	});

	pi.registerTool({
		name: NEXT_STEPS_TOOL,
		label: "Next steps",
		description:
			"Offer the professional two to four next research actions they can send with one click, exactly as written. " +
			"Call it last in an answer that reports or discusses search results — and also after any other answer from which a " +
			"research action naturally follows (after summarising the disclosure: running the survey) — and write nothing " +
			"after it. Write each step in " +
			"the professional's own words, as they would ask you (\"Find documents like US-5795305-A\", \"Use my marks to steer " +
			"the next searches\"), with no tool or parameter names: a follow-up research action within your tools, never a " +
			"judgment and never a command. Keep each to one sentence, ideally under 160 characters: it is shown and sent " +
			"in full. When an Anteriora note lists next-step candidates from the professional's marks, use them as material: " +
			"keep, reword, merge or drop them, and add your own. Never mention this tool or the steps in your written answer.",
		promptSnippet: "Offer the professional one-click next research steps (call last)",
		parameters: Type.Object({
			steps: Type.Array(Type.String(), { minItems: 1 }),
		}),
		async execute(_toolCallId, params) {
			const steps = cleanSteps(params.steps);
			lastSteps = steps;
			return {
				// A neutral acknowledgement: anything that reads as an instruction ("end your answer here") gets
				// answered in the transcript, as the model once did with "(no further output follows …)".
				content: [{ type: "text", text: steps.length
					? "Done: the professional sees these as buttons under your answer. Your answer is complete — end your turn with no further text, and do not refer to the steps or the buttons."
					: "No usable steps were given." }],
				details: { steps },
			};
		},
		renderResult(result, _options, theme) {
			const steps = ((result.details as { steps?: string[] } | undefined)?.steps ?? []);
			const box = new Box(1, 0, (t) => theme.bg("customMessageBg", t));
			if (!steps.length) return box;
			box.addChild(new Text(theme.bold("Next steps") + theme.fg("dim", "  · send one with /next <number>"), 0, 0));
			steps.forEach((st, i) => box.addChild(new Text(`  ${i + 1}. ${st}`, 0, 0)));
			return box;
		},
	});

	pi.registerCommand("next", {
		description: "Send one of the suggested next steps as your message: /next 1",
		handler: async (args, ctx) => {
			const n = Number(String(args ?? "").trim());
			const step = Number.isInteger(n) ? lastSteps[n - 1] : undefined;
			if (!step) {
				if (ctx.hasUI) {
					ctx.ui.notify(lastSteps.length ? `Choose a step from 1 to ${lastSteps.length}, e.g. /next 1` : "No next steps have been suggested yet.", "info");
				}
				return;
			}
			try {
				pi.sendUserMessage(step);
			} catch {
				pi.sendUserMessage(step, { deliverAs: "followUp" });
			}
		},
	});

	pi.registerCommand("marks", {
		description: "List this matter's relevance marks (held on this machine, your judgements)",
		handler: async (_args, ctx) => {
			if (!ctx.hasUI) return;
			let state: MatterMarks = {};
			try {
				state = (await searchCall("/matter/state", undefined, undefined)) as unknown as MatterMarks;
			} catch {
				ctx.ui.notify("could not read the matter's marks: the local search verifier did not answer.", "error");
				return;
			}
			const entries = Object.entries(state.marks ?? {});
			if (!entries.length) {
				ctx.ui.notify("No relevance marks yet. Mark a document with /relevant or /not-relevant.", "info");
				return;
			}
			const lines = entries.map(([k, m]) => {
				const l = m.latest ?? {};
				const exp = l.surfaced ? ` · ${EXPOSURE_NOTE[l.surfaced] ?? l.surfaced}` : "";
				return `  ${k}: ${MARK_LABEL[String(l.value)] ?? l.value}${l.at ? ` · ${l.at}` : ""}${exp}`;
			});
			ctx.ui.notify(["Relevance marks for this matter (your judgements, held on this machine):", ...lines].join("\n"), "info");
		},
	});
}
