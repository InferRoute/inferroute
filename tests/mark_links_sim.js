// Per-mark links (privacy P10, 15 Nov): number-only register URLs, mark-text-only web search, cleared wording.
const assert = require("assert");
const src = require("fs").readFileSync(require("path").join(__dirname, "../inferroute_cli/probant_web/home.js"), "utf8");
const a = src.indexOf("const REGISTER_NAMES"), b = src.indexOf("function openOutside");
assert(a > 0 && b > a, "link builders not found");
const m = new Function(src.slice(a, b) + "; return { registerUrl, registerWords, webWords };")();
assert.strictEqual(m.registerUrl("US", "97123456"), "https://tsdr.uspto.gov/#caseNumber=97123456&caseType=SERIAL_NO&searchType=statusSearch");
assert.strictEqual(m.registerUrl("EU", "1234"), "https://euipo.europa.eu/eSearch/#details/trademarks/000001234");
assert.strictEqual(m.registerUrl("FR", "4567"), "https://data.inpi.fr/marques/FR4567");
assert.strictEqual(m.registerUrl("WO", "1500"), "https://www3.wipo.int/madrid/monitor/en/showData.jsp?ID=ROM.1500");
assert.strictEqual(m.registerUrl("AU", "2000"), "https://search.ipaustralia.gov.au/trademarks/search/view/2000");
for (const bad of ["97&q=name", "", "12 34", "x1"]) assert.strictEqual(m.registerUrl("US", bad), "", bad);
assert.strictEqual(m.registerUrl("IT", "123"), "");
assert.strictEqual(m.registerWords("US"), "Opens this mark's page on the official register USPTO. The register will see that this mark was looked at, from your internet address. Your own names are not sent.");
assert.strictEqual(m.webWords("PERFEED"), 'Opens a web search for "PERFEED" in your browser. DuckDuckGo will see this search, as with any search you make. This is not sealed.');
assert(/duckduckgo\.com\/\?q=\$\{encodeURIComponent\(text\)\}`/.test(src), "web search URL must be q=<mark text> only");
assert(/window\.open\(url, "_blank", "noopener,noreferrer"\)/.test(src), "outside links open with no opener and no referrer");
console.log("mark_links_sim: ok");
