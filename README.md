# OSINT Deck

A static, browser-native OSINT workbench: **https://ai-anant.github.io/osint-deck/**

OSINT Deck takes a domain, IP, ASN, email, username or organisation name and runs selected OSINT modules straight from the browser tab. It borrows its shape from DataSploit, SpiderFoot, Maltego, recon-ng, theHarvester, Amass, Sublist3r, subfinder, Photon, Sherlock, Maigret, holehe and Shodan, then drops the parts a static page cannot honestly do.

The site has no server. Every request goes from the tab to a public API, which is why the API catalogue matters as much as the module list: if a provider does not send a permissive `Access-Control-Allow-Origin` header, the browser cannot read the response and the integration is not shipped.

## What it does

| View | What it is for |
| --- | --- |
| Scanner | Enter a target, pick modules (or run the full chain), watch a per-module run log with timings and errors |
| Graph | Maltego-style entity graph drawn in SVG: nodes are entities, edges are the module that produced them; click, pivot, export SVG or JSON |
| Findings | Every finding in the workspace with type, value, detail, module and source API; filter, pivot, export JSON |
| Workspaces | recon-ng-style named workspaces saved in `localStorage`; switch, rename, delete, export |
| Sources | Source matrix: every source named by the surveyed tools (702 rows across 14 tools), reconciled to the API catalogue |
| Tools | Catalogue of the 14 tools surveyed: capabilities, data sources, what was adapted, what was left out |
| APIs | Full rundown of all 825 APIs and sources: auth, CORS probe result, whether a shipped module uses it, and reasons for the rest |

### Modules

| Module | Entity | Collects | APIs |
| --- | --- | --- | --- |
| `dns` | domain | A, AAAA, NS, MX, TXT, SOA, CNAME, CAA, DMARC; CNAME takeover heuristic | Google DoH, Cloudflare DoH |
| `subdomains-ct` | domain | Hostnames from CT logs plus passive DNS from AnubisDB; issuers seen | crt.sh, Cert Spotter, AnubisDB |
| `subdomains-brute` | domain | 96 common labels resolved over DoH | Google DoH, Cloudflare DoH |
| `whois` | domain, IP | RDAP registration: registrar, events, statuses, nameservers, network range | RDAP.org |
| `archive` | domain | Closest Wayback snapshot, plus manual CDX link | Wayback Availability |
| `ip-intel` | IP | Geolocation, hostname, ASN, organisation, hosting and anonymity flags, RPKI prefix status | ipinfo.io, IPDatum, VPNDetection |
| `asn` | IP, ASN | Origin AS, holder, prefix, BGP neighbour counts, registry whois | RIPEstat |
| `exposure` | IP | Open ports, hostnames, tags, CPEs, CVEs, EPSS scores and OSV detail for those CVEs | Shodan InternetDB, FIRST EPSS, OSV |
| `exposure-shodan` | IP | Full host data (optional key) | Shodan Host API |
| `email-validate` | email | Syntax, MX, A record, SPF, DMARC, disposable/role/free signals | Google DoH, Cloudflare DoH, Disify |
| `email-github` | email | Public commits authored with the email, repos, GitHub accounts | GitHub REST |
| `username-profiles` | username | Profiles on GitHub, GitLab, Keybase, Hacker News, npm, mastodon.social | GitHub, GitLab, Keybase, HN, npm, Mastodon |
| `username-links` | username | 33 manual profile links, clearly marked as unchecked | none |
| `org-intel` | org | Wikipedia, Wikidata, Hacker News, Nominatim, ROR, OpenAlex, W System company registry and sanctions screening, GitHub org/user | Wikipedia, Wikidata, HN Algolia, Nominatim, GitHub, ROR, OpenAlex, W System |
| `domain-rank` | domain | Tranco top-1M rank history | Tranco list API |

A full run chains the modules: DNS and CT findings feed the IP modules (up to four IPs), and an email pivots into its domain plus mail records. A selected run calls only the ticked modules against the target itself.

## What a browser cannot do

A static page cannot open TCP connections, read responses from origins that do not permit CORS, or set request headers that trigger preflights nobody allows. That rules out active DNS zone transfers and NSEC walking, port scanning, banner and TLS grabbing, page crawling, secret extraction from scripts, password-reset account-existence probes, and every provider whose API lacks a CORS header or requires a server-side key exchange. Those exclusions are recorded per tool and per API rather than hidden behind a demo mode.

## API and tool catalogues

The catalogues are first-class data, not prose:

- `data/sources.json` is the reconciliation record: 702 rows, one per tool and source, harvested from SpiderFoot's 216-row integration table, theHarvester's 69 discovery sources, the Amass 100-name source table, subfinder's 53 provider directories, the recon-ng marketplace (109 modules), the DataSploit module tree (39 modules), Sublist3r's 10 sources and the 99 Maltego Transform Hub apps, plus summary rows for the five tools that have no API list (Photon, Sherlock, Maigret, holehe, httpx) and Shodan. 602 rows map to a catalogue entry; 100 do not by design (41 internal analysis modules, 8 DNS techniques, 46 modules with no named external provider, 3 site-check tools, 1 crawler, 1 direct-probe tool).
- `data/apis.json` has 825 entries, each with provider, endpoint, auth model, access tier, CORS result from the 2026-12-16 probe, status, the modules that use it and the catalogues or tools that list it. 30 are used by shipped modules (29 key-free, 1 optional key), 795 are catalogued as not used: 44 probed and rejected, 751 upstream (686 technical sources and 65 Maltego Transform Hub apps). Every entry carries a `listed_by` field so the provenance is visible.
- `data/catalogues.json` records the larger public catalogues and directories mined in the third round: public-apis (2,798 rows), API-s-for-OSINT (290 rows), APIs.guru (2,529 specs) and security-apis (129 rows), plus the eight API directories listed by API-s-for-OSINT. 455 entries were added from them (428 upstream and 27 probed; 9 of the probed entries are wired into modules).
- `data/tools.json` has 14 tool entries with language, licence, stars as of 2026-12-16, strengths, data sources, what was adapted and what was left out.
- `tools/build.py` validates the files on every build: status and CORS must agree, `used_in` must reference a real module id, every API id named by a module must exist in the catalogue, and every `api_id` in the source matrix must exist in the catalogue.

The rendered pages are `sources.html`, `tools.html` and `apis.html`, generated from the same JSON so the pages and the data cannot drift.

## Repository layout

```
data/               catalogues (tools.json, apis.json, sources.json, catalogues.json)
notes/              research notes and the decision log
src/index.html      app shell template
src/tools.html      tool catalogue template
src/apis.html       API catalogue template
src/css/style.css   styles
src/js/10-api.js    fetch helpers, DoH with fallback, settings
src/js/20-modules.js module registry and module implementations
src/js/30-graph.js  SVG force-directed graph
src/js/40-app.js    workspaces, runner, tables, settings, wiring
tools/build.py      build into dist/ with hashed assets and validation
dist/               build output (gitignored; published to gh-pages)
```

## Build and run locally

```bash
python3 tools/build.py
python3 -m http.server 8080 -d dist
```

`tools/build.py` embeds the JSON into the JS bundle, content-hashes CSS and JS, renders both catalogue pages and fails on unfilled placeholders or broken data references.

## Deploy

Branch publish: the built `dist/` directory is pushed to the `gh-pages` branch as an orphan commit, and GitHub Pages serves that branch. There is no Actions workflow because the publishing token does not carry the `workflow` scope. `.nojekyll` is included so GitHub does not run Jekyll over the output.

## Adding a module or an API

1. Add the API to `data/apis.json` with its probe evidence and `listed_by`. If it has no CORS header, record that and leave it `not-used`.
2. Implement the module in `src/js/20-modules.js` and register it before the build.
3. Reference the API id in the module's `apis` list.
4. If the source came from a surveyed tool, make sure `data/sources.json` points at the new API id.
5. When an entry comes from a public catalogue, add `listed_by` and record the catalogue in `data/catalogues.json`.
6. Run `python3 tools/build.py`; validation catches uncatalogued API ids, broken source-matrix references or inconsistent statuses.

## Limits and responsible use

- Use it only on assets you own or have written permission to assess.
- Findings come from public third-party data and can be stale, incomplete or wrong. Treat them as leads, not facts.
- Free APIs are rate limited and occasionally flaky (crt.sh answers 502 under load, which is why the module retries and falls back to Cert Spotter).
- API keys entered in Settings stay in `localStorage` and are sent only to that provider. There is no backend to leak them.
- The tool deliberately omits breach-search, credential-leak and account-existence probing modules.

## Licence

GPL-3.0. See `LICENSE`.
