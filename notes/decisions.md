# Decision log

Status values: settled, provisional, open.

- **Static site on GitHub Pages, no backend** (settled). The brief asked for a browser-based HTML/JS/CSS project. A Pages build cannot open sockets, so active techniques (port scans, banner and TLS grabbing, zone transfers) and crawling arbitrary pages are out of scope; the catalogue records the omission per tool.
- **No CORS relay or proxy** (settled). A relay would turn a pure browser tool into one that depends on someone else's host and would blur the API-usage audit. Providers without a CORS header are listed as not used with the probe evidence.
- **Optional bring-your-own keys only where CORS permits** (settled). Shodan Host API passed CORS and is shipped as an optional module; GitHub token is optional for rate limits. Everything else runs key-free. Keys live in `localStorage` and go only to the provider.
- **No breach, credential leak or account-existence modules** (settled). Password-reset probing (holehe) and paid breach search (DeHashed, LeakIX, IntelX) are left out for legal and ethical reasons; HIBP account API also failed the CORS probe.
- **Single target per workspace** (settled). Starting a run against a different target auto-creates a new workspace, which keeps the graph and findings readable and matches recon-ng's workspace model.
- **Chained full run** (settled). Domain runs carry DNS and CT findings into ipinfo, RIPEstat and InternetDB for up to four IPs; email runs pivot into the domain first. Selected runs stay literal to the ticked modules.
- **Catalogue pages generated from JSON at build time** (settled). `data/tools.json` and `data/apis.json` are the source of truth; `tools/build.py` renders `tools.html` and `apis.html` and fails if a status contradicts CORS or a module id is unknown.
- **Branch publish to `gh-pages`, no Actions workflow** (settled). The token has `repo` but not `workflow` scope; the orphan branch deploy is the documented fallback.
- **GPL-3.0** (settled, per the account's standing preference for tools). Full licence text committed.
- **Plausible analytics on every page** (settled, standing preference for `ai-anant` sites). Snippet is in all three templates.
- **Content-hashed CSS and JS** (settled). `tools/build.py` names bundles from a SHA-256 prefix so a deploy cannot be served with a stale asset from cache.
- **Graph layout is recomputed on node changes** (provisional). Simple force simulation is fine up to a few hundred nodes; if a scan with several hundred CT hostnames feels slow, cap graph nodes and keep the rest in the table.
- **`subdomains-brute` runs in the full chain** (provisional). 96 DoH lookups at concurrency 10 is quick and cheap; drop it if DoH rate limits appear in real use.

- **Harvest every tool source list rather than sample them** (settled). The first pass covered 69 APIs and was not the full set used by the surveyed tools. `data/sources.json` now holds one row per tool/source pair (702 rows) and every row either maps to a catalogue entry or records why it does not (internal module, DNS technique, direct site check, no named provider).
- **Transcribe auth labels from the tools, do not guess** (settled). `auth` in the catalogue is one of none / key / optional / unknown, with the source tool's own tier in `free_tier`. Auth is not probed for keyed sources; the page says so. This keeps the catalogue honest about what was verified (CORS) and what was only documented.
- **Maltego Hub apps are a separate upstream group** (settled). The Transform Hub page listed 99 apps; they are catalogued with `upstream_kind: maltego_hub` and shown in their own table instead of being mixed into technical APIs.
- **Integrate GitLab and AnubisDB** (settled). Both passed the CORS probe with no key and are free, so they add real coverage: GitLab to the username module, AnubisDB as a third passive subdomain source. Other free candidates did not respond from the probe host and were left in the catalogue as not-used rather than wired in blind.
- **Do not map modules to an API by force** (settled). 46 recon-ng/DataSploit modules (reporting, migrations, scanners, local cracking, people-search scrapers) have no single named provider and stay unmapped in the source matrix.

- **Mine public catalogues for picks, keep provenance** (settled). The catalogue now takes entries from public-apis, API-s-for-OSINT, APIs.guru and security-apis, each recorded in `listed_by` and summarised in `data/catalogues.json`. Directory auth labels are transcribed with their source; CORS is only marked true/false where this project probed the endpoint itself.
- **Filter catalogues instead of dumping them** (settled). public-apis was filtered to OSINT-relevant sections and keywords, excluding email-sending, social-publishing, uptime and generic utility APIs; APIs.guru cloud-vendor specs were excluded; the two tool-only awesome lists added no API entries.
- **Add a domain-rank module and enrich existing modules rather than proliferating one-API modules** (settled). Disify went into `email-validate`, OSV/EPSS into `exposure`, IPDatum/VPNDetection into `ip-intel`, ROR/OpenAlex/W System into `org-intel`; Tranco alone needed a new module.
- **W System free quota is part of the design** (provisional). company and sanctions calls each consume one of 20 free daily calls per IP; if quota becomes a problem, drop the sanctions call or make it a separate module.

- **Probe browser CORS on the final URL, not just with curl -L** (settled). curl followed a 301 from www.disify.com to disify.com, but the redirect response lacked Access-Control-Allow-Origin, so the browser fetch failed. Use the apex host and verify browser fetches, not just curl, for every integration.
