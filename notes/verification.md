# Verification log

Run against the live GitHub Pages site on 2026-12-16 after the final deploy. Verified build: JS bundle `app.c015008108.js`, stylesheet `app.d249ee3af8.css`.

## Static gates

- `python3 tools/build.py`: 14 tools, 69 APIs, 14 module ids; data validation passed.
- `check_site.py dist --base /osint-deck`: 3 pages crawled, 0 broken internal links, 0 orphans, 0 duplicate titles, 0 h1 count errors; heading check ok.
- Served HTML has no unfilled `{{PLACEHOLDER}}` markers.

## Live browser checks (Chromium via browser-use, cache cleared before run)

Index (`https://ai-anant.github.io/osint-deck/`):

- stylesheet and bundle loaded (`app.*.css`, `app.*.js`), body background `rgb(11, 15, 20)`, font `system-ui`; Plausible script present; no horizontal overflow at 1280px and at 390px; print media hides topbar and footer.
- fresh localStorage: one workspace auto-created, 5 domain modules listed for a domain, hint reads "Entity type: Domain (detected)".
- full recon on `example.com`: 65 findings, 15 nodes, 21 edges, 27 s; modules ok with one RDAP HTTP 400 on an IPv6 address (fixed afterwards).
- full recon on `iana.org` after the fix: 138 findings (79 meta, 43 hostname, 9 ip, 6 asn, 1 url), 48 nodes, 58 edges, 27 s, 0 failed modules, 0 page errors; the private `10.47.10.22` finding is no longer chained; no duplicate `hostname:iana.org` node.
- username `torvalds`: 42 findings (GitHub, Keybase, npm, Mastodon profiles found; Hacker News absent; 33 manual links).
- org `Anthropic`: 19 findings (Wikipedia, Wikidata, HN, Nominatim, GitHub).
- ip `8.8.8.8`: 22 findings (RDAP, ipinfo, RIPEstat, InternetDB).
- email `torvalds@linux-foundation.org`: 89 findings in 48 s (MX, SPF, DMARC, GitHub commit search, domain pivot, CT, RDAP, Wayback, IP chain).
- findings view: 128 rows / 128 findings on the iana.org run, filter "asn" -> 17 rows, 54 pivot buttons, pivot to `192.0.43.8` switched to Scanner with type `ip`.
- selected run with only `dns` ticked on `example.org`: one module ran (9 findings), new workspace auto-created for the new target.
- workspaces view: 2 items listed, current card shows target, counts and timestamps.
- settings dialog: opens with two fields, closes cleanly; no uncaught errors (`window.__errs` empty).
- graph view: 48 circles and 58 lines drawn, viewBox set; Fit and Re-layout work; node click fills detail panel with 51 neighbours and a Pivot button; `Graph.exportSvg()` returns a standalone SVG string.

Catalogue pages:

- `tools.html`: 14 tool cards, 14 anchor links all resolve, stats render (14 tools, 300,925 combined stars on 12 repos, 6 licence families, 12 GitHub repos), styles loaded, no overflow at 390px.
- `apis.html`: 69 table rows, sections (19 used, 26 probed and rejected, 24 upstream), anchor links resolve, 26 "yes" and 18 "no" CORS cells, stat labels updated ("passed the CORS probe"), no overflow at 390px.

## Repository state

- `main`: source, catalogues, notes, README, GPL-3.0 licence.
- `gh-pages`: orphan branch with built `dist/` and `.nojekyll`; Pages source is this branch (`build_type: legacy`).
- Repo settings: homepage set to the Pages URL, wiki off, topics set, GPL-3.0 detected from the licence file.
- Collaborator invitation sent to `anantshri` with push permission; invitation pending at the time of writing.

## Second pass verification (exhaustive source reconciliation)

Build: JS bundle `app.31a382b6f8.js`, stylesheet `app.8e98a5cca2.css`. `check_site.py` crawled 4 pages: 0 broken internal links, 0 orphans, 0 duplicate titles, 0 h1 errors.

Data gates: 370 unique API ids and names, no duplicate ids, no collision; 702 source rows across 14 tools; 602 rows mapped to a catalogue entry (353 distinct entries referenced); every `api_id` in `data/sources.json` resolves in `data/apis.json`; every module `apis` id resolves in the catalogue.

Live checks:

- `sources.html`: 702 table rows, 14 tool sections, 14 anchor links all resolve, 602 links into `apis.html#api-*` all resolve, stats read "702 source rows across 14 tools", "602 rows mapped to a catalogue entry", "353 catalogue entries referenced", "370 API catalogue entries in total"; no horizontal overflow at 1280px or 390px.
- `apis.html`: 370 rows, sections 21 used / 26 probed and rejected / 323 upstream (258 technical + 65 Maltego Hub apps), anchors resolve, 370 `id="api-*"` anchors present, no overflow at 1280px or 390px.
- `tools.html`: 14 cards, 14 source-count links pointing at existing `sources.html#tool-*` anchors.
- Nav includes Sources on all pages; mobile check at 390px shows no overflow on index, sources, apis or tools.
- Username `sytses` (after clearing localStorage): 39 findings; GitLab profile `https://gitlab.com/sytses` and "GitLab user: sytses" (Sid Sijbrandij) present, alongside GitHub; summary reads "2 of 6 API-checked services reported a profile (GitHub, GitLab)". 0 page errors.
- Domain `iana.org`: 165 findings, 73 nodes, 49 s, 0 failed modules. Subdomain module reported "37 unique hostname(s) across CT logs and AnubisDB", 33 findings tagged AnubisDB; crt.sh returned a network/CORS error on this run and the module fell back to Cert Spotter plus AnubisDB as designed. 0 page errors.
- Module picker shows the updated description "Hostnames from CT logs via crt.sh and Cert Spotter plus passive DNS from AnubisDB. All key-free and CORS-enabled."

## Third pass verification (external catalogues and new integrations)

Build: JS bundle `app.f88b6a8966.js`, stylesheet `app.8e98a5cca2.css`. `check_site.py` crawled 4 pages: 0 broken internal links, 0 orphans, 0 duplicate titles, 0 h1 errors.

Catalogue: 825 unique entries (825 ids, 825 names), status 30 used (29 used + 1 used-key) / 795 not used; `listed_by` present on 812 rendered rows. `apis.html` rows 831 (825 APIs + 6 catalogue-provenance rows), 825 `api-*` anchors, anchors resolve, no overflow at 1280px or 390px. `sources.html` unchanged at 702 rows; stat notes "825 API catalogue entries in total". Catalogue section lists public-apis (2,798 rows, +163), API-s-for-OSINT (277 considered, +179), APIs.guru (2,529, +13), security-apis (129, +73), two tool-only awesome lists (+0) and the eight API directories.

Live browser checks (Chromium, cache cleared):

- IP `45.33.32.156`: 40 findings, 0 errors. `ip-intel` returned IPDatum flags ("is_cloud, is_datacenter", "network type cloud, org type cloud") and VPNDetection flags plus prefix/RPKI ("Prefix 45.33.32.0/19 (Akamai Connected Cloud) RPKI: valid"). `exposure` returned the InternetDB CVE list, 9 EPSS rows and 3 OSV summaries (for example CVE-2022-22719: "mod_lua Use of uninitialized value ...").
- Email `test@mailinator.com` (`email-validate` only): 9 findings; Disify row "disposable=true, role=false, free=false, confidence=100; signals: blacklist_exact, keyword_match, mx_blacklist_exact". `test@gmail.com`: "disposable=false, role=false, free=true, confidence=0; signals: none". (First live run on www.disify.com failed with a CORS error because its 301 lacks the header; switching to the apex host fixed it and both cases now pass.)
- Domain `example.com` (`domain-rank` only): Tranco rank "Rank 191 on 2026-12-16 (was 180 on 2026-11-09; 38 snapshot(s))".
- Org `Anthropic` (full recon): 31 findings, 0 errors. New rows: ROR "Anthropic (United States) (San Francisco, United States)" with ror.org link; OpenAlex "1019 works, 93126 citations" with openalex.org link; W System company "ANTHROPIC, PBC - US; WILMINGTON; active; registry 4860621; LEI 984500B6DEB8CEBC4Z70; via GLEIF Global LEI Index"; W System sanctions "No match in EU, UN, OFAC and UK sanctions lists (top score 0)".
- Module count in app: 15 (added `domain-rank`); IP module list still 5.
- Earlier regression check: exposure previously turned the InternetDB `vulns` array into object indices ("0, 1, 2"); fixed to read the array and re-verified on 45.33.32.156.
