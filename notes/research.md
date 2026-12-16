# Research notes

Date: 2026-12-16. All probes ran from the build container with `Origin: https://ai-anant.github.io`.

## Tool survey

READMEs were fetched from the default branch of each repository (raw.githubusercontent.com, with the GitHub API as fallback for sherlock) and kept for reference while writing `data/tools.json`:

- DataSploit/datasploit (Python, GPL-3.0, 3,344 stars)
- smicallef/spiderfoot (Python, MIT, 25,599 stars; README lists 200+ modules and the integration table)
- Maltego (commercial desktop; project site)
- lanmaster53/recon-ng (Python, GPL-3.0, 6,116 stars)
- laramies/theHarvester (Python, GPL-2.0, 18,661 stars; README table has 69 discovery sources with activity tier and key requirement)
- owasp-amass/amass (Go, 15,644 stars; README source table grouped by API / certificates / DNS / routing / scraping / web archives / WHOIS)
- aboul3la/Sublist3r (Python, GPL-2.0, 11,102 stars)
- projectdiscovery/subfinder (Go, MIT, 15,001 stars)
- projectdiscovery/httpx (Go, MIT, 10,753 stars)
- s0md3v/Photon (Python, GPL-3.0, 13,484 stars)
- sherlock-project/sherlock (Python, MIT, 123,162 stars; 400+ sites)
- soxoj/maigret (Python, MIT, 42,015 stars; 10,000+ sites, default 500)
- megadose/holehe (Python, GPL-3.0, 16,044 stars; 120+ sites via password reset)
- Shodan (commercial platform; InternetDB endpoint is free and key-free)

Names that show up across the source tables and were folded into the API catalogue: crt.sh, Cert Spotter, Censys, SecurityTrails, VirusTotal, Hunter, Shodan, HackerTarget, URLScan, OTX, Common Crawl, Wayback, SubdomainCenter, RapidDNS, Robtex, WhoisXML, DNSDB, BinaryEdge, BuiltWith, FOFA, ZoomEye, LeakIX, IntelX, DeHashed, GreyNoise, AbuseIPDB, Chaos, plus search-engine scraping sources.

## CORS probe

Two batches of `curl -s -D - -o /dev/null -H "Origin: https://ai-anant.github.io"` against candidate endpoints. Recorded per API in `data/apis.json` (`cors`, `cors_evidence`).

Passed (header present):

- Google DoH, Cloudflare DoH
- crt.sh (`?q=%25.<domain>&output=json`), Cert Spotter
- RDAP.org (302 with ACAO), ipinfo, RIPEstat, InternetDB, Shodan API (401 but ACAO present)
- Wayback Availability, GitHub (incl. commit search), Wikipedia, Wikidata, Nominatim
- HN Algolia (echoes origin), HN Firebase, Keybase, npm search, Mastodon (mastodon.social), Bluesky
- Spares: Pwned Passwords range, ipapi (429 but ACAO), ipwho.is, geojs, Shodan DNS (401 but ACAO)

Failed (no ACAO header, or dead):

- URLScan, OTX, HackerTarget, SubdomainCenter, Wayback CDX / sparkline / timemap, Common Crawl (504), CAIDA ASRank
- VirusTotal (401), SecurityTrails (401), Censys (403), Hunter (401), URLhaus (401), HIBP breached account (401), OpenCorporates (401)
- EmailRep (429), Reddit (403 from datacenter IP even with browser UA), webscan.cc (530), BGPView (connection timeout)
- Clearbit (401; product retired), Gravatar JSON path returned an image for the zero hash

Quirks worth remembering:

- crt.sh `?q=...` intermittently answers 502; `?Identity=example.com` worked, `?Identity=%25.example.com` returned an "Unsupported use of '%'" body. The app retries `q=%25.<domain>` once and falls back to Cert Spotter.
- Cert Spotter anonymous responses cap at 100 issuances; that is enough for a pivot.
- npm `/-/user/org.couchdb.user:<name>` now answers 401; `/-/v1/search?text=maintainer:<name>` works.
- Keybase returns `status.code: 0` with `them` for a hit, `205` for not found; the `fields` parameter is rejected by the current API.
- RIPEstat `asn-neighbours` answers 404 for an unknown endpoint name; the working call is `data/asn-neighbours/data.json?resource=AS<number>` with neighbour counts and a list.
- ipinfo returns an ASN embedded in `org` (`AS15169 Google LLC`); the module splits it into an ASN node.

## Browser checks after deploy

Recorded in the final verification pass against the live GitHub Pages URL (see `notes/decisions.md` for the deploy mode).

## Second pass: every source named by the listed tools

Date: 2026-12-16 (evening). The first pass catalogued 69 APIs, mostly the ones that looked browser-usable. That was not every source the listed tools rely on, so the second pass harvested the tools' own source lists and reconciled them row by row.

Harvested inputs (script: `harvest.py` in the research workspace, output `inventory.json`):

| Tool | Input parsed | Rows |
| --- | --- | --- |
| SpiderFoot | README "MODULES / INTEGRATIONS" table (Name, URL, description, type: Free / Tiered / Commercial API / Internal); 234 module files also counted in the repo | 216 |
| theHarvester | README "all 69 discovery sources" table (name, URL, returns, P0/P1/P2, key required/optional/no) | 69 |
| OWASP Amass | README data-source table across APIs, Certificates, DNS, Routing, Scraping, Web Archives, WHOIS | 100 |
| subfinder | `pkg/subscraping/sources/*` provider directories in the dev tree | 53 |
| recon-ng | marketplace repository module tree (109 modules) mapped by filename to their provider | 109 |
| DataSploit | repository module tree across domain/, emails/, ip/, username/ (39 modules) mapped by filename | 39 |
| Sublist3r | README source list (Google, Yahoo, Bing, Baidu, Ask, Netcraft, VirusTotal, ThreatCrowd, DNSDumpster, ReverseDNS) | 10 |
| Maltego | JSON listing embedded in the Transform Hub page, 2026-12-16 (99 apps) | 99 |

Total 695 tool/source rows before synthetic module-only provider rows, 702 rows in `data/sources.json` after adding the five non-API tools (Photon, Sherlock, Maigret, holehe, httpx) and Shodan.

Reconciliation rules:

- Upstream names were matched to existing catalogue entries by alias table, then cross-tool variants were merged onto one canonical source (for example CertSpotter, Certificate Transparency -> crtsh; Farsight DNSDB -> dnsdb; `abuse.ch URLhaus`, `abuse.ch` -> urlhaus; GreyNoise Community/Enterprise -> greynoise; VirusTotal Public/Premium -> virustotal; Active pulls and DNS techniques kept as techniques, not APIs).
- Maltego Hub apps that were only listed there became their own entries with `upstream_kind: maltego_hub`, separate from technical sources.
- recon-ng and DataSploit modules were mapped by filename to a provider (for example `censys_*` -> Censys, `domain_emailhunter` -> Hunter.io, `username_gitlabdetails` -> GitLab, `geocode` -> Google Maps Geocoding), with modules that do not call an external service (reporting, migrations, masscan, nmap, local cracking) left unmapped on purpose.

Result: 370 catalogue entries (69 curated + 301 new), 21 used by shipped modules, 349 not used. 602 of 702 source rows map to a catalogue entry; the remaining 100 are 41 SpiderFoot internal modules, 8 DNS/certificate techniques, 46 recon-ng/DataSploit modules with no named external provider, and the 5 non-API tool summaries.

Newly probed in this pass (CORS header checked with Origin https://ai-anant.github.io):

- GitLab API `GET /api/v4/users?username=<name>`: HTTP 200, `access-control-allow-origin: *` -> integrated into `username-profiles`.
- AnubisDB `GET https://anubisdb.com/anubis/subdomains/<domain>`: HTTP 200, `access-control-allow-origin: *`, JSON array -> integrated into `subdomains-ct`. The older `jldc.me` host answers 301 to `anubisdb.com`.
- Candidate endpoints that gave no response from the build container (timeout/refused, so left unprobed and not integrated): crt.name, ThreatMiner (522), ThreatCrowd, Arquivo.pt, ip.thc.org, subdomain.app, Hudson Rock, Sourcegraph, APIs.guru, Shodan CTL, Mojeek, DuckDuckGo HTML, Ahmia, AdGuard/CleanBrowsing/Cloudflare-security/Quad9 DoH block checks, Netcraft, Spyse, Robtex free API, Hackertarget reverseds, Whoxy, IPInfoDB, ipstack, Twitter API, Telegram page, FullHunt, Quake, Netlas, Validin, PugRecon, HackerTarget hostsearch (already known no CORS).

AnubisDB note for live testing: for `example.com` it returned a very large synthetic-looking subdomain list (0.example.com, 001.example.com ...), so the 250-hostname cap and summary count matter. For ordinary domains the list is smaller.

## Third pass: larger public API catalogues and directories

Date: 2026-12-16 (late). The first two passes covered the fourteen surveyed tools. This pass looked for larger public catalogues to pick from, as asked.

Catalogues found and mined (raw files in the research workspace under `osint-catalogues/`):

| Catalogue | URL | Rows | What it gave |
| --- | --- | ---: | --- |
| public-apis | github.com/public-apis/public-apis | 2,798 | Public APIs with Auth / HTTPS / CORS columns; filtered to Security, Anti-Malware, Business, Email, Geocoding, Government, News, Phone, Social, Data Validation, Development and Open Data rows; 232 passed the OSINT filter, 163 new entries |
| API-s-for-OSINT | github.com/cipher387/API-s-for-OSINT | 290 | OSINT-specific API list with price column; 277 non-tooling rows considered, 179 new entries |
| APIs.guru | api.apis.guru/v2/list.json | 2,529 specs | OpenAPI directory; filtered on strong OSINT keywords and cloud-vendor specs excluded; 13 new entries |
| security-apis | github.com/jaegeral/security-apis | 129 | Curated security API table; 73 new entries |
| awesome-osint | github.com/jivoi/awesome-osint | - | Tool list, surveyed, no API rows added |
| osint_stuff_tool_collection | github.com/cipher387/osint_stuff_tool_collection | - | Tool list, surveyed, no API rows added |

API directories listed by API-s-for-OSINT and now linked from the API catalogue page: APIDOG ApiHub, RapidAPI collections, API Ninjas, APIs Guru, APIs List, API Context Directory, AnyAPI, Public APIs.

Result: 825 catalogue entries (370 before this pass, 455 added), 30 used by modules, 795 not used. `data/catalogues.json` records the provenance counts.

CORS probes and integrations in this pass (`Origin: https://ai-anant.github.io`):

- Disify `GET https://disify.com/api/email/<email>` (apex): 200 with ACAO *; returns disposable, role, free, confidence and signals -> integrated into `email-validate`. Pitfall: `www.disify.com` answers a 301 that carries no CORS header; curl -L walks through it, but a browser fetch rejects the redirect, so the module uses the apex host. First live browser test failed for exactly this reason and was fixed.
- OSV `GET https://api.osv.dev/v1/vulns/<CVE>`: 200, ACAO reflects origin -> integrated into `exposure`.
- FIRST EPSS `GET https://api.first.org/data/v1/epss?cve=...`: 200, ACAO * -> integrated into `exposure`.
- Tranco `GET https://tranco-list.eu/api/ranks/domain/<domain>`: 200, ACAO * -> new `domain-rank` module.
- IPDatum `GET https://api.ipdatum.com/v1/ip/<ip>`: 200, ACAO *, anonymous 250 req/day -> integrated into `ip-intel`.
- VPNDetection `GET https://api.vpndetection.io/<ip>`: 200, ACAO * (no key on the lookup used) -> integrated into `ip-intel`.
- ROR `GET https://api.ror.org/v2/organizations?query=...`: 200, ACAO * -> integrated into `org-intel`.
- OpenAlex `GET https://api.openalex.org/institutions?search=...`: 200, ACAO * (shared daily budget without a key) -> integrated into `org-intel`.
- W System `GET https://api.wsystem.dev/company?q=...` and `/sanctions/screen?name=...`: 200, ACAO *, 20 free calls/day per IP (`X-Free-Remaining` header) -> both integrated into `org-intel`. Company search returns GLEIF and national registry records with LEI; sanctions screening checks EU, UN, OFAC and UK lists.
- Verified browser-callable, catalogued as spares: Kickbox Open (disposable), IPQuery, IPSnapshot, HackMyIP, IPKit, VerifiedHandles, DuckDuckGo Instant Answer, Crossref, mempool.space, CIRCL CVE Search, ICHI alerts.
- IPGuardian: POST returns 200 with ACAO *, but OPTIONS preflight answers 405 without allow headers, so a JSON POST from a browser is blocked (catalogued as `cors: false` with the preflight evidence).
- Blocked or keyed: Noozra (401, key), GDELT (no ACAO on 200/429), Marginalia (no ACAO), OpenSanctions (401, no ACAO), GLEIF (no response from probe host), Blockchair (430, no ACAO), Library of Congress (403, no ACAO), CIRCL hashlookup (ACAO own origin only).
