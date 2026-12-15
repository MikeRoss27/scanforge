# Architecture

## Artifact-driven pipeline

Each module declares the artifacts it requires and produces. ScanForge builds
a DAG, rejects duplicate producers, missing dependencies and cycles, then
starts each module as soon as its required artifacts are available. A slow
independent module therefore does not hold back another ready branch.

Main chains:

```text
                         ┌→ dnsx (passive input) ────────────────┐
subfinder → subdomains ──┼→ dnsbrute → dnsx (late results) ──────┤→ resolved_hosts
                         └→ dnspermute → dnsx (late results) ────┘
ctlogs → ct_subdomains ⇢ dnsx (merged like brute_subdomains; scope-filtered)
dnsx_raw + resolved_hosts → asnmap → asn_info (RDAP annotation, report only)
resolved_hosts → httpx → alive_urls
resolved_hosts → naabu → open_ports → nmap
open_ports ⇢ httpx (soft: only when naabu is in the profile)
alive_urls → tlsx / whatweb / wafw00f / katana / ffuf / nuclei
target → gau → historical_urls
crawled_urls/historical_urls/discovered_paths → jssecrets → js_secrets → dbdetect → db_fingerprint → dbenum
```

`ffuf`, `nuclei` and `katana` soft-depend on `wafw00f`'s `waf_raw` artifact
(`modules.SoftRequires`): they wait for wafw00f to finish when it is part of
the selected profile, but never error if it isn't. When wafw00f reports a WAF,
`RunContext.WAFInfo` carries that to the three scanners, which back off
automatically — lower concurrency/rate-limit, a randomized per-request delay,
and User-Agent rotation (`modules.RandomUserAgent`) — unless the operator
already set an explicit rate limit or a `User-Agent` header, which always
wins. `jssecrets` also soft-depends on `historical_urls` and
`discovered_paths` so it can scan JS URLs gau/ffuf found that the crawl missed
(`collectJSURLs`).

DNSX resolves passive discoveries while DNS bruteforce and permutation run.
`dnspermute` wraps gotator: it permutes the subdomains already discovered
with a small built-in wordlist (env/infra words: `dev`, `staging`, `internal`,
`vpn`, ...) and publishes the scoped `permuted_subdomains` artifact, resolved
by DNSX exactly like `brute_subdomains`. Once each optional producer finishes,
DNSX resolves only its additional hosts, merges all JSONL streams and
publishes the final scoped artifact. A failed optional producer wakes the
waiter so the passive branch can still continue.

`ctlogs` (crt.sh Certificate Transparency lookup) is a native passive module
that does not produce a second `subdomains` artifact: it publishes the scoped
`ct_subdomains` artifact, which DNSX waits for and resolves exactly like
`brute_subdomains` before merging into the single `resolved_hosts`. OSINT
output is a lead, never an authorization: names pass through the same central
scope filter and rejected ones land in `scope-rejections.jsonl`. `asnmap`
queries RDAP (IANA bootstrap, `rdap.org` fallback) for the public IPs of hosts
already present in the scope-filtered `resolved_hosts` and writes
`asn_info.jsonl`, which the report attaches to each asset. It only annotates:
it never extends the scope or emits targets. Both modules use the injectable
`modules.Fetcher` (timeouts, size caps, retries/backoff, `--proxy`); on a dry
run they only record the planned request in `commands.log`.

`scanforge plan TARGET --preset deep` displays the validated waves without
running any tool or creating a run.

## Security boundary

The effective scope is built in the application layer and passed to the
`RunContext`. Before publication, textual artifacts containing hosts, IPs,
ports or URLs are centrally filtered. A rejected value therefore never reaches
a downstream module and is recorded in the rejection log.

The `exact` mode always keeps the root target in the Subfinder output so that
DNSX and HTTPX can continue without implicitly widening the perimeter. Nmap
receives the validated host/port pairs produced by Naabu and runs scans
restricted to those ports.

## Console output

Scans render as a chronological, tagged event stream, not a fullscreen
interface: the terminal keeps its scrollback, everything stays copy/paste
and grep/tee friendly, and CI loses nothing. Modules never print styled
output — they emit semantic events (`ModuleStart`, `ModuleDone`,
`Finding`, `Warning`, `ModuleProgress`) onto the orchestrator's channel,
and `internal/console` decides how those look:

- phases are derived from each batch the scheduler dispatches
  (`DISCOVERY`, `RESOLUTION`, `PORTS`, `WEB SURFACE`, `VULNERABILITY ANALYSIS`)
  and printed as one-line separators that only ever move forward: a batch
  shows the earliest phase it runs that is later than the one on screen, and
  a batch of phases already seen (a late screenshot or crawl pass) prints
  under the current header instead of jumping back. No phase is shown when
  the batch only contains unknown modules. Verbose wave numbers refer to the
  static DAG plan and do not act as runtime barriers
- module lifecycle lines carry `[OK]` / `[ERR]` / `[SKP]` / `[WRN]` tags, dim
  timestamps (`HH:MM:SS`) and adaptive columns. `[RUN]` lines are printed on
  pipes, CI and at `-v` only: on an interactive terminal the status line
  already shows what is running
- warnings and errors wrap under the message column instead of being
  truncated (their tail is usually the fix); other event lines stay one
  grep-able line
- medium/low/info findings render compactly with their actual evidence
  (exposed email, secret, internal host, version); identical values are
  counted but printed once, and a per-type cap stops a leaky page from
  flooding the scrollback
- critical/high findings expand into a structured block
  (Target / Module / Severity / Evidence) once per finding type; suppressed
  occurrences are counted and listed in the closing summary's
  `Finding types` recap (e.g. `INFO Email address exposed (jssecrets) ×9`),
  grouped from the final `report.json` (source/title/severity) so its counts
  always agree with the severity totals shown above it, instead of the
  live event stream, which can lag or double-count
- a single volatile status line is drawn only on interactive terminals
  (never on pipes, CI runners or in quiet mode):
  `━━━─── [0/32]  subfinder · ctlogs · gau   00:10`, or, once a module reports a
  real counter,
  `─━━━── [7/32]  nuclei ▕██░░░░░░░░▏ 24% 1240/5000 requests · 1 matched · ETA 06:40  │  katana · ffuf   02:13`.
  Overall progress (modules done/selected) leads, the running modules
  follow and one timer (the oldest running module) closes the line. The
  counter details are kept by priority (percent, counts, the module's own
  message, ETA, bar) and the other names collapse into `+N` when the width
  runs out. It never invents numbers: counters, bar and ETA only appear once
  a module reports them. It opens with an ember comet sweeping a six-cell
  track back and forth like a scanner beam (hot head, fading two-cell
  trail, truecolor / ANSI-256 palettes; `━` on `─` without colors)
- `SCANFORGE_SPINNER=forge` opts into the multi-row pixel-art hammer and
  anvil instead of the comet (`dots` selects the classic quarter-circle
  spinner, `off` hides the animation). Forty poses
  sampled from an embedded imagegen sprite sheet form a 16-column, 6-row
  image on a 1.6 s cycle with truecolor / ANSI-256 palettes, drawn next to
  the status text in one synchronized terminal write. It is not the default
  because redrawing six rows makes the scrollback jump on terminals without
  synchronized updates; the large smith stays in the startup banner
- the closing rule carries the outcome and the duration
  (`── SCAN COMPLETE · 4m 38s ──`), so the summary does not repeat them
- verbosity is structured: `-v` adds wave numbers, `-vv` echoes the commands
  executed by external tools, `-vvv` adds their stdout/stderr redirection
  details; `-q` keeps findings, warnings, errors and the final summary only
- the terminal width rules everything: rules, separators and event lines
  wrap or shorten accordingly (verified from 40 to 160 columns)

Dry-run commands are printed through the renderer as an unframed,
unwrapped transcript (so they stay copy/pasteable). Run-directory paths are
shortened to `$RUN/...` after a single `$ RUN=<run dir>` line, so the
transcript still runs as printed when pasted in order. Phase separators wait
for the first visible line of their wave — a wave with no output never leaves
a dangling header. Module failures are rendered only by the console: the
orchestrator no longer writes raw `ERROR:` lines to stderr alongside the
structured `[ERR]` block.

The interactive prompts (scope confirmation, setup wizard) write to stderr
instead of stdout; everything else goes through the renderer.

## Output organization

A run is stored under `runs/<target>/<timestamp>/`:

```text
00_meta/       manifest, commands, stderr, scope and rejections
01_subdomains/ Subfinder and DNS results
02_http/       HTTP probes and TLS enrichments
03_ports/      Naabu results and Nmap XML
04_web/        technologies and WAF detection
05_content/    crawl, historical URLs and fuzzing
06_vulns/      Nuclei results
report.json    normalized report
report.md      readable summary
```

The manifest distinguishes the `completed`, `partial` and `failed` states,
references the produced artifacts and keeps the scope source for audit.
`partial` means the module ran but was degraded rather than clean: `httpcheck`
and `jssecrets` report it when every URL they tried to fetch was unreachable,
and `jsverify` reports it when no browser was available, the browser failed
to launch, or every PoC replay came back `unreachable` — so a WAF or network
issue blocking every request shows up as a visible degradation instead of a
false-clean `completed` with zero findings.

## Triage layer (H3.1)

`scanforge triage <run>` derives interpretation from the report without ever
modifying it:

```text
report.json ──► finding.FromReport ──► canonical findings (deterministic IDs)
                                          │
                                          ▼
                              finding.BuildRelations (L0/L1)
                                          │
                                          ▼
                              triage engine: group → bundle → analyze → validate
                                          │
                                          ▼
                          <run>/triage/ (manifest, relations, insights, report.md)
```

The boundary is strict: **ScanForge owns facts, AI owns interpretations,
validation sits between them.**

- `internal/finding` projects the report into flat findings with
  deterministic IDs (`F-` + hash of source|template|asset|matched_at|evidence)
  and computes deterministic relations (duplicate 1.00, shared CVE 0.99,
  same endpoint 0.95, same asset 0.80). L2 (semantic) relations can add to
  them but never override them.
- `internal/triage` runs the pipeline: grouping (union-find over the relation
  graph), deterministic insights (summary + duplicate groups), optional LLM
  analysis, validation and reconciliation (priority-ordered, stable IDs).
- The LLM receives only a reduced projection (`TriageBundle`): truncated
  evidence, no raw tool output, capped at 150 findings. Its output is
  validated against the facts — unknown finding IDs, CVEs or evidence strings
  reject the whole insight — so the model cannot inject new truths.
- `internal/inference` abstracts the transport behind a `Client` interface;
  the bundled implementation speaks the OpenAI-compatible chat completions
  API (llama.cpp, vLLM, Ollama, ...).
- Provenance is recorded in `triage/manifest.json` (model, prompt version,
  input digest, temperature) and the cache reuses results when the input
  digest, model and prompt version are unchanged (`--force` bypasses it).

## Persistance, reprise et accès agents

- **Persistance par fichiers** : le manifest (`00_meta/manifest.json`) est aussi le store de checkpoints (statut + `input_hash` par module, écriture atomique). Pas de base SQLite : les runs restent lisibles, copiables et versionnables. Voir `docs/RESUME.md`.
- **Historique d'assets** (`internal/assets`) : `runs/<cible>/assets.jsonl`, append-only, écrit atomiquement en fin de run complet à partir du rapport consolidé (`internal/report`). `--incremental` installe un `modules.InputFocus` sur le `RunContext` ; nuclei, ffuf, katana et jssecrets lisent leur entrée via `RunContext.FocusedInput`, qui ne fait que retirer des lignes d'un artefact déjà filtré par le scope. Le digest du focus entre dans le hash d'entrée des checkpoints (`internal/orchestrator/checkpoint.go`). Voir `docs/INCREMENTAL.md`.
- **Scheduler** (`internal/scheduler`) : décorateur d'`Executor` (concurrence, req/s, budget de commandes, timeouts).
- **Événements** (`internal/events`) : bus typé en complément du DAG, scope vérifié en premier, `00_meta/events.jsonl`.
- **Découverte récursive** (`internal/discovery`, `--recursive`) : les artefacts du DAG sont émis comme événements (`DNS_NAME`, `OPEN_PORT`, `LIVE_URL`, `JS_URL`, `API_ROUTE`) ; des abonnés mettent en file des passes bornées (dnsx -> httpx, katana profondeur 1) exécutées après le DAG via l'`Executor` injecté et `AddArtifact`. Profondeur et budget bornés, hors-scope jamais sondé. Voir `docs/RECURSIVE.md`.
- **Preuves** (`internal/report/evidence.go`) : chaque finding porte `provenance`, `confidence`, `status` (`potential`/`version-match`/`validated`/`inconclusive`) et `evidence_items[]`, posés par le parseur du module producteur (additif, `omitempty`). Seul le module qui vérifie relève un statut (`jsverify` -> `validated`) ; triage, exports, MCP et API ne font que le lire. Voir `docs/EVIDENCE.md`.
- **Découverte récursive dans le rapport** : `report.GenerateReport` fusionne `07_recursive/` via les parseurs existants (scope : listes filtrées + re-vérification contre `effective-scope.txt`), donc `diff`, `export`, `triage` et l'historique d'assets voient les assets trouvés par `--recursive`.
- **Workflows** (`internal/workflows`) : compilés vers la sélection de modules d'un profil ; le DAG et le filtrage de scope restent inchangés.
- **Vulnintel** (`internal/vulnintel`) : cache NVD/KEV/EPSS, mis à jour uniquement par `scanforge intel update`.
- **MCP / API** : lecture des runs, scans actifs désactivés par défaut (`--allow-active` + fichier de scope strict, journal d'audit).
- **Secrets** : les secrets trouvés sur la cible restent en clair dans les findings (preuves) ; seuls les identifiants de l'opérateur sont masqués.
