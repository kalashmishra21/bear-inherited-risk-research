# Lockfile graphs and inherited supply chain signals: an exploratory npm study

Status: **offline empirical replay and control interoperability validated; external provenance review pending**. Retrieved and reviewed 2026-12-15 UTC. This is independent research related to the OpenSSF BEAR mentorship, without maintainer approval or endorsement.

## Abstract

An application lockfile preserves a particular dependency resolution context that a generic package-version graph does not. This study implements an npm lockfile v3 installation-instance graph and combines it with separately captured repository, OpenSSF Scorecard, and OSV evidence. A frozen, narrow GitHub Search cohort yielded ten eligible roots after 39 candidates were screened. Offline replay found 1,819 reachable dependency-version observations and 188 complete OSV queries. Scorecard data support descriptive check-gap and shared-repository results, but all ten root Scorecard requests returned HTTP 404. The well-scored-root question is therefore unanswered. Six graphs remain partial because peer declarations were not inferred as ordinary edges. A separate Axios control was evaluated using native npm, deps.dev, Syft and GUAC on 2026-12-15.

## Motivation and research questions

The [BEAR mentorship announcement](https://openssf.org/blog/2026/12/04/apply-now-openssf-winter-spring-2027-mentorship-opportunities/) asks which Scorecard checks show gaps (Q1), whether well-scored roots inherit weak dependency signals (Q2), and whether risk concentrates in shared dependencies (Q3). [deps.dev announced on 2026-12-04](https://blog.deps.dev/graph-deprecation/) that new resolved graphs for npm, Cargo, Maven and PyPI versions would stop on 2026-12-14. Historical API graphs remain until 2027-05-20; direct requirements remain available. Its stated concern is that generic resolution may differ from an application's actual context.

The technical hypothesis is that a pinned lockfile provides more auditable application-specific edges for these questions. The separate Axios control demonstrates contextual graph differences, but does not establish universal accuracy improvement or same-context agreement across the cohort.

## Related work and contribution

[BEAR PR #40](https://github.com/ossf/wg-bear/pull/40) and the [independent inherited-risk pilot](https://github.com/the-prince-oss/bear-inherited-risk-pilot) already explore dependency risk; [BEAR issue #44](https://github.com/ossf/wg-bear/issues/44) discusses stratified sampling. [BEAR issue #56](https://github.com/ossf/wg-bear/issues/56) reports Syft and GUAC reconciliation concerns. This work's narrower contribution is a checksummed, offline application-lockfile instance graph connected to a frozen eligibility ledger and evidence states. It does not claim a novel dependency resolver, sampling theory, or GUAC finding. The earlier novelty screen is a private recovery record and is not part of this report's publication package.

PR #40 was still open and received new commits on 2026-12-14 when checked on 2026-12-15. The updated PR description was reviewed on 2026-12-15 and establishes substantial research overlap. A complete file-level novelty review remains outstanding; no exclusive novelty claim is made.

Schueller and Wachs (2024) [model correlated social and dependency-network risk in Rust](https://journals.sagepub.com/doi/full/10.1177/26339137241231912). Their ecosystem-level simulation asks a different question from this application-lockfile evidence study, but it reinforces why shared repositories and roots should not be treated as independent observations. The [ACM Queue article *The Surprise of Multiple Dependency Graphs*](https://queue.acm.org/detail.cfm?id=3723000) describes resolution-context variation that motivates the lockfile comparison. Neither paper validates this cohort's measurements.

## Method and implementation

The unit for Q1 is a root by distinct mapped dependency repository by check; Q2 is a root application; Q3 is a distinct root by package version or source repository. Installation paths remain separate during graph construction, then duplicate package versions and repositories are collapsed for the relevant metric. Root development requirements are excluded by default. Optional requirements are included. Peer declarations remain unresolved because their constraint semantics do not establish a normal dependency edge. The parser records graph completeness. Repository mappings come from exact npm version metadata, while each root uses its pinned GitHub identity. These publisher assertions are not artifact provenance.

The frozen finite frame uses two disjoint current-star bands among GitHub repositories created in January 2025. Its deterministic order and eligibility ledger were fixed before security evidence capture. The bands each reached five eligible roots after screening 22 and 17 candidates respectively. This is an operational feasibility sample, not a representative sample of npm, GitHub, or open source. The cohort's ten root IDs and source hashes are in the private manifest described below. Exploratory thresholds are root Scorecard at least 7 and dependency repository Scorecard below 5. A Scorecard score is a signal, not a probability of compromise. No uncertainty interval is reported for this small, selected frame.

The pipeline lives in `src/bear_research`; `docs/schema.md`, `docs/evidence.md`, and `docs/reproducibility.md` specify its output and replay contracts. The CI workflow runs an offline Python 3.11 regression suite. Human-run offline validation passed all 93 tests under Python 3.13.5 and Python 3.11.18. Subsequent documentation and packaging changes preserved the validated Python source and tests.

## Experimental setup and dataset

The preserved human-run cohort is `bear-sessions/session-20261213T005103Z/experiments/cohort-resume-20261213T164121Z/cohort/` in the local workspace. The saved `dataset-manifest.json` binds frame, selection, ledger, graphs, evidence manifests and raw response bodies by SHA-256; `dataset-results.json` is the offline replay. `sha256sums.txt` verified all listed files on 2026-12-15. This session directory is not a public dataset. The output labels itself `frozen_frame_empirical`, while the nested study marks the supplied observations as user supplied and unverified. Raw GitHub Search responses and external API bodies require human provenance review and a licensing/publication decision. Synthetic tests under `tests/fixtures` are separate.

An Axios integration case is preserved separately under `experiments/pilot-20261213T160920Z/`. It is not a selected cohort root and must not be pooled with the ten-root results. Native npm comparisons exist for cohort roots but require context review. Separate Axios interoperability runs were validated on 2026-12-15.

## Results

### Q1: Scorecard check gaps

The offline replay counted 141 eligible root–dependency-repository observations for each check. The table gives low-score counts against **evaluated** denominators at the exploratory threshold of 5; inconclusive and missing results are excluded from that denominator.

| Check | Low / evaluated | Inconclusive | Missing |
| --- | ---: | ---: | ---: |
| CII-Best-Practices | 140 / 141 | 0 | 0 |
| Fuzzing | 136 / 140 | 1 | 0 |
| SAST | 102 / 137 | 4 | 0 |
| Branch-Protection | 97 / 108 | 33 | 0 |
| Code-Review | 95 / 141 | 0 | 0 |
| Maintained | 81 / 141 | 0 | 0 |

These are repeated root–repository observations, not 141 distinct global repositories. Scorecard scan versions are mixed, with 105 observations from v5.7.0 and others from older versions. Checks with small or missing denominators cannot be ranked against these without qualification. In particular, CI-Tests had 7 low scores among 20 evaluated and 121 missing observations. The table describes saved responses only; it does not estimate ecosystem frequency.

### Q2: well-scored roots and inherited weak signals

All ten frozen-root Scorecard requests in the saved manifests returned HTTP 404, with no response body. Root mapping is bound to the frozen GitHub IDs, so the saved evidence identifies **missing public Scorecard results**, not a replay schema failure or an observed identity mismatch. The replay classifies all ten roots as `unknown_scorecard`; zero roots are evaluable as well-scored. Its zero `observed_weak_roots` therefore means *no Q2 denominator*, not evidence of no inherited risk. Seven roots have unmapped dependency versions, and six graphs are partial. Root-score recovery must preserve the frozen cohort and create a new, separately timestamped evidence snapshot.

The separate Axios integration control has a root score of 7.4 and 13 observed dependency repositories below 5, two direct and eleven transitive. Eight other dependency repositories lacked usable Scorecard results. This is one convenience case, not a frequency estimate for Q2. Its 25 exact dependency versions had complete OSV queries with no returned matches at capture time; that does not establish safety.

### Q3: shared dependencies and repositories

The replay found 191 package versions and 20 mapped repositories appearing in at least two of the ten roots. Seven shared repositories had an observed below-5 Scorecard result in both affected roots, each with two affected roots. Examples include `github.com/chalker/safer-buffer`, `github.com/greensock/gsap`, and `github.com/motdotla/dotenv`. These are concentration signals, not confirmed vulnerabilities. Missing mapping and scores can undercount sharing and weak-signal overlap. The 188 complete OSV queries cover 188 / 1,819 root-level dependency-version observations; 1,631 observations have unknown OSV query state. Do not generalize a no-match response beyond its queried package version and time.

## Native tools and interoperability

The parser's six partial root graphs contain only `peer_requirement_not_inferred` unresolved records. Some contain hundreds of such declarations. The existing native npm logical comparisons describe a different graph representation and do not independently establish that every peer declaration is a resolved installation edge. The Axios control includes a completed Syft scan and verified GUAC ingestion of the derived CycloneDX 1.6 document. Independent CycloneDX schema validation remains outstanding. The control is separate from the cohort.

## Coverage, uncertainty and threats to validity

The sample is selected from GitHub Search and filtered by root npm lockfile compatibility. Search pagination is not an atomic snapshot; current stars and language classification can change. A small finite frame and correlated projects preclude an ecosystem prevalence estimate. Package and repository identities are different units. npm metadata repository fields may be stale or inaccurate. Scorecard scan dates and versions vary; Scorecard HTTP 404 may reflect unsupported or unscanned roots. OSV coverage is sparse, and no advisory match is not proof of safety. Partial peer semantics and resolution environment can alter reachable edges. Neither the derived SBOM nor a generic deps.dev graph is an installed-runtime observation.

## Reproduction and conclusion

From a preserved cohort directory, a human should verify `sha256sums.txt`, inspect raw response provenance, then replay `python3 -m bear_research.dataset cohort/dataset-manifest.json NEW_OUTPUT.json` with `PYTHONPATH` pointing to the research worktree's `src`. Compare the new output's SHA-256 with the saved result, retaining a separate output path. The full human-only command pack is in the private session's `commands.sh`; default CI does not call live APIs.

The cohort demonstrates a reproducible offline route from pinned npm lockfiles to descriptive Q1 and Q3 observations, with material missingness. Q2 remains inconclusive because root scores are unavailable. The Axios control establishes observed contextual graph differences and version-specific interoperability outcomes. Universal accuracy superiority remains unproven.

## References

- [OpenSSF mentorship announcement, 2026-12-04](https://openssf.org/blog/2026/12/04/apply-now-openssf-winter-spring-2027-mentorship-opportunities/)
- [OpenSSF BEAR contribution guidance](https://github.com/ossf/wg-bear/blob/main/CONTRIBUTING.md)
- [deps.dev graph retirement announcement, 2026-12-04](https://blog.deps.dev/graph-deprecation/)
- [npm package-lock.json documentation, CLI v11](https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json/)
- [deps.dev API v3](https://docs.deps.dev/api/v3/)
- [OSV API](https://google.github.io/osv.dev/api/)
- [BEAR PR #40](https://github.com/ossf/wg-bear/pull/40), [issue #44](https://github.com/ossf/wg-bear/issues/44), [issue #56](https://github.com/ossf/wg-bear/issues/56)
- [Independent inherited-risk pilot](https://github.com/the-prince-oss/bear-inherited-risk-pilot)
- [Schueller and Wachs, *Modeling interconnected social and technical risks in open source software ecosystems*, 2024](https://journals.sagepub.com/doi/full/10.1177/26339137241231912)
- [*The Surprise of Multiple Dependency Graphs*, ACM Queue, 2025](https://queue.acm.org/detail.cfm?id=3723000)


## Final human validation — 2026-12-15

This section supersedes earlier pending execution statuses.
It does not remove the methodological limitations of the study.

### Software validation

- Python 3.11.18: 93 offline tests passed.
- Python 3.13.5: 93 offline tests previously passed.
- Python package wheel successfully built.
- Frozen cohort replay was byte-identical to the saved result.
- Source and evidence checksum validation passed.

### Empirical cohort

- 39 candidates screened; 10 eligible roots selected.
- 1,819 dependency-version observations.
- 188 complete OSV queries.
- 191 shared package versions and 20 shared mapped repositories.
- Four graphs were complete within the supported parser scope.
- Six graphs were partial.
- All 417 unresolved declarations concerned peer requirements.

### Scorecard coverage

All ten root repositories were mapped through the frozen
GitHub sampling frame. All ten recorded Scorecard HTTP
responses were 404, with no numerical root scores available.

The saved records establish HTTP status and request
association, but do not contain response bodies.

Q2 remains inconclusive. Missing scores must not be
interpreted as zero inherited risk.

### Axios interoperability control

The pinned Axios 1.22.0 lockfile produced 26 reachable
package-version nodes and 38 normalized dependency edges.

- Native npm: all 38 reference edges were observed.
- deps.dev: 21 common edges, 17 lockfile-only edges and
  20 deps.dev-only edges.
- Jaccard edge similarity: 21/58, approximately 36.21%.
- Syft v1.57.2: partial comparison with unknown root identity.
- GUAC v1.1.0: derived CycloneDX 1.6 ingestion succeeded.
- GUAC preserved all 38 reference edges.
- 68 raw GUAC records normalized to 60 unique edges.
- All 22 additional root relationships were transitively
  reachable in the original reference graph.
- Exact GUAC dependency-type classification remains unverified.
- Syft CycloneDX 1.7 ingestion failed despite collector exit 0.

The Axios control is separate from the ten-root cohort.

### Interpretation and prior work

The observed differences demonstrate the importance of
dependency graph context, scope and representation.

They do not establish universal accuracy superiority of
the lockfile parser.

The CycloneDX compatibility failure reproduces known prior
work and is not claimed as a novel discovery.

BEAR PR #40 contains substantial overlapping research.
This prototype is independent complementary research.

### Remaining limitations

- Root Scorecard availability prevents evaluation of Q2.
- Peer dependency resolution remains unsupported.
- Syft comparison remains partial.
- GUAC relationship semantics require further verification.
- Dataset provenance and redistribution licensing require review.
- No ecosystem-wide prevalence or exploitability claim is made.
