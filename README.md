# Lockfile instance graphs for inherited-risk research

This repository contains independent exploratory research related to the OpenSSF BEAR mentorship objectives. It is not an officially approved OpenSSF implementation unless explicitly confirmed by project maintainers.

## Research question

Can an application-pinned lockfile provide more reproducible dependency-edge evidence for inherited-risk studies than a generic precomputed package-version graph? [deps.dev announced](https://blog.deps.dev/graph-deprecation/) that it will stop generating new resolved dependency graphs for newly published npm, Cargo, Maven and PyPI versions starting 2026-12-14. This prototype extracts an npm v3 lockfile's installation-instance graph offline. It does not establish the hypothesis empirically.

The broader BEAR questions concern Scorecard check gaps (Q1), inherited weak signals (Q2), and shared weak dependencies (Q3). This version provides an offline graph extractor, saved Scorecard and OSV evidence replay, an explicitly evidenced npm package-to-repository mapping option, exploratory single-root metrics, and observed cross-root concentration. The human contributor captured a private Axios integration control and a frozen ten-root cohort. The cohort supports descriptive Q1 and Q3 observations, while Q2 remains inconclusive because every root Scorecard request returned HTTP 404. No ecosystem prevalence is estimated.

## Current scope

- Parse an application `package-lock.json` with `lockfileVersion: 3` and an exact root name/version.
- Preserve each `node_modules` path, package version and dependency edge; resolve hoisted and nested installation paths by searching ancestor `node_modules` directories.
- Report shortest observed depth from the application root. Root development edges are excluded by default and can be included explicitly. Optional requirements are included; missing targets are recorded.
- Reject linked/workspace entries and unsupported package identities rather than return an empty graph. Record peer declarations as unresolved because their constraint semantics are not equivalent to ordinary dependency edges.
- Emit sorted JSON with schema version, lockfile SHA-256, graph completeness and unresolved requirements.
- Count observed reachable package versions shared by two or more explicitly identified sampled roots, with incomplete-root coverage shown.
- Capture a small explicit set of public Scorecard and OSV responses through a human-run helper; replay checksummed snapshots offline. Preserve inconclusive checks, pagination, unavailable snapshots and unverified associations as distinct states.
- Calculate exploratory Q1/Q2 metrics and cross-root Q3 concentration using documented denominators. Export a complete graph as a derived CycloneDX 1.6 document for human schema validation.
- Freeze deterministic candidate order from complete checksum-verified GitHub Search pages before outcome collection; compare source-specific graph views offline; aggregate pinned Q1–Q3 root reports with missingness retained.

See [architecture](docs/architecture.md), [methodology](docs/methodology.md), [sampling](docs/sampling.md), [schema](docs/schema.md), [evidence contract](docs/evidence.md), [interoperability](docs/interoperability.md), [limitations](docs/limitations.md), and [reproducibility](docs/reproducibility.md).

## Install and run locally

Python 3.11 or newer is required. The offline parser has no runtime dependencies. From this repository root, in bash:

```bash
export PYTHONPATH=src
python3 -m bear_research.cli tests/fixtures/hoisted-nested-v3.json /tmp/bear-graph.json
python3 -m unittest discover -s tests -p 'test_*.py'
```

The fixture is **synthetic**. The command above is for human validation; no agent-run tests or experiments have been performed. To parse a real committed application lockfile, substitute its path and record the context described in [reproducibility](docs/reproducibility.md). Do not interpret a successful parse as proof of the actually installed runtime inventory.

For a Q3 sharing comparison, create a JSON manifest with stable, distinct application IDs and graph paths relative to the manifest:

```json
{"roots":[{"id":"example-project-a","graph":"graph-a.json"},{"id":"example-project-b","graph":"graph-b.json"}]}
```

Then run `python3 -m bear_research.shared manifest.json shared.json`. The result counts **observed package versions across supplied roots**. It cannot identify shared source repositories or weak security signals without additional validated evidence.

For offline evidence replay, supply a graph and the saved response manifest described in the [evidence contract](docs/evidence.md):

```bash
python3 -m bear_research.analysis graph.json evidence-manifest.json analysis.json
python3 -m bear_research.cohort cohort-manifest.json cohort.json
python3 -m bear_research.sbom graph.json derived.cdx.json
```

The cohort manifest supplies distinct root IDs and paths to each root's graph and evidence manifest. The CycloneDX command rejects partial graphs. Human-run validation passed all 93 offline tests under Python 3.13.5 and Python 3.11.18. The frozen cohort replay was byte-identical, and the Python wheel build succeeded. Remote CI results remain subject to verification.

The human-run `bear_research.mapping_capture` CLI can collect up to 30 exact-version npm metadata assertions into a new snapshot directory. `bear_research.capture` then collects bounded Scorecard and OSV evidence for the same selected pURLs. For a multi-root pilot, `frame_capture`, `screening_capture`, `pilot_capture` and `dataset` retain the raw search frame, pinned source files, preselected dependency versions, response snapshots and checksum-bound analysis. See [sampling](docs/sampling.md) for the command order. The agent has not run live collection.

## Dataset and results

The saved human-run cohort is private, checksum-bound, and replayed offline. It contains 10 frozen eligible roots, 1,819 dependency-version observations, and 188 complete OSV query observations. Six graphs are partial due to unresolved peer declarations; all ten root Scorecard requests returned HTTP 404. [Research report](reports/research-report.md) gives Q1–Q3 denominators and limitations. `tests/fixtures` contains synthetic regression inputs only. [Dataset guidance](datasets/README.md) defines provenance and publication requirements. No public empirical dataset is available yet.

## Verified experimental results

Human-run validation completed on 2026-12-15.

| Validation | Result |
|---|---|
| Offline regression tests | 93/93 passed |
| Python runtime validation | 3.11.18 and 3.13.5 |
| Frozen dataset replay | Byte-identical |
| Frozen empirical roots | 10 |
| Dependency-version observations | 1,819 |
| Native npm reference edge agreement | 38/38 |
| GUAC reference edge preservation | 38/38 |
| Additional GUAC root relationships | 22, all transitively reachable |
| deps.dev common edges | 21 of 38 reference edges |
| deps.dev edge Jaccard similarity | 36.21% |
| Root Scorecard availability | 0/10 |

The derived CycloneDX 1.6 SBOM was successfully ingested
by GUAC v1.1.0. The Syft CycloneDX 1.7 document failed
ingestion despite collector exit code 0.

These are control-specific observations, not universal
tool accuracy rankings. Q2 remains inconclusive.
The private empirical dataset is not distributed.

See the [research report](reports/research-report.md)
for methodology, interpretation and limitations.

## Future work

Extend the native npm comparison beyond the private Axios control, recording platform and install flags for each root. Investigate peer, workspace and alias exclusions, and compare lockfile graphs to time-pinned generic graphs with explicit coverage denominators. The pinned Axios control was evaluated using native npm, deps.dev, Syft v1.57.2 and GUAC v1.1.0. Broader interoperability, peer resolution and cross-platform behavior require further investigation.

## References and license

- [npm package-lock specification](https://docs.npmjs.com/files/package-lock.json/)
- [deps.dev dependency graph retirement announcement](https://blog.deps.dev/graph-deprecation/)
- [OpenSSF BEAR Working Group](https://github.com/ossf/wg-bear)

Code is offered under the repository's Apache-2.0 [LICENSE](LICENSE). Synthetic fixtures were authored for this prototype. No code was copied from the official BEAR repository or another contributor's pilot. AI assistance was used to prepare the local prototype and documentation; the human contributor must inspect and validate them before any publication.
