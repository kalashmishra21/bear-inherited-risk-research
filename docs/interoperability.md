# SBOM and knowledge-graph interoperability

`python3 -m bear_research.sbom graph.json derived.cdx.json` exports a **complete** lockfile-derived graph as CycloneDX 1.6 JSON. The root is `metadata.component`; reachable dependency instances are `components`; the `dependencies` array retains directed installation-instance edges. Repeated installed instances of one package version receive different deterministic `bom-ref` values, while retaining the same pURL. The lockfile SHA-256 and install paths are properties. No timestamp or serial number is generated, so identical graph bytes yield identical derived BOM bytes. Partial graphs are rejected to prevent an incomplete edge set from looking complete.

This derived BOM describes a lockfile interpretation, not packages observed in an installed environment. A human can separately run Syft on a controlled installation and save its native CycloneDX JSON as an **observation**. Keep its source, tool version, platform, install flags, and SHA-256 separate from the derived BOM. Compare package versions and edges only after accounting for optional dependencies, development dependencies, peers, platform conditions, and tool-specific graph semantics.

Human validation sequence after the offline exporter tests pass:

1. Validate the derived document against the official CycloneDX 1.6 JSON schema with a human-installed validator. Check that all `ref` and `dependsOn` values resolve to a component or `metadata.component`.
2. On a controlled npm installation with lifecycle scripts disabled, run a human-approved Syft scan, retaining its raw output and context. Never merge that observation into the lockfile graph by default.
3. If GUAC is available and authorized for local use, ingest the two SBOMs as separate sources, following the GUAC `guacone collect files <path>` procedure. Inspect package versions and dependency edges against the original JSON. Record GUAC version, ingest time, source hashes, and any graph differences. Scorecard and OSV evidence require their own separate, verified ingestion path; this exporter does not encode them.

No Syft scan, schema validation, GUAC ingestion, or comparison experiment has been run by the agent. No equivalence claim or GUAC result is available.

Offline adapter: `python3 -m bear_research.graph_compare graph.json comparison.json --derived-cdx derived.cdx.json --depsdev historical.json --npm-ls native-logical.json --syft-cdx syft.cdx.json --guac-export guac.json --guac-origin file:///absolute/sbom/path`. Omit unavailable inputs. It binds each supplied file by SHA-256 and reports package-version edges. A Syft BOM without an npm `metadata.component`, including a synthetic directory/file root, retains observed npm component edges with unknown root identity. A BOM with no `dependencies` array has unknown edge coverage, even if components are listed. An incomplete source cannot establish absence of an edge: its opposing source's exclusive-edge count is null. GUAC exports must be restricted to an exact ingested document origin; unversioned and multi-version aggregate package endpoints remain ambiguous instead of generating invented edge cross-products. GUAC GraphQL package versions may be reconstructed from npm type, namespace, name and exact version when no pURL field is present. Keep the native npm logical tree and lockfile installation paths distinct.

The pinned human-run procedure and exact source commands are in the session's `experiments/axios-26fd9fd43a0c8690/HUMAN_RUN.md`. The adapter's synthetic regression tests are included in a saved human-run 93-test offline PASS log. Real cohort native logical comparisons were captured, but still need context review. Human validation was completed on 2026-12-15.

### Observed interoperability results

The integration control used Axios 1.22.0 at revision
`26fd9fd43a0c8690341a4254abcd60649c27e9c2`.

- Lockfile reference: 26 reachable package-version nodes and 38 edges.
- Native npm: all 38 reference edges observed.
- deps.dev: 21 common, 17 reference-only and 20 comparison-only edges.
- Syft v1.57.2: partial graph observation with unknown root identity.
- GUAC v1.1.0: derived CycloneDX 1.6 ingestion succeeded.
- GUAC preserved all 38 reference edges.
- 68 raw GUAC records normalized to 60 unique edges.
- All 22 additional root relationships were transitively reachable.
- Exact GUAC dependency-type classification remains unverified.
- Syft CycloneDX 1.7 ingestion failed despite collector exit code 0.

The control does not establish ecosystem prevalence,
universal parser accuracy or a novel compatibility defect.

Raw empirical evidence remains private.
