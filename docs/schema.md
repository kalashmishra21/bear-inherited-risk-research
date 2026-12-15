# Output schema v1

Graph JSON fields:

| Field | Meaning |
|---|---|
| `schema_version` | Integer `1`. |
| `parser_version` | Version of this research parser. |
| `graph_source` | `npm-package-lock-v3`; a lockfile interpretation, not an installed-runtime SBOM. |
| `lockfile_sha256` | SHA-256 of exact input bytes. |
| `root_purl` | Exact application root name and version expressed as an npm pURL. |
| `include_dev` | Whether root development requirements were traversed. |
| `resolution_context` | `unspecified` by default; optional, required-field user-supplied context is labeled `user_supplied_unverified`. |
| `resolution_validity` | `not_checked`; dependency range satisfaction and native npm equivalence have not been verified. |
| `completeness` | `complete` when all traversed ordinary/optional requirements resolve and no reachable peer declarations are present; otherwise `partial`. This is a narrow edge-extraction status. |
| `nodes` | Every lockfile package table entry, including unreachable entries, with installed `path`, exact `name`, `version`, `purl`, and shortest observed `depth` or `null`. |
| `edges` | Reachable requirements with `from`/`to` installation paths, `requested_name`, and `scope` (`runtime`, `optional`, `development`). |
| `unresolved` | Missing targets or peer declarations, with source path, requested name and reason. |

Sharing JSON fields: `measure` is `observed_reachable_package_versions`; `sampled_roots` counts unique supplied IDs; `partial_roots` counts those with incomplete graph extraction; `shared_versions` lists package-version pURLs observed in at least two supplied roots, their `root_count`, and root IDs. This is not a weak-risk or shared-repository measure.

Evidence manifest v1 has `mappings`, `scorecards`, and `osv` arrays with source URLs, UTC retrieval times and response hashes. `fixture_kind` may be `SYNTHETIC_ONLY_NOT_OBSERVED`; otherwise the importer labels the input `OBSERVED_CLAIM_USER_SUPPLIED`. This label is a caller claim, not independent proof. See [evidence contract](evidence.md) for entry schemas and supported status values.

Single-root analysis v1 emits `q1`, `q2`, `osv`, `provenance`, `association_status`, `graph_completeness`, and `fixture_kind`. Q1's unit is a distinct mapped dependency repository; each check lists evaluated, inconclusive, missing, and below-threshold repository counts. Q2 reports the root threshold status and direct/transitive weak and unknown repository identities only when the root has an evaluated score above the exploratory root threshold. OSV's unit is a distinct reachable package version; complete, partial, and unknown query counts remain separate.

Cohort analysis v1 emits observed shared package versions and shared source repository identities across distinct supplied root IDs. For each shared repository it lists all root IDs, root IDs with a below-threshold score in that root's captured snapshot, and root IDs with unknown score evidence. It also lists partial and synthetic root IDs. A repository appearing in two roots can have different score evidence at different collection times.

Derived CycloneDX output uses schema version 1.6, one deterministic `bom-ref` per reachable installation instance, a root `metadata.component`, and dependencies among those refs. Native comparison output covers only direct production `name@version` pairs, not transitive edge equivalence.
