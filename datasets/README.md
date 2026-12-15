# Dataset status and provenance

A private, human-captured ten-root cohort exists in the session directory outside this repository. Its manifest and replay result are checksum-bound, but raw response provenance, licensing and public packaging remain under review. No empirical dataset is published here yet. `tests/fixtures` is a synthetic validation input and must not be counted as an observed application. Do not publish raw package archives or API dumps by default.

For each real graph, record a manifest row with root ID and repository URL, repository revision, lockfile source path and SHA-256, retrieval timestamp in UTC, npm/Node versions, operating system, architecture, registry context, install settings, parser version, graph output SHA-256, graph completeness, unresolved count, inclusion/exclusion decision and licensing basis. Keep Scorecard, OSV and repository association evidence in separate provenance records with their own timestamps and versions.

Preserve snapshots; create new IDs when inputs or transformations change. A public dataset requires human-run collection, schema validation, license and privacy review, checksums and a reproducibility replay before any research claim.

The saved example under `tests/fixtures/evidence` is explicitly `SYNTHETIC_ONLY_NOT_OBSERVED`; its sample URLs, timestamps and advisory ID are invented test inputs. It must never be counted as an observed Scorecard/OSV response or an empirical finding. Real evidence manifests should omit that fixture label only when a human has captured and checked the actual response bytes.
