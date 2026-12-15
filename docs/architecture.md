# Architecture

`lockfile.py` reads raw npm lockfile bytes, validates a narrow v3 subset, retains installation-instance paths, walks reachable dependency requirements, and emits a deterministic graph. Its output includes the input SHA-256. The graph does not perform network access or package installation.

`shared.py` accepts previously generated graph JSON files with caller-supplied stable root IDs. It deduplicates package versions within each root before counting observed cross-root overlap. Incomplete graphs remain visible through `partial_roots`; counts may be lower bounds.

`capture.py` is an explicitly human-run, bounded public Scorecard/OSV acquisition helper. `evidence.py` replays saved Scorecard, OSV and optional exact-version npm metadata snapshots offline, checks hashes and identity bindings, and retains explicit missing, malformed, partial and user-supplied states. `analysis.py` computes offline single-root Q1/Q2 and OSV coverage summaries. `cohort.py` computes cross-root Q3 package-version and repository concentration without treating different Scorecard snapshots as interchangeable. `sbom.py` exports complete graphs to a derived CycloneDX 1.6 representation. No module installs packages, scans with Syft or ingests into GUAC.

`sampling.py` freezes a deterministic order from checksum-verified, complete GitHub Search pages; it never queries GitHub or labels a convenience sample representative. `graph_compare.py` compares directed package-version edges from separate lockfile, native npm, historical deps.dev, CycloneDX/Syft and origin-scoped GUAC views. Missing edges remain unknown and incomplete views retain partial status. `study.py` aggregates pinned offline root analyses into descriptive Q1–Q3 counts with root-level coverage; an empirical manifest rejects synthetic fixtures. Collection, installation, Syft scanning, GUAC ingestion and frame retrieval are human-run operations outside the offline pipeline.

`mapping_capture.py` is a separate bounded human-run exact npm version metadata collector. It does not execute package code. A body naming a different package or version becomes an unknown mapping, so Scorecard scores cannot be attributed through that mapping.

`frame_capture.py` is a bounded human-run GitHub Search snapshot collector; `screening.py` checks the predeclared candidate prefix and eligibility attrition without inspecting security outcomes. `dataset.py` replays checksum-bound graph/evidence pairs offline and generates one descriptive Q1–Q3 document. The method and ledger shape are in [sampling](sampling.md).

The model separates installed path identity, package-version pURL and source repository identity. See [evidence contract](evidence.md) and [interoperability](interoperability.md).
