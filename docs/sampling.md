# Frozen finite-frame pilot and eligibility ledger

The human-run `frame_capture.py` reads a predeclared JSON plan with `schema_version`, `snapshot_id`, public `seed`, and disjoint `strata`. Each stratum declares `id`, GitHub Search `query`, `target` eligible roots and `screening_cap` candidate repositories. It saves exact raw pages with HTTPS URL, UTC retrieval time and SHA-256, then calls the offline `sampling.py` validator. Any incomplete results, duplicate IDs, pagination drift or more than 1,000 reported results reject the frame. Search pages are not an atomic snapshot; inspect the retrieval window. A private ten-root cohort was captured on 2026-12-13; see the research report for limitations.

`selection.json` ranks repository numeric IDs deterministically within each stratum, before eligibility screening or security outcomes. The human-run `screening_capture` CLI screens its `full_order` prefix up to `screening_cap`, stopping when `target_eligible_roots` is reached. It copies the raw frame pages, pins each candidate commit, saves root manifests and parser output, and records every exclusion before security collection. Transport errors and frame drift stop screening rather than becoming exclusions. Optional `BEAR_GITHUB_TOKEN` is read only by human-run GitHub collectors and is never written to output files. The ledger structure is:

```json
{
  "schema_version": 1,
  "snapshot_id": "same-as-selection",
  "strata": [
    {"id": "same-stratum-id", "screened": [
      {"id": 123, "full_name": "owner/repo", "status": "excluded", "reason": "missing_root_lockfile", "pinned_commit": "40-lowercase-hex-characters"},
      {"id": 456, "full_name": "owner/other", "status": "eligible", "pinned_commit": "40-lowercase-hex-characters", "lockfile_sha256": "64-lowercase-hex-characters"}
    ]}
  ]
}
```

This is a **schema illustration**, not an observed frame or real Git SHA. The allowed exclusion reasons are `missing_root_lockfile`, `missing_root_package_json`, `unsupported_lockfile_format`, `workspace_or_link`, `root_identity_mismatch`, `root_manifest_lockfile_mismatch`, `inaccessible_pinned_commit`, `parser_unsupported_feature`, and `licensing_or_privacy_constraint`. `inaccessible_pinned_commit` may use `null` for `pinned_commit`; other reasons require the exact SHA. The ledger rejects extra outcome fields, including Scorecard results. `screening.py` reports achieved roots and attrition but does not independently verify the truth of each human-entered reason. Preserve captured HTTP responses, parser errors and file hashes separately.

For the initial pilot, a session-owned plan fixes two 2025 creation-month/current-star strata and five eligible roots per stratum with a 40-candidate screening cap. These narrow operational limits support feasibility and within-frame descriptive analysis only. They do not make the sample representative of npm or all GitHub projects. Root clustering and stratum selection must be handled before any uncertainty interval; do not estimate ecosystem prevalence from this pilot.

## Pinned offline dataset replay

After eligibility and evidence collection, prepare a dataset manifest inside the session-owned capture directory. The collector already stores each root graph and evidence manifest there, with raw response bodies beside its evidence manifest. Use stable GitHub repository numeric IDs as `root_id` values. The minimal format is:

```json
{
  "schema_version": 1,
  "sample_kind": "frozen_frame_empirical",
  "frame": {"path": "frame/frame.json", "sha256": "64-lowercase-hex-characters"},
  "selection": {"path": "selection.json", "sha256": "64-lowercase-hex-characters"},
  "eligibility_ledger": {"path": "eligibility-ledger.json", "sha256": "64-lowercase-hex-characters"},
  "eligibility_summary": {"path": "eligibility-summary.json", "sha256": "64-lowercase-hex-characters"},
  "root_threshold_exploratory": 7,
  "weak_threshold_exploratory": 5,
  "roots": [
    {
      "root_id": "github-repository-id",
      "graph": {"path": "roots/123/graph.json", "sha256": "64-lowercase-hex-characters"},
      "evidence_selection": {"path": "roots/123/evidence-selection.json", "sha256": "64-lowercase-hex-characters"},
      "evidence": {"path": "roots/123/evidence/manifest.json", "sha256": "64-lowercase-hex-characters"}
    }
  ]
}
```

The example uses placeholders and is **not executable data**. Compute SHA-256 from actual frozen files. The `dataset.py` CLI checks graph/evidence hashes, replays raw frame pages and the eligibility ledger, verifies each root's preselected package versions, replays Q1/Q2 and OSV, computes Q3 across distinct roots, and writes sorted JSON. The ledger reasons and underlying GitHub/lockfile observations remain human-supplied; inspect them before reporting results. It rejects synthetic fixtures in `frozen_frame_empirical` mode. `integration` mode permits synthetic fixtures and makes no empirical claim. A private ten-root dataset was replayed offline by the human contributor; public release remains pending.

Human-run command order from the repository root, using fresh output directories:

```bash
export PYTHONPATH=src
python3 -m bear_research.frame_capture FRAME_PLAN.json FRAME_DIR
python3 -m bear_research.screening_capture FRAME_DIR DATASET_DIR
python3 -m bear_research.pilot_capture prepare DATASET_DIR
python3 -m bear_research.pilot_capture collect DATASET_DIR ELIGIBLE_NUMERIC_ROOT_ID
python3 -m bear_research.dataset --prepare DATASET_DIR
python3 -m bear_research.dataset DATASET_DIR/dataset-manifest.json DATASET_DIR/dataset.json
```

Run `collect` once for every eligible root. `prepare` fixes at most 29 dependency-version pURLs per root before any Scorecard or OSV response is inspected. When there are more, a seeded, scope-balanced selection is used; Q1/Q2 outputs distinguish uncollected versions from failed mappings. Version-level Q3 sharing uses the whole observed graph, while repository-level Q3 sharing has the mapping coverage limitation. Preserve failed capture directories and use new snapshot IDs for retries.
