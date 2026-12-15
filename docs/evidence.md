# Offline evidence contract (schema v1)

`bear_research.evidence` reads a graph and a local manifest. It makes no HTTP requests. A person captures API responses separately, stores their exact bytes, records retrieval times, and supplies SHA-256 digests. The importer checks response bytes and package/repository identities before analysis. A valid checksum proves local replay integrity; it does not prove that a server supplied those bytes.

The manifest has `schema_version: 1` and arrays `mappings`, `scorecards`, `osv`. Empty arrays mean **no evidence supplied**, not a negative security finding. Paths to response bodies are relative to the evidence manifest and must stay within its directory.

For a bounded human-run acquisition, `python3 -m bear_research.capture graph.json snapshot-dir/mappings.json snapshot-dir --purl pkg:npm/a@1.0.0` accepts 1–30 explicit reachable pURLs, looks up mapped repositories' Scorecards, and queries OSV for the selected versions. `mappings.json` is `{"mappings":[...]}` and lives in the new snapshot directory, alongside any raw npm metadata bodies referenced by verified mappings. The helper writes a new `manifest.json` and refuses to overwrite one. It uses 15-second HTTP timeouts, three attempts with bounded backoff for transport errors, 429 and selected server errors, a 2 MiB response limit, and at most four OSV pages per selected version. Any remaining continuation token keeps the result partial. It does not fetch npm metadata automatically or claim that its selected versions are representative. The user must run and inspect this network collection; no agent collection has occurred.

The separate human-run command `python3 -m bear_research.mapping_capture graph.json snapshot-dir --purl pkg:npm/a@1.0.0` prepares `mappings.json` from exact-version npm registry responses. A matching name, version and parseable GitHub repository claim creates a `mapped` entry that the offline importer checks again against the saved response hash. A missing, conflicting or unusable response stays `unknown`; it never silently borrows a repository from another version. The mapping remains a publisher assertion and may be stale or incorrect. The human contributor previously validated its focused tests; later research edits require fresh validation.

## Package to repository mapping

For a published npm package, a mapping can use a captured exact-version registry response:

```json
{
  "purl": "pkg:npm/a@1.0.0",
  "status": "mapped",
  "repository": "github.com/example/a",
  "method": "npm_version_metadata",
  "source_url": "https://registry.npmjs.org/a/1.0.0",
  "retrieved_at_utc": "2026-12-13T01:00:00Z",
  "http_status": 200,
  "body_path": "raw/npm-a-1.0.0.json",
  "body_sha256": "<64 lowercase hex digits>"
}
```

The captured body must contain matching `name`, `version`, and a repository URL naming the expected GitHub owner/repo. `git+https://github.com/owner/repo.git`, `https://github.com/owner/repo`, and `git@github.com:owner/repo.git` are supported. A registry metadata association is still a *package publisher's claim* about the source repository; it does not prove that the published tarball was built from that repository or commit. Root applications may lack a published npm version. Their user-supplied mapping requires `method`, `source_url`, `retrieved_at_utc`, and `source_sha256`, and remains `user_supplied_unverified`. Use `unknown` or `ambiguous` instead of guessing.

## Scorecard snapshots

For each mapped repository, use `https://api.scorecard.dev/projects/github.com/owner/repo`. A `200` entry carries `http_status`, `source_url`, `retrieved_at_utc`, `body_path`, and `body_sha256`. Non-200 entries omit body fields and become `unavailable`; `http_status: null` with a nonempty `transport_error` records a network failure, not a fictional HTTP response. A body whose repository differs from the manifest becomes `malformed`. A Scorecard aggregate or check score of `-1` is inconclusive. A missing check list is distinct from an empty list and from an evaluated check. Q1 uses one observation per distinct mapped dependency repository per root, with per-check evaluated, inconclusive, and missing denominators. Output provenance retains the Scorecard result date, version and repository commit when present. The prototype does not apply an age cutoff; the researcher must inspect score age and report sensitivity before temporal claims. Scorecard measures repository practices; it is not a vulnerability count or calibrated compromise probability.

## OSV snapshots

For a versioned pURL, use a captured `POST https://api.osv.dev/v1/query` with `request: {"package":{"purl":"<same pURL>"}}` in the manifest. `200` bodies with `vulns` yield distinct OSV IDs. An empty successful response means no advisory matched *that query at that time*; it does not establish safety. A `next_page_token` marks the response `partial`, and a zero count from that page is not a complete negative. To replay continuation pages, use an `osv` entry with `purl` and `pages`, an ordered array of 1–32 page entries carrying the same response provenance fields. Page 1 has the base `request`; page 2 adds `"page_token":"<page 1 next_page_token>"`, and so on. The importer rejects broken or repeated token chains and deduplicates OSV IDs across captured pages. A terminal page without a token is required for `complete`. Advisory alias reconciliation is not implemented. Non-200, malformed, and missing snapshots remain explicit unknown states. Do not interpret duplicate aliases as distinct vulnerabilities.

Run `python3 -m bear_research.analysis graph.json evidence-manifest.json analysis.json` for single-root Q1/Q2 and OSV coverage. Thresholds `--root-threshold 7` and `--weak-threshold 5` are exploratory defaults. The output records graph and manifest hashes and response provenance. Run `python3 -m bear_research.cohort cohort-manifest.json cohort.json` for Q3 across distinct sampled roots. Its manifest contains `{"roots":[{"id":"stable-root-a","graph":"graph-a.json","evidence":"evidence-a.json"}]}`; paths are relative to that manifest. The Q3 repository result shows which root snapshots observed a score below the exploratory threshold and which lacked an evaluated score. It never silently selects one snapshot as canonical for all roots.

All included roots and evidence must be selected under a documented sampling rule before drawing prevalence conclusions. Partial graphs and unmapped versions can undercount shared dependencies. The package version and repository units must remain separate.
