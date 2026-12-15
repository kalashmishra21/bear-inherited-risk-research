# Known limitations

- Supports only npm `package-lock.json` v3 with exact root name/version and ordinary registry-style package identities. Workspace links, local directory packages, git dependencies and older formats are rejected.
- Peer declarations are reported as unresolved, not modeled as ordinary edges. npm's actual peer placement needs comparison with native tooling.
- Optional requirements are represented even when an installation on a particular platform would omit them. Lockfile contents do not prove a package was installed or shipped.
- The graph does not check version-range satisfaction, package manifest consistency, registry integrity, install-script behavior or native npm tree equivalence. `resolution_validity` remains `not_checked`.
- Hoisted path search is an interpretation of npm layout; real lockfiles may expose unsupported cases. A successful parse is not sufficient evidence that every real edge was reconstructed correctly.
- Root application npm names are not verified source repository IDs. Cross-root sharing depends on human-supplied stable IDs.
- Scorecard and OSV support includes a bounded, human-run public acquisition helper and offline replay; no bulk collection or advisory-alias reconciliation is implemented. OSV continuation pages are replayed only when an ordered, checked page chain is supplied. Captured bytes and human-supplied timestamps are not independently attested. Missing security evidence remains unknown.
- npm metadata repository mapping is a publisher-supplied association, not source-to-artifact verification. Only a narrow set of GitHub URL forms is supported. Unpublished root applications may need an explicitly unverified manual association.
- Q1/Q2 outputs apply to a supplied root graph and exploratory thresholds. Q3 counts observed roots, with partial-graph and unmapped-version coverage shown. No representative sample, empirical dataset or prevalence estimate has been produced.
- Derived CycloneDX export is prepared but has not passed human schema validation. Syft observations and GUAC ingestion remain human-run interoperability procedures, not verified integrations.
