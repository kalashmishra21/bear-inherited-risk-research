"""Offline validation of a frozen-order npm lockfile eligibility ledger.

Eligibility is decided before Scorecard, OSV or graph-disagreement outcomes.
This checks order and declared reasons, not the truth of external observations.
"""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re


_SHA = re.compile(r"^[0-9a-f]{40}$")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_REASONS = {
    "missing_root_lockfile", "missing_root_package_json", "unsupported_lockfile_format",
    "workspace_or_link", "root_identity_mismatch", "inaccessible_pinned_commit",
    "root_manifest_lockfile_mismatch", "parser_unsupported_feature",
    "licensing_or_privacy_constraint",
}


def validate_screening(selection: dict, ledger: dict) -> dict:
    if (not isinstance(selection, dict) or not isinstance(ledger, dict)
            or selection.get("schema_version") != 1 or ledger.get("schema_version") != 1
            or selection.get("snapshot_id") != ledger.get("snapshot_id")
            or not isinstance(selection.get("strata"), list) or not isinstance(ledger.get("strata"), list)
            or len(selection["strata"]) != len(ledger["strata"])):
        raise ValueError("ledger must bind the frozen selection and all strata")
    result = []
    for planned, observed in zip(selection["strata"], ledger["strata"]):
        if not isinstance(planned, dict) or not isinstance(observed, dict) or planned.get("id") != observed.get("id"):
            raise ValueError("ledger stratum order differs from selection")
        screened = observed.get("screened")
        order = planned.get("full_order")
        cap = planned.get("screening_cap")
        target = planned.get("target_eligible_roots")
        if (not isinstance(screened, list) or not isinstance(order, list)
                or type(cap) is not int or type(target) is not int or len(screened) > cap):
            raise ValueError("ledger screen count exceeds frozen cap")
        eligible, reasons = [], Counter()
        for index, row in enumerate(screened):
            if (not isinstance(row, dict) or index >= len(order)
                    or row.get("id") != order[index].get("id")
                    or row.get("full_name") != order[index].get("full_name")
                    or row.get("status") not in {"eligible", "excluded"}):
                raise ValueError("screening must follow the frozen repository order")
            if row["status"] == "eligible":
                if (set(row) != {"id", "full_name", "status", "pinned_commit", "lockfile_sha256"}
                        or not isinstance(row["pinned_commit"], str) or not _SHA.fullmatch(row["pinned_commit"])
                        or not isinstance(row["lockfile_sha256"], str) or not _DIGEST.fullmatch(row["lockfile_sha256"])):
                    raise ValueError("eligible root requires pinned commit and lockfile hash")
                eligible.append({"id": row["id"], "full_name": row["full_name"],
                                 "pinned_commit": row["pinned_commit"], "lockfile_sha256": row["lockfile_sha256"]})
            else:
                if (set(row) != {"id", "full_name", "status", "reason", "pinned_commit"}
                        or row["reason"] not in _REASONS
                        or (row["pinned_commit"] is None and row["reason"] != "inaccessible_pinned_commit")
                        or (row["pinned_commit"] is not None and
                            (not isinstance(row["pinned_commit"], str) or not _SHA.fullmatch(row["pinned_commit"])))):
                    raise ValueError("excluded root requires a predeclared reason and pinned commit")
                reasons[row["reason"]] += 1
            if len(eligible) >= target and index != len(screened) - 1:
                raise ValueError("screening continued after reaching target eligible count")
        result.append({"id": planned["id"], "target_eligible_roots": target,
                       "screening_cap": cap, "screened_repositories": len(screened),
                       "achieved_eligible_roots": len(eligible), "eligible_roots": eligible,
                       "exclusions_by_reason": dict(sorted(reasons.items())),
                       "target_met": len(eligible) == target,
                       "screening_complete": len(eligible) == target or len(screened) == min(cap, len(order))})
    return {"schema_version": 1, "snapshot_id": selection["snapshot_id"],
            "measure": "declared_eligibility_and_attrition_not_security_outcomes",
            "strata": result}


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate a frozen-order eligibility ledger")
    parser.add_argument("selection", type=Path)
    parser.add_argument("ledger", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    selection_raw, ledger_raw = args.selection.read_bytes(), args.ledger.read_bytes()
    result = validate_screening(json.loads(selection_raw), json.loads(ledger_raw))
    result["provenance"] = {"selection_sha256": sha256(selection_raw).hexdigest(),
                            "ledger_sha256": sha256(ledger_raw).hexdigest()}
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
