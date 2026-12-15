"""Synthetic source-aware graph comparison oracles; unrun by the agent."""

from pathlib import Path
import unittest

from bear_research.graph_compare import (
    compare_views, cyclonedx_view, depsdev_view, guac_view, lockfile_view,
    npm_ls_view,
)
from bear_research.lockfile import resolve_lockfile
from bear_research.sbom import to_cyclonedx


FIXTURE = Path(__file__).parent / "fixtures" / "hoisted-nested-v3.json"


def package(purl):
    return {"namespaces": [{"names": [{"versions": [{"purl": purl}]}]}]}


class GraphCompareTests(unittest.TestCase):
    def setUp(self):
        self.graph = resolve_lockfile(FIXTURE.read_bytes())

    def test_depsdev_generic_graph_is_a_different_resolution_view(self):
        data = {
            "nodes": [
                {"relation": "SELF", "versionKey": {"system": "NPM", "name": "bear-synthetic-app", "version": "1.0.0"}},
                {"relation": "DIRECT", "versionKey": {"system": "NPM", "name": "a", "version": "1.0.0"}},
            ],
            "edges": [{"fromNode": 0, "toNode": 1, "requirement": "1.0.0"}],
        }
        generic = depsdev_view(data, self.graph["root_purl"])
        comparison = compare_views(lockfile_view(self.graph), generic)
        self.assertEqual("contextual_difference_observed", comparison["status"])
        self.assertEqual(1, comparison["common_edge_count"])
        self.assertGreater(comparison["only_in_reference_count"], 0)

    def test_missing_depsdev_graph_is_unknown_not_empty(self):
        result = compare_views(lockfile_view(self.graph), depsdev_view(None, self.graph["root_purl"]))
        self.assertEqual("not_comparable_missing_edges", result["status"])
        self.assertIsNone(result["only_in_reference_count"])

    def test_derived_cyclonedx_preserves_collapsed_version_edges(self):
        bom = to_cyclonedx(self.graph)
        view = cyclonedx_view(bom)
        result = compare_views(lockfile_view(self.graph), view)
        self.assertEqual(0, result["only_in_reference_count"])
        self.assertEqual(0, result["only_in_comparison_count"])
        self.assertEqual("derived_representation_agrees", result["status"])

    def test_missing_cyclonedx_dependency_entry_does_not_mean_no_dependencies(self):
        bom = to_cyclonedx(self.graph)
        root_ref = bom["metadata"]["component"]["bom-ref"]
        bom["dependencies"] = [item for item in bom["dependencies"] if item["ref"] != root_ref]
        view = cyclonedx_view(bom)
        comparison = compare_views(lockfile_view(self.graph), view)
        self.assertEqual("partial", view["status"])
        self.assertEqual(1, view["unrepresented_components"])
        self.assertIsNone(comparison["only_in_reference_count"])
        self.assertEqual("partial_observed_difference_only", comparison["status"])

    def test_guac_aggregate_with_two_versions_does_not_invent_cross_product(self):
        aggregate = {"namespaces": [{"names": [{"versions": [
            {"purl": "pkg:npm/a@1.0.0"}, {"purl": "pkg:npm/a@2.0.0"},
        ]}]}]}
        response = {"data": {"IsDependency": [
            {"origin": "file:///expected.cdx.json", "package": aggregate,
             "dependencyPackage": package("pkg:npm/b@1.0.0")},
            {"origin": "file:///other.cdx.json", "package": package("pkg:npm/a@1.0.0"),
             "dependencyPackage": package("pkg:npm/b@1.0.0")},
        ]}}
        view = guac_view(response, "file:///expected.cdx.json")
        self.assertEqual(1, view["ambiguous_edges"])
        self.assertEqual([], view["edges"])
        self.assertEqual("partial", view["status"])

    def test_unversioned_guac_edge_is_unknown(self):
        response = {"data": {"IsDependency": [{
            "origin": "file:///expected.cdx.json",
            "package": {"namespaces": [{"names": [{"versions": []}]}]},
            "dependencyPackage": package("pkg:npm/a@1.0.0"),
        }]}}
        view = guac_view(response, "file:///expected.cdx.json")
        self.assertEqual(1, view["unversioned_edges"])
        self.assertEqual([], view["edges"])

    def test_guac_nested_npm_identity_without_purl(self):
        source = {"type": "npm", "namespaces": [{"namespace": "@scope", "names": [
            {"name": "a", "versions": [{"version": "1.0.0"}]}
        ]}]}
        target = {"type": "npm", "namespaces": [{"namespace": "", "names": [
            {"name": "b", "versions": [{"version": "2.0.0"}]}
        ]}]}
        response = {"data": {"IsDependency": [{"origin": "file:///expected.cdx.json",
                                               "package": source, "dependencyPackage": target}]}}
        view = guac_view(response, "file:///expected.cdx.json")
        self.assertEqual([["pkg:npm/%40scope/a@1.0.0", "pkg:npm/b@2.0.0"]], view["edges"])

    def test_syft_without_metadata_root_keeps_observed_edges(self):
        bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {},
               "components": [
                   {"bom-ref": "a", "purl": "pkg:npm/a@1.0.0"},
                   {"bom-ref": "b", "purl": "pkg:npm/b@2.0.0"},
               ], "dependencies": [{"ref": "a", "dependsOn": ["b"]}]}
        view = cyclonedx_view(bom, source="syft")
        self.assertIsNone(view["root_purl"])
        self.assertEqual("partial", view["status"])
        self.assertEqual([["pkg:npm/a@1.0.0", "pkg:npm/b@2.0.0"]], view["edges"])

    def test_syft_synthetic_file_root_is_unknown_not_rejected(self):
        bom = {"bomFormat": "CycloneDX", "specVersion": "1.6",
               "metadata": {"component": {"bom-ref": "directory", "type": "file"}},
               "components": [{"bom-ref": "a", "purl": "pkg:npm/a@1.0.0"},
                              {"bom-ref": "b", "purl": "pkg:npm/b@2.0.0"}],
               "dependencies": [{"ref": "directory", "dependsOn": ["a"]},
                                {"ref": "a", "dependsOn": ["b"]}]}
        view = cyclonedx_view(bom, source="syft")
        self.assertIsNone(view["root_purl"])
        self.assertEqual("partial", view["status"])
        self.assertEqual(1, view["ambiguous_edges"])
        self.assertEqual([["pkg:npm/a@1.0.0", "pkg:npm/b@2.0.0"]], view["edges"])

    def test_partial_edge_view_cannot_prove_reference_only_edges(self):
        reference = lockfile_view(self.graph)
        partial = {"source": "syft", "context": "installed_observation", "root_purl": None,
                   "status": "partial", "edge_status": "observed", "edges": []}
        result = compare_views(reference, partial)
        self.assertEqual("partial_observed_difference_only", result["status"])
        self.assertIsNone(result["only_in_reference_count"])
        self.assertEqual(0, result["only_in_comparison_count"])

    def test_npm_ls_logical_edge_is_not_an_instance_path(self):
        native = {"name": "bear-synthetic-app", "version": "1.0.0", "dependencies": {
            "a": {"version": "1.0.0", "dependencies": {"shared": {"version": "1.0.0"}}},
            "b": {"version": "1.0.0"},
        }}
        view = npm_ls_view(native)
        self.assertIn(["pkg:npm/bear-synthetic-app@1.0.0", "pkg:npm/a@1.0.0"], view["edges"])
        self.assertEqual("logical_tree", view["context"])


if __name__ == "__main__":
    unittest.main()
