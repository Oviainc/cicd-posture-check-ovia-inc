#!/usr/bin/env python3
"""Offline unit tests for cicd_posture_check.

Run with: python3 -m unittest test_cicd_posture_check -v
Standard library only. No network access.
"""

import contextlib
import io
import json
import os
import tempfile
import unittest

import cicd_posture_check as checker

HERE = os.path.dirname(os.path.abspath(__file__))


def results_by_check(inv):
    return {r["check"]: r for r in checker.check_inventory(inv)}


def severities(result):
    return [f["severity"] for f in result["findings"]]


def base_inventory():
    """A minimal clean inventory; tests mutate copies of the shape."""
    return {
        "organisation": {
            "sso_enforced": True,
            "two_factor_required": True,
            "member_count": 3,
        },
        "members": [
            {"login": "owner1", "role": "owner", "two_factor_enabled": True,
             "last_active_days": 1, "outside_collaborator": False},
            {"login": "dev1", "role": "member", "two_factor_enabled": True,
             "last_active_days": 4, "outside_collaborator": False},
        ],
        "tokens": [
            {"type": "fine-grained PAT", "scopes": ["contents:read"],
             "age_days": 20, "expires": True, "owner": "dev1"},
        ],
        "repos": [
            {"name": "app", "visibility": "private", "production": True,
             "branch_protection": {
                 "protected": True, "required_reviews": True,
                 "required_review_count": 2, "codeowners_enforced": True,
                 "signed_commits_required": True},
             "default_workflow_permissions": "read",
             "actions_policy": "selected",
             "third_party_actions": [
                 {"uses": "actions/checkout", "pinned_to": "sha"}],
             "self_hosted_runners": False, "public_repo": False,
             "environments": [
                 {"name": "production", "required_reviewers": True,
                  "secrets_count": 3}],
             "secrets": [
                 {"name": "KEY", "last_rotated_days": 30}]},
        ],
    }


def load_sample(name):
    with open(os.path.join(HERE, "samples", name),
              "r", encoding="utf-8") as handle:
        return json.load(handle)


class BlastRadiusTests(unittest.TestCase):
    def test_clean_inventory_passes(self):
        result = results_by_check(base_inventory())[
            "Single-account blast radius"]
        self.assertEqual(result["status"], "PASS")

    def test_owner_without_2fa_flags(self):
        inv = base_inventory()
        inv["members"][0]["two_factor_enabled"] = False
        result = results_by_check(inv)["Single-account blast radius"]
        self.assertEqual(result["status"], "FLAG")
        self.assertIn("high", severities(result))

    def test_combined_org_weakness_is_critical(self):
        inv = base_inventory()
        inv["organisation"]["sso_enforced"] = False
        inv["organisation"]["two_factor_required"] = False
        result = results_by_check(inv)["Single-account blast radius"]
        self.assertIn("critical", severities(result))

    def test_owner_without_2fa_and_no_org_requirement_is_critical(self):
        inv = base_inventory()
        inv["organisation"]["two_factor_required"] = False
        inv["members"][0]["two_factor_enabled"] = False
        result = results_by_check(inv)["Single-account blast radius"]
        self.assertIn("critical", severities(result))

    def test_sso_off_alone_is_high_not_critical(self):
        inv = base_inventory()
        inv["organisation"]["sso_enforced"] = False
        result = results_by_check(inv)["Single-account blast radius"]
        self.assertIn("high", severities(result))
        self.assertNotIn("critical", severities(result))

    def test_member_without_2fa_not_flagged_by_check_1(self):
        inv = base_inventory()
        inv["members"][1]["two_factor_enabled"] = False
        result = results_by_check(inv)["Single-account blast radius"]
        self.assertEqual(result["status"], "PASS")

    def test_missing_organisation_is_unknown_not_pass(self):
        inv = base_inventory()
        del inv["organisation"]
        result = results_by_check(inv)["Single-account blast radius"]
        self.assertEqual(result["status"], "FLAG")
        self.assertIn("unknown", severities(result))


class StaleAccessTests(unittest.TestCase):
    def test_stale_owner_is_critical(self):
        inv = base_inventory()
        inv["members"][0]["last_active_days"] = 200
        result = results_by_check(inv)["Stale access"]
        self.assertIn("critical", severities(result))

    def test_stale_member_is_high(self):
        inv = base_inventory()
        inv["members"][1]["last_active_days"] = 91
        result = results_by_check(inv)["Stale access"]
        self.assertEqual(severities(result), ["high"])

    def test_stale_outside_collaborator_is_high(self):
        inv = base_inventory()
        inv["members"][1]["last_active_days"] = 300
        inv["members"][1]["outside_collaborator"] = True
        result = results_by_check(inv)["Stale access"]
        self.assertEqual(severities(result), ["high"])

    def test_exactly_90_days_passes(self):
        inv = base_inventory()
        inv["members"][1]["last_active_days"] = 90
        result = results_by_check(inv)["Stale access"]
        self.assertEqual(result["status"], "PASS")

    def test_missing_last_active_is_unknown(self):
        inv = base_inventory()
        del inv["members"][0]["last_active_days"]
        result = results_by_check(inv)["Stale access"]
        self.assertIn("unknown", severities(result))


class TokenTests(unittest.TestCase):
    def test_classic_pat_with_repo_scope_is_high(self):
        inv = base_inventory()
        inv["tokens"] = [{"type": "classic PAT", "scopes": ["repo"],
                          "age_days": 10, "expires": True, "owner": "dev1"}]
        result = results_by_check(inv)["Over-broad tokens"]
        self.assertIn("high", severities(result))

    def test_classic_pat_with_admin_scope_is_high(self):
        inv = base_inventory()
        inv["tokens"] = [{"type": "classic PAT", "scopes": ["admin:org"],
                          "age_days": 10, "expires": True, "owner": "dev1"}]
        result = results_by_check(inv)["Over-broad tokens"]
        self.assertIn("high", severities(result))

    def test_fine_grained_pat_read_scope_passes(self):
        result = results_by_check(base_inventory())["Over-broad tokens"]
        self.assertEqual(result["status"], "PASS")

    def test_old_token_is_medium(self):
        inv = base_inventory()
        inv["tokens"][0]["age_days"] = 181
        result = results_by_check(inv)["Over-broad tokens"]
        self.assertEqual(severities(result), ["medium"])

    def test_token_without_expiry_is_high(self):
        inv = base_inventory()
        inv["tokens"][0]["expires"] = False
        result = results_by_check(inv)["Over-broad tokens"]
        self.assertIn("high", severities(result))

    def test_write_deploy_key_is_high(self):
        inv = base_inventory()
        inv["tokens"] = [{"type": "deploy key", "scopes": ["write"],
                          "age_days": 5, "expires": True,
                          "owner": "ci", "repo": "app"}]
        result = results_by_check(inv)["Over-broad tokens"]
        self.assertIn("high", severities(result))

    def test_read_deploy_key_passes(self):
        inv = base_inventory()
        inv["tokens"] = [{"type": "deploy key", "scopes": ["read"],
                          "age_days": 5, "expires": True,
                          "owner": "ci", "repo": "app"}]
        result = results_by_check(inv)["Over-broad tokens"]
        self.assertEqual(result["status"], "PASS")

    def test_missing_expires_is_unknown(self):
        inv = base_inventory()
        del inv["tokens"][0]["expires"]
        result = results_by_check(inv)["Over-broad tokens"]
        self.assertIn("unknown", severities(result))


class ReleasePathTests(unittest.TestCase):
    def test_unprotected_branch_is_high(self):
        inv = base_inventory()
        inv["repos"][0]["branch_protection"]["protected"] = False
        result = results_by_check(inv)["Unprotected release paths"]
        self.assertIn("high", severities(result))

    def test_unprotected_plus_zero_reviews_is_critical(self):
        inv = base_inventory()
        bp = inv["repos"][0]["branch_protection"]
        bp["protected"] = False
        bp["required_reviews"] = False
        bp["required_review_count"] = 0
        result = results_by_check(inv)["Unprotected release paths"]
        self.assertIn("critical", severities(result))

    def test_zero_review_count_flags_even_with_reviews_on(self):
        inv = base_inventory()
        inv["repos"][0]["branch_protection"]["required_review_count"] = 0
        result = results_by_check(inv)["Unprotected release paths"]
        self.assertIn("high", severities(result))

    def test_codeowners_not_enforced_is_high(self):
        inv = base_inventory()
        inv["repos"][0]["branch_protection"]["codeowners_enforced"] = False
        result = results_by_check(inv)["Unprotected release paths"]
        self.assertIn("high", severities(result))

    def test_unsigned_commits_allowed_is_high(self):
        inv = base_inventory()
        inv["repos"][0]["branch_protection"]["signed_commits_required"] = False
        result = results_by_check(inv)["Unprotected release paths"]
        self.assertIn("high", severities(result))

    def test_missing_branch_protection_is_unknown(self):
        inv = base_inventory()
        del inv["repos"][0]["branch_protection"]
        result = results_by_check(inv)["Unprotected release paths"]
        self.assertEqual(result["status"], "FLAG")
        self.assertIn("unknown", severities(result))


class CiDefaultTests(unittest.TestCase):
    def test_write_default_permissions_is_high(self):
        inv = base_inventory()
        inv["repos"][0]["default_workflow_permissions"] = "write"
        result = results_by_check(inv)["CI permission defaults"]
        self.assertIn("high", severities(result))

    def test_actions_policy_all_is_medium(self):
        inv = base_inventory()
        inv["repos"][0]["actions_policy"] = "all"
        result = results_by_check(inv)["CI permission defaults"]
        self.assertEqual(severities(result), ["medium"])

    def test_local_only_policy_passes(self):
        inv = base_inventory()
        inv["repos"][0]["actions_policy"] = "local only"
        result = results_by_check(inv)["CI permission defaults"]
        self.assertEqual(result["status"], "PASS")

    def test_missing_permissions_is_unknown(self):
        inv = base_inventory()
        del inv["repos"][0]["default_workflow_permissions"]
        result = results_by_check(inv)["CI permission defaults"]
        self.assertIn("unknown", severities(result))


class UnpinnedActionTests(unittest.TestCase):
    def test_tag_pin_on_production_repo_is_high(self):
        inv = base_inventory()
        inv["repos"][0]["third_party_actions"] = [
            {"uses": "actions/checkout", "pinned_to": "tag"}]
        result = results_by_check(inv)["Unpinned third-party actions"]
        self.assertEqual(severities(result), ["high"])

    def test_branch_pin_on_non_production_repo_is_medium(self):
        inv = base_inventory()
        inv["repos"][0]["production"] = False
        inv["repos"][0]["environments"] = []
        inv["repos"][0]["third_party_actions"] = [
            {"uses": "actions/setup-node", "pinned_to": "branch"}]
        result = results_by_check(inv)["Unpinned third-party actions"]
        self.assertEqual(severities(result), ["medium"])

    def test_sha_pin_passes(self):
        result = results_by_check(base_inventory())[
            "Unpinned third-party actions"]
        self.assertEqual(result["status"], "PASS")

    def test_missing_pin_state_is_unknown(self):
        inv = base_inventory()
        inv["repos"][0]["third_party_actions"] = [{"uses": "a/b"}]
        result = results_by_check(inv)["Unpinned third-party actions"]
        self.assertIn("unknown", severities(result))


class RunnerTests(unittest.TestCase):
    def test_self_hosted_on_public_repo_is_critical(self):
        inv = base_inventory()
        inv["repos"][0]["self_hosted_runners"] = True
        inv["repos"][0]["public_repo"] = True
        result = results_by_check(inv)[
            "Self-hosted runners on public repos"]
        self.assertIn("critical", severities(result))

    def test_public_via_visibility_field_is_critical(self):
        inv = base_inventory()
        inv["repos"][0]["self_hosted_runners"] = True
        del inv["repos"][0]["public_repo"]
        inv["repos"][0]["visibility"] = "public"
        result = results_by_check(inv)[
            "Self-hosted runners on public repos"]
        self.assertIn("critical", severities(result))

    def test_self_hosted_on_private_repo_passes(self):
        inv = base_inventory()
        inv["repos"][0]["self_hosted_runners"] = True
        result = results_by_check(inv)[
            "Self-hosted runners on public repos"]
        self.assertEqual(result["status"], "PASS")

    def test_missing_runner_field_is_unknown(self):
        inv = base_inventory()
        del inv["repos"][0]["self_hosted_runners"]
        result = results_by_check(inv)[
            "Self-hosted runners on public repos"]
        self.assertIn("unknown", severities(result))


class EnvironmentGateTests(unittest.TestCase):
    def test_production_env_without_reviewers_holding_secrets_is_high(self):
        inv = base_inventory()
        inv["repos"][0]["environments"][0]["required_reviewers"] = False
        result = results_by_check(inv)[
            "Environment gates and secret rotation"]
        self.assertIn("high", severities(result))

    def test_production_env_without_reviewers_and_no_secrets_passes(self):
        inv = base_inventory()
        env = inv["repos"][0]["environments"][0]
        env["required_reviewers"] = False
        env["secrets_count"] = 0
        result = results_by_check(inv)[
            "Environment gates and secret rotation"]
        self.assertEqual(result["status"], "PASS")

    def test_non_production_env_without_reviewers_passes(self):
        inv = base_inventory()
        env = inv["repos"][0]["environments"][0]
        env["name"] = "staging"
        env["required_reviewers"] = False
        result = results_by_check(inv)[
            "Environment gates and secret rotation"]
        self.assertEqual(result["status"], "PASS")

    def test_secret_unrotated_over_a_year_is_medium(self):
        inv = base_inventory()
        inv["repos"][0]["secrets"][0]["last_rotated_days"] = 366
        result = results_by_check(inv)[
            "Environment gates and secret rotation"]
        self.assertEqual(severities(result), ["medium"])

    def test_secret_rotated_at_365_days_passes(self):
        inv = base_inventory()
        inv["repos"][0]["secrets"][0]["last_rotated_days"] = 365
        result = results_by_check(inv)[
            "Environment gates and secret rotation"]
        self.assertEqual(result["status"], "PASS")

    def test_missing_rotation_is_unknown(self):
        inv = base_inventory()
        del inv["repos"][0]["secrets"][0]["last_rotated_days"]
        result = results_by_check(inv)[
            "Environment gates and secret rotation"]
        self.assertIn("unknown", severities(result))


class SampleAndScoreTests(unittest.TestCase):
    def test_hardened_sample_passes_every_check(self):
        results = checker.check_inventory(load_sample("hardened-org.json"))
        summary = checker.summarise(results)
        self.assertEqual(summary["passed"], 8)
        self.assertEqual(summary["total"], 8)
        self.assertEqual(summary["verdict"],
                         "POSTURE HOLDS ON SUPPLIED INVENTORY")
        self.assertEqual(summary["counts"]["critical"], 0)
        self.assertEqual(summary["counts"]["high"], 0)

    def test_weak_sample_flags_every_check(self):
        results = checker.check_inventory(load_sample("weak-posture-org.json"))
        summary = checker.summarise(results)
        self.assertEqual(summary["passed"], 0)
        self.assertEqual(summary["verdict"], "FINDINGS TO CLOSE")
        self.assertGreater(summary["counts"]["critical"], 0)
        self.assertGreater(summary["counts"]["high"], 0)

    def test_empty_inventory_flags_everything_unknown(self):
        results = checker.check_inventory({})
        for result in results:
            self.assertEqual(result["status"], "FLAG")
            self.assertIn("unknown", severities(result))
        summary = checker.summarise(results)
        self.assertEqual(summary["passed"], 0)

    def test_score_math_on_mixed_results(self):
        inv = base_inventory()
        inv["repos"][0]["default_workflow_permissions"] = "write"
        results = checker.check_inventory(inv)
        summary = checker.summarise(results)
        self.assertEqual(summary["total"], 8)
        self.assertEqual(summary["passed"], 7)
        self.assertEqual(summary["counts"]["high"], 1)

    def test_medium_only_findings_still_hold_verdict(self):
        inv = base_inventory()
        inv["tokens"][0]["age_days"] = 400
        summary = checker.summarise(checker.check_inventory(inv))
        self.assertEqual(summary["counts"]["medium"], 1)
        self.assertEqual(summary["verdict"],
                         "POSTURE HOLDS ON SUPPLIED INVENTORY")

    def test_non_object_inventory_rejected(self):
        with self.assertRaises(ValueError):
            checker.check_inventory([1, 2, 3])


class CliTests(unittest.TestCase):
    def _write_temp(self, text):
        handle = tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False, encoding="utf-8")
        handle.write(text)
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return handle.name

    def test_exit_1_on_critical_sample(self):
        path = os.path.join(HERE, "samples", "weak-posture-org.json")
        with contextlib.redirect_stdout(io.StringIO()):
            code = checker.main(["--inventory", path])
        self.assertEqual(code, 1)

    def test_exit_0_on_hardened_sample(self):
        path = os.path.join(HERE, "samples", "hardened-org.json")
        with contextlib.redirect_stdout(io.StringIO()):
            code = checker.main(["--inventory", path])
        self.assertEqual(code, 0)

    def test_exit_0_when_only_medium_findings(self):
        inv = base_inventory()
        inv["tokens"][0]["age_days"] = 400
        path = self._write_temp(json.dumps(inv))
        with contextlib.redirect_stdout(io.StringIO()):
            code = checker.main(["--inventory", path])
        self.assertEqual(code, 0)

    def test_exit_2_without_inventory(self):
        with contextlib.redirect_stderr(io.StringIO()):
            code = checker.main([])
        self.assertEqual(code, 2)

    def test_exit_2_on_missing_file(self):
        with contextlib.redirect_stderr(io.StringIO()):
            code = checker.main(
                ["--inventory", os.path.join(HERE, "nope.json")])
        self.assertEqual(code, 2)

    def test_exit_2_on_malformed_json(self):
        path = self._write_temp("{not json")
        with contextlib.redirect_stderr(io.StringIO()):
            code = checker.main(["--inventory", path])
        self.assertEqual(code, 2)

    def test_exit_2_on_non_object_json(self):
        path = self._write_temp("[1, 2, 3]")
        with contextlib.redirect_stderr(io.StringIO()):
            code = checker.main(["--inventory", path])
        self.assertEqual(code, 2)

    def test_positional_path_accepted(self):
        path = os.path.join(HERE, "samples", "hardened-org.json")
        with contextlib.redirect_stdout(io.StringIO()):
            code = checker.main([path])
        self.assertEqual(code, 0)

    def test_json_output_is_parseable_and_complete(self):
        path = os.path.join(HERE, "samples", "weak-posture-org.json")
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = checker.main(["--inventory", path, "--json"])
        self.assertEqual(code, 1)
        report = json.loads(buffer.getvalue())
        self.assertEqual(report["tool"], "cicd_posture_check")
        self.assertEqual(report["score"], {"passed": 0, "total": 8})
        self.assertEqual(report["verdict"], "FINDINGS TO CLOSE")
        self.assertEqual(len(report["checks"]), 8)
        self.assertIn("active session", report["caveat"])

    def test_text_report_carries_caveat(self):
        path = os.path.join(HERE, "samples", "hardened-org.json")
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            checker.main(["--inventory", path])
        text = buffer.getvalue()
        self.assertIn("Score: 8 of 8 checks passed.", text)
        self.assertIn("POSTURE HOLDS ON SUPPLIED INVENTORY", text)
        self.assertIn("active session", text)


class LocalOnlyGuardTests(unittest.TestCase):
    def test_source_has_no_network_or_process_modules(self):
        with open(os.path.join(HERE, "cicd_posture_check.py"),
                  "r", encoding="utf-8") as handle:
            source = handle.read()
        forbidden = [
            "sub" + "process",
            "sock" + "et",
            "ur" + "llib",
            "requ" + "ests",
            "http." + "client",
            "os." + "system",
            "pop" + "en",
            "ft" + "plib",
            "sm" + "tplib",
            "tele" + "netlib",
        ]
        for token in forbidden:
            self.assertNotIn(token, source)

    def test_source_imports_are_stdlib_only(self):
        with open(os.path.join(HERE, "cicd_posture_check.py"),
                  "r", encoding="utf-8") as handle:
            source = handle.read()
        for line in source.splitlines():
            stripped = line.strip()
            if stripped.startswith("import "):
                module = stripped.split()[1].split(".")[0]
                self.assertIn(module, ("argparse", "json", "sys"))


if __name__ == "__main__":
    unittest.main()
