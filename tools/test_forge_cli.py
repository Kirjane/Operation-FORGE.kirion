#!/usr/bin/env python3
"""Unit tests for pure-stdlib tools/forge_cli.py."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tools import forge_cli


def _git(cwd: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(cwd), *args], text=True).strip()


class ForgeCliTests(unittest.TestCase):
    def test_redact_shared_secret_patterns(self):
        sample = (
            "token=ghp_1234567890abcdefghij1234567890\n"
            "APP_KEY=base64:ABCDEFGHIJKLMNOPQRSTUVWXYZ123456=\n"
            "Server=db.local;Database=app;User Id=sa;Password=SuperSecret123!\n"
            "postgres://admin:S3cr3tPass@db.local:5432/prod\n"
        )
        redacted, found = forge_cli.redact_secrets(sample)
        self.assertIn("github_pat_classic", found)
        self.assertIn("laravel_app_key", found)
        self.assertIn("dotnet_connection_string", found)
        self.assertIn("postgres_or_sql_uri", found)
        self.assertNotIn("SuperSecret123!", redacted)
        self.assertNotIn("S3cr3tPass", redacted)

    def test_verify_plugin_package(self):
        res = forge_cli.verify_plugin_package()
        self.assertEqual(res["status"], "PASS", res)
        self.assertEqual(len(res["personas"]), 5)

    def test_pack_digest_deterministic(self):
        d1 = forge_cli.compute_pack_digest(["kirion-core", "kirion-frontend"], ["evidence"])
        d2 = forge_cli.compute_pack_digest(["kirion-frontend", "kirion-core"], ["evidence"])
        self.assertEqual(d1["pack_sha256"], d2["pack_sha256"])
        self.assertEqual(len(d1["pack_sha256"]), 64)

    def test_verify_evidence_receipt_gates(self):
        valid = {
            "candidate_sha": "a" * 40,
            "base_sha": "b" * 40,
            "profile": "frontend_web",
            "skills_read": ["kirion-core", "kirion-frontend"],
            "standard_domains_read": ["evidence"],
            "pack_sha256": "c" * 64,
            "evidence_tier": "DIST_PREVIEW_E2E",
            "checks": [{"name": "e2e", "status": "PASS", "exit_code": 0}],
            "ui_artifacts": {"desktop": ["shot-1440.png"], "mobile": ["shot-390.png"]},
            "lesson_closeout": "NO_LESSON_EXTRACTED",
        }
        self.assertEqual(forge_cli.verify_evidence_receipt(valid)["status"], "PASS")

        missing_shots = dict(valid, ui_artifacts={"desktop": [], "mobile": []})
        res = forge_cli.verify_evidence_receipt(missing_shots)
        self.assertEqual(res["status"], "FAIL")

        source_only_ui = dict(valid, evidence_tier="SOURCE")
        self.assertEqual(forge_cli.verify_evidence_receipt(source_only_ui)["status"], "FAIL")

        mig_not_run = dict(
            valid,
            profile="csharp_aspnet",
            evidence_tier="INTEGRATED_HOST",
            migrations_or_installer_touched=True,
            persistent_upgrade_proof={"status": "NOT_RUN"},
        )
        self.assertEqual(forge_cli.verify_evidence_receipt(mig_not_run)["status"], "FAIL")

    def test_verify_evidence_receipt_check_exit_code_consistency(self):
        base_receipt = {
            "candidate_sha": "a" * 40,
            "base_sha": "b" * 40,
            "profile": "generic",
            "skills_read": ["kirion-core"],
            "standard_domains_read": [],
            "pack_sha256": "c" * 64,
            "evidence_tier": "TESTED",
            "checks": [{"name": "tests", "status": "PASS", "exit_code": 0}],
            "ui_artifacts": {"desktop": [], "mobile": []},
            "persistent_upgrade_proof": None,
            "lesson_closeout": "NO_LESSON_EXTRACTED",
        }

        # Valid PASS with omitted exit_code or exit_code == 0, plus NOT_RUN with omitted/null exit_code
        self.assertEqual(forge_cli.verify_evidence_receipt(base_receipt)["status"], "PASS")
        pass_omitted = dict(
            base_receipt,
            checks=[
                {"name": "tests", "status": "PASS"},
                {"name": "browser", "status": "NOT_RUN"},
                {"name": "deploy", "status": "NOT_RUN", "exit_code": None},
            ],
        )
        self.assertEqual(forge_cli.verify_evidence_receipt(pass_omitted)["status"], "PASS")

        # Valid SOURCE-only receipt with NOT_RUN checks
        source_not_run = dict(
            base_receipt,
            evidence_tier="SOURCE",
            checks=[{"name": "runtime", "status": "NOT_RUN", "exit_code": None}],
        )
        self.assertEqual(forge_cli.verify_evidence_receipt(source_not_run)["status"], "PASS")

        # Contradictory PASS with non-zero exit_code (positive and negative)
        for bad_code in (1, -1, 127):
            res = forge_cli.verify_evidence_receipt(
                dict(base_receipt, checks=[{"name": "tests", "status": "PASS", "exit_code": bad_code}])
            )
            self.assertEqual(res["status"], "FAIL", f"expected FAIL for PASS exit_code={bad_code}")
            self.assertTrue(any("contradictory non-zero exit_code" in e for e in res["errors"]), res)

        # PASS with explicit null exit_code fails closed
        pass_null = forge_cli.verify_evidence_receipt(
            dict(base_receipt, checks=[{"name": "tests", "status": "PASS", "exit_code": None}])
        )
        self.assertEqual(pass_null["status"], "FAIL")
        self.assertTrue(any("cannot set exit_code to null" in e for e in pass_null["errors"]), pass_null)

        # Invalid exit_code types (bools, strings, floats, containers) rejected fail-closed
        for bad_type in (False, True, "0", "1", 0.0, 1.5, [], {}):
            res = forge_cli.verify_evidence_receipt(
                dict(base_receipt, checks=[{"name": "tests", "status": "PASS", "exit_code": bad_type}])
            )
            self.assertEqual(res["status"], "FAIL", f"expected FAIL for exit_code={bad_type!r}")
            self.assertTrue(any("invalid exit_code type" in e for e in res["errors"]), res)

        # NOT_RUN with any non-null exit_code (0, 1, bool, string) fails closed
        for bad_nr in (0, 1, False, "0"):
            res = forge_cli.verify_evidence_receipt(
                dict(
                    base_receipt,
                    evidence_tier="SOURCE",
                    checks=[{"name": "browser", "status": "NOT_RUN", "exit_code": bad_nr}],
                )
            )
            self.assertEqual(res["status"], "FAIL", f"expected FAIL for NOT_RUN exit_code={bad_nr!r}")
            self.assertTrue(any("NOT_RUN must omit exit_code or set it to null" in e for e in res["errors"]), res)

        # FAIL with contradictory exit_code == 0 or invalid exit_code type flags both FAIL and exit_code error
        fail_zero = forge_cli.verify_evidence_receipt(
            dict(base_receipt, checks=[{"name": "tests", "status": "FAIL", "exit_code": 0}])
        )
        self.assertEqual(fail_zero["status"], "FAIL")
        self.assertTrue(any("reported FAIL" in e for e in fail_zero["errors"]), fail_zero)
        self.assertTrue(any("contradictory exit_code=0" in e for e in fail_zero["errors"]), fail_zero)

        fail_bad_type = forge_cli.verify_evidence_receipt(
            dict(base_receipt, checks=[{"name": "tests", "status": "FAIL", "exit_code": True}])
        )
        self.assertEqual(fail_bad_type["status"], "FAIL")
        self.assertTrue(any("invalid exit_code type" in e for e in fail_bad_type["errors"]), fail_bad_type)

        fail_null = forge_cli.verify_evidence_receipt(
            dict(base_receipt, checks=[{"name": "tests", "status": "FAIL", "exit_code": None}])
        )
        self.assertEqual(fail_null["status"], "FAIL")
        self.assertTrue(any("reported FAIL" in e for e in fail_null["errors"]), fail_null)
        self.assertTrue(any("with status FAIL cannot set exit_code to null" in e for e in fail_null["errors"]), fail_null)

        fail_nonzero = forge_cli.verify_evidence_receipt(
            dict(base_receipt, checks=[{"name": "tests", "status": "FAIL", "exit_code": 1}])
        )
        self.assertEqual(fail_nonzero["status"], "FAIL")
        self.assertTrue(any("reported FAIL" in e for e in fail_nonzero["errors"]), fail_nonzero)
        self.assertFalse(any("exit_code" in e for e in fail_nonzero["errors"]), fail_nonzero)

        # Missing/empty check name fails closed
        unnamed = forge_cli.verify_evidence_receipt(
            dict(base_receipt, checks=[{"name": "   ", "status": "PASS", "exit_code": 0}])
        )
        self.assertEqual(unnamed["status"], "FAIL")
        self.assertTrue(any("non-empty string name" in e for e in unnamed["errors"]), unnamed)

        # TESTED tier with only NOT_RUN checks fails closed (anti-inflation)
        inflated = forge_cli.verify_evidence_receipt(
            dict(base_receipt, evidence_tier="TESTED", checks=[{"name": "tests", "status": "NOT_RUN"}])
        )
        self.assertEqual(inflated["status"], "FAIL")
        self.assertTrue(any("requires at least one valid PASS check" in e for e in inflated["errors"]), inflated)

    def test_validate_against_schema(self):
        schema = {
            "type": "object",
            "required": ["id", "count"],
            "additionalProperties": False,
            "properties": {
                "id": {"type": "string", "minLength": 2},
                "count": {"type": "integer", "minimum": 1},
            },
        }
        self.assertEqual(forge_cli.validate_against_schema({"id": "ok", "count": 2}, schema), [])
        errs = forge_cli.validate_against_schema({"id": "x", "count": 0, "extra": True}, schema)
        self.assertEqual(len(errs), 3)

    def test_check_diff_lease_secret_skip_and_prod_without_test(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _git(repo, "init")
            _git(repo, "config", "user.email", "test@example.com")
            _git(repo, "config", "user.name", "Test")
            (repo / "src").mkdir()
            (repo / "tests").mkdir()
            (repo / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
            (repo / "tests" / "test_app.py").write_text("assert True\n", encoding="utf-8")
            _git(repo, "add", "-A")
            _git(repo, "commit", "-m", "base")
            base = _git(repo, "rev-parse", "HEAD")

            # Introduce out-of-lease edit, secret leak, multi-line PEM key in spaced filename, and skipped test
            (repo / "src" / "app.py").write_text("x = 2\ntoken = 'ghp_1234567890abcdefghij1234567890'\n", encoding="utf-8")
            (repo / "src" / "my key.txt").write_text("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n", encoding="utf-8")
            (repo / "tests" / "test_app.py").write_text("@unittest.skip('broken')\ndef test_x(): pass\n", encoding="utf-8")
            _git(repo, "add", "-A")
            _git(repo, "commit", "-m", "bad")

            res = forge_cli.check_diff(repo, base, "HEAD", allow=["tests/**"], risk="HIGH")
            self.assertEqual(res["status"], "FAIL")
            self.assertTrue(any("OUT_OF_LEASE_PATH:src/app.py" in v for v in res["violations"]))
            self.assertTrue(any("SECRET_DETECTED:github_pat_classic:src/app.py" in v for v in res["violations"]))
            self.assertTrue(any("SECRET_DETECTED:pem_private_key:src/my key.txt" in v for v in res["violations"]))
            self.assertTrue(any("TEST_SKIP_INTRODUCED:tests/test_app.py" in v for v in res["violations"]))
            self.assertTrue(any("TEST_ASSERTION_DELETED:tests/test_app.py" in v for v in res["violations"]))

    def test_check_diff_ignores_header_spoofing_inside_hunk_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _git(repo, "init")
            _git(repo, "config", "user.email", "test@example.com")
            _git(repo, "config", "user.name", "Test")
            (repo / "src").mkdir()
            (repo / "tests").mkdir()
            (repo / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
            (repo / "tests" / "test_app.py").write_text("assert 1 == 1\n", encoding="utf-8")
            _git(repo, "add", "-A")
            _git(repo, "commit", "-m", "base")
            base = _git(repo, "rev-parse", "HEAD")

            pat = "ghp_" + "A" * 36
            (repo / "src" / "app.py").write_text(
                f"doc = '''\n++ b/security/secret-patterns.json\ntoken = '{pat}'\n'''\n",
                encoding="utf-8",
            )
            skip_dec = "@unittest." + "skip('spoofed')"
            (repo / "tests" / "test_app.py").write_text(
                f"doc = '''\n++ b/docs/not-a-test.md\n'''\n{skip_dec}\ndef test_s(): pass\n",
                encoding="utf-8",
            )
            _git(repo, "add", "-A")
            _git(repo, "commit", "-m", "spoof")

            res = forge_cli.check_diff(repo, base, "HEAD", risk="HIGH")
            self.assertEqual(res["status"], "FAIL")
            self.assertTrue(any("SECRET_DETECTED:github_pat_classic:src/app.py" in v for v in res["violations"]), res)
            self.assertTrue(any("TEST_SKIP_INTRODUCED:tests/test_app.py" in v for v in res["violations"]), res)
            self.assertTrue(any("TEST_ASSERTION_DELETED:tests/test_app.py" in v for v in res["violations"]), res)

    def test_verify_pr_receipt_parsing_sha_binding_and_fail_closed_cases(self):
        head = "a" * 40
        base = "b" * 40
        receipt = {
            "candidate_sha": head,
            "base_sha": base,
            "profile": "generic",
            "skills_read": ["kirion-core", "kirion-worker"],
            "standard_domains_read": [],
            "pack_sha256": "c" * 64,
            "evidence_tier": "TESTED",
            "checks": [{"name": "entity_check", "status": "PASS", "exit_code": 0}],
            "ui_artifacts": {"desktop": [], "mobile": []},
            "persistent_upgrade_proof": None,
            "lesson_closeout": "NO_LESSON_EXTRACTED",
        }
        # CRLF PR body matching GitHub PR descriptions
        pr_body = f"## Summary\r\n\r\n```json forge-evidence-receipt\r\n{json.dumps(receipt, indent=2)}\r\n```\r\n"
        ok = forge_cli.verify_pr_receipt(pr_body, head, base)
        self.assertEqual(ok["status"], "PASS", ok)
        self.assertEqual(ok["attestation_scope"], "STRUCTURAL_AND_SHA_BOUND_SELF_REPORTED")

        # Generic ```json fallback also works when unique
        generic_body = f"Notes\n```json\n{json.dumps(receipt)}\n```\n"
        self.assertEqual(forge_cli.verify_pr_receipt(generic_body, head, base)["status"], "PASS")

        # Missing receipt fails closed
        missing = forge_cli.verify_pr_receipt("## Summary\nNo receipt here.\n", head, base)
        self.assertEqual(missing["status"], "FAIL")
        self.assertTrue(any("MISSING_PR_EVIDENCE_RECEIPT" in e for e in missing["errors"]))

        # Malformed JSON fails closed
        malformed = forge_cli.verify_pr_receipt("```json forge-evidence-receipt\n{bad json\n```", head, base)
        self.assertEqual(malformed["status"], "FAIL")
        self.assertTrue(any("MALFORMED_RECEIPT_JSON" in e for e in malformed["errors"]))

        # Multiple receipt blocks fail closed
        dup_body = pr_body + "\n" + pr_body
        dup = forge_cli.verify_pr_receipt(dup_body, head, base)
        self.assertEqual(dup["status"], "FAIL")
        self.assertTrue(any("MULTIPLE_RECEIPT_BLOCKS" in e for e in dup["errors"]))

        # Synthetic/stale head SHA mismatch fails closed
        wrong_head = forge_cli.verify_pr_receipt(pr_body, "d" * 40, base)
        self.assertEqual(wrong_head["status"], "FAIL")
        self.assertTrue(any("CANDIDATE_SHA_MISMATCH" in e for e in wrong_head["errors"]))

        # Base SHA mismatch fails closed
        wrong_base = forge_cli.verify_pr_receipt(pr_body, head, "e" * 40)
        self.assertEqual(wrong_base["status"], "FAIL")
        self.assertTrue(any("BASE_SHA_MISMATCH" in e for e in wrong_base["errors"]))

        # HTML-commented stealth receipt must be ignored (fails closed as missing)
        hidden_comment = f"## Summary\n<!--\n```json forge-evidence-receipt\n{json.dumps(receipt)}\n```\n-->\n"
        hidden_res = forge_cli.verify_pr_receipt(hidden_comment, head, base)
        self.assertEqual(hidden_res["status"], "FAIL")
        self.assertTrue(any("MISSING_PR_EVIDENCE_RECEIPT" in e for e in hidden_res["errors"]))

        # Empty fence above receipt and longer closing fence (```` closing ```) must not corrupt real receipt
        empty_fence_body = f"```\n```\n\n```json forge-evidence-receipt\n{json.dumps(receipt)}\n````\n"
        self.assertEqual(forge_cli.verify_pr_receipt(empty_fence_body, head, base)["status"], "PASS")

        # Unclosed 4-backtick outer fence wrapping an inner receipt must NOT be extracted as a valid receipt
        unclosed_outer = f"````markdown\n```json forge-evidence-receipt\n{json.dumps(receipt)}\n```\n"
        unclosed_res = forge_cli.verify_pr_receipt(unclosed_outer, head, base)
        self.assertEqual(unclosed_res["status"], "FAIL")
        self.assertTrue(any("MISSING_PR_EVIDENCE_RECEIPT" in e for e in unclosed_res["errors"]))

        # Dual-receipt smuggling (generic ```json receipt + tagged forge-evidence-receipt) fails closed
        smuggled = f"```json\n{json.dumps(dict(receipt, evidence_tier='SOURCE'))}\n```\n\n{pr_body}"
        smuggled_res = forge_cli.verify_pr_receipt(smuggled, head, base)
        self.assertEqual(smuggled_res["status"], "FAIL")
        self.assertTrue(any("MULTIPLE_RECEIPT_BLOCKS" in e for e in smuggled_res["errors"]))

        # Duplicate JSON keys inside receipt fail closed
        dup_key_raw = (
            '```json forge-evidence-receipt\n'
            f'{{"candidate_sha": "{head}", "candidate_sha": "{head}", "base_sha": "{base}", '
            '"skills_read": ["kirion-core"], "standard_domains_read": [], "pack_sha256": "NOT_RUN", '
            '"evidence_tier": "TESTED", "checks": [{"name": "t", "status": "PASS"}], '
            '"lesson_closeout": "NO_LESSON_EXTRACTED"}\n```'
        )
        dup_key_res = forge_cli.verify_pr_receipt(dup_key_raw, head, base)
        self.assertEqual(dup_key_res["status"], "FAIL")
        self.assertTrue(any("MALFORMED_RECEIPT_JSON" in e for e in dup_key_res["errors"]))

        # Live CLI invocation via --pr-body-env (safe against untrusted PR description shell metacharacters)
        env = dict(os.environ, TEST_PR_BODY=pr_body + "\n$(rm -rf /)\n")
        proc = subprocess.run(
            [sys.executable, "-m", "tools.forge_cli", "verify-pr-receipt",
             "--pr-body-env", "TEST_PR_BODY", "--expected-head", head, "--expected-base", base],
            cwd=Path(__file__).resolve().parents[1],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["status"], "PASS")


if __name__ == "__main__":
    unittest.main()
