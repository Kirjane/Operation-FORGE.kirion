#!/usr/bin/env python3
"""Unit tests for pure-stdlib tools/forge_cli.py."""
from __future__ import annotations

import subprocess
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


if __name__ == "__main__":
    unittest.main()
