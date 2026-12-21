from pathlib import Path
import json
import os
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from sid.ai_triage import API_VERSION, DEFAULT_MODEL, triage_findings
from sid.cli import _config_value, _load_config, _status, _upsert_pr_comment
from sid.scanner import scan_path


class CoreSecurityRulesTests(unittest.TestCase):
    def scan(self, files, packs=None):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, content in files.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            return scan_path(root, enabled_packs=packs)

    def ids(self, findings):
        return {finding.rule_id for finding in findings}

    def test_default_core_pack_detects_explicit_docker_latest_tag(self):
        found = self.scan({"Dockerfile": "FROM node:latest\nUSER app\n"})
        self.assertIn("SID-CORE-001", self.ids(found))

    def test_core_latest_rule_covers_compose_files_and_override_variants(self):
        found = self.scan({
            "docker-compose.yml": (
                "services:\\n  cache:\\n    image: redis:latest # mutable tag\\n"
            ),
            "compose.override.yaml": (
                "services:\\n  web:\\n    image: 'nginx:latest'\\n"
            ),
            "compose.prod.yml": (
                "services:\\n  worker:\\n    image: registry.example/app:latest\\n"
            ),
            "docker-compose.override.yml": (
                "services:\\n  queue:\\n    image: rabbitmq:latest\\n"
            ),
        })
        latest = [item for item in found if item.rule_id == "SID-CORE-001"]
        self.assertEqual(len(latest), 4)

    def test_compose_latest_rule_resolves_fallbacks_but_not_unknown_or_pinned_tags(self):
        found = self.scan({
            "compose.yaml": (
                "services:\\n"
                "  cache:\\n    image: \${IMAGE:-redis:latest}\\n"
                "  api:\\n    image: redis:${TAG:-latest}\\n"
                "  worker:\\n    image: nginx:${TAG}\\n"
                "  db:\\n    image: postgres:16\\n"
                "  pinned:\\n    image: redis:latest@sha256:" + "a" * 64 + "\\n"
            )
        })
        latest = [item for item in found if item.rule_id == "SID-CORE-001"]
        self.assertEqual(len(latest), 2)

    def test_core_latest_rule_handles_platform_and_multistage_from(self):
        source = (
            "FROM --platform=linux/amd64 registry.example:5000/team/app:latest AS build\n"
            "FROM node:22 AS runtime\n"
        )
        found = self.scan({"Dockerfile": source})
        latest = [item for item in found if item.rule_id == "SID-CORE-001"]
        self.assertEqual(len(latest), 1)
        self.assertEqual(latest[0].line, 1)

    def test_core_latest_rule_does_not_flag_digest_pinned_latest_or_version_tags(self):
        source = (
            "FROM node:latest@sha256:" + ("a" * 64) + "\n"
            "FROM node:22\n"
            "FROM scratch\n"
        )
        self.assertNotIn("SID-CORE-001", self.ids(self.scan({"Dockerfile": source})))

    def test_anthropic_api_version_and_action_model_default_match_configuration(self):
        import yaml
        repository = Path(__file__).resolve().parents[1]
        config = yaml.safe_load((repository / ".sid.yml").read_text(encoding="utf-8"))
        action = yaml.safe_load((repository / "action.yml").read_text(encoding="utf-8"))
        self.assertEqual(API_VERSION, "2026-10-21")
        self.assertEqual(DEFAULT_MODEL, config["ai"]["model"])
        self.assertEqual(DEFAULT_MODEL, action["inputs"]["ai-model"]["default"])

    def test_committed_core_env_fixture_is_tracked_in_this_repository(self):
        repository = Path(__file__).resolve().parents[1]
        fixture_root = repository / "tests" / "fixtures" / "vulnerable" / "core"
        tracked = subprocess.run(
            ["git", "-C", str(fixture_root), "ls-files", "--error-unmatch", "--", ".env"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
        )
        self.assertEqual(tracked.returncode, 0, "The core corpus .env fixture must be tracked by the repository.")
        found = scan_path(fixture_root, enabled_packs=["core"])
        self.assertIn("SID-SEC-002", {item.rule_id for item in found})

    def test_hardcoded_source_secret_is_detected_without_echoing_value(self):
        secret = "example-secret-value-123456"
        findings = self.scan({"app.py": "api_key = \"" + secret + "\"\n"})
        self.assertIn("SID-SEC-001", self.ids(findings))
        self.assertNotIn(secret, " ".join(item.message for item in findings))

    def test_comments_and_placeholder_literals_do_not_trigger_secret_rule(self):
        source = (
            "# api_key = \"example-secret-value-123456\"\n"
            "api_key = \"placeholder\"\n"
            "def read_key():\n"
            "    return os.getenv(\"API_KEY\")\n"
        )
        self.assertNotIn("SID-SEC-001", self.ids(self.scan({"app.py": source})))

    def test_test_directories_are_excluded_from_secret_matching(self):
        source = "api_key = \"example-secret-value-123456\"\n"
        self.assertNotIn("SID-SEC-001", self.ids(self.scan({"tests/test_example.py": source})))

    def test_env_example_is_not_mistaken_for_a_committed_secret_file(self):
        findings = self.scan({
            ".gitignore": ".env\n.env.*\n!.env.example\n",
            ".env.example": "DATABASE_URL=\n",
        })
        self.assertNotIn("SID-SEC-002", self.ids(findings))
        self.assertNotIn("SID-SEC-003", self.ids(findings))

    def test_env_files_need_gitignore_protection(self):
        findings = self.scan({"app.py": "print('hello')\n"})
        self.assertIn("SID-SEC-003", self.ids(findings))

    def test_git_committed_env_file_is_flagged_even_when_ignored(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".gitignore").write_text(".env\n.env.*\n", encoding="utf-8")
            (root / ".env").write_text("DATABASE_URL=example-connection-string\n", encoding="utf-8")
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.name", "SID Test"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.email", "sid-test@example.invalid"], cwd=root, check=True)
            subprocess.run(["git", "add", ".gitignore"], cwd=root, check=True)
            subprocess.run(["git", "add", "-f", ".env"], cwd=root, check=True)
            subprocess.run(["git", "commit", "-m", "commit env test fixture", "-q"], cwd=root, check=True)
            tracked = subprocess.run(
                ["git", "ls-files", "--error-unmatch", "--", ".env"],
                cwd=root, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
            )
            self.assertEqual(tracked.returncode, 0, "Test precondition: .env must be tracked.")
            found = scan_path(root, enabled_packs=["core"])
            self.assertIn("SID-SEC-002", {item.rule_id for item in found})

    def test_env_file_in_non_git_probe_is_not_reported_as_committed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".env").write_text("DATABASE_URL=example-connection-string\n", encoding="utf-8")
            found = scan_path(root, enabled_packs=["core"])
            self.assertNotIn("SID-SEC-002", {item.rule_id for item in found})

    def test_untracked_ignored_env_file_in_git_repo_is_not_reported_as_committed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".gitignore").write_text(".env\n.env.*\n", encoding="utf-8")
            (root / ".env").write_text("DATABASE_URL=example-connection-string\n", encoding="utf-8")
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.name", "SID Test"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.email", "sid-test@example.invalid"], cwd=root, check=True)
            subprocess.run(["git", "add", ".gitignore"], cwd=root, check=True)
            found = scan_path(root, enabled_packs=["core"])
            self.assertNotIn("SID-SEC-002", {item.rule_id for item in found})

    def test_environment_read_missing_from_template_and_deploy_is_reported(self):
        source = "import os\nDATABASE_URL = os.getenv(\"DATABASE_URL\")\n"
        found = self.scan({"app.py": source})
        matching = {item.rule_id for item in found if item.rule_id.startswith("SID-ENV-")}
        self.assertEqual(matching, {"SID-ENV-001", "SID-ENV-002"})

    def test_environment_contract_accepts_template_and_kubernetes_deployment(self):
        source = "import os\nDATABASE_URL = os.getenv(\"DATABASE_URL\")\n"
        template = "DATABASE_URL=\n"
        manifest = (
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: app\n"
            "spec:\n  template:\n    spec:\n      containers:\n        - name: app\n"
            "          image: example/app:1.0\n          env:\n"
            "            - name: DATABASE_URL\n              value: postgres://placeholder\n"
        )
        found = self.scan({
            "app.py": source,
            ".env.example": template,
            "deploy/deployment.yaml": manifest,
            ".gitignore": ".env\n.env.*\n!.env.example\n",
        })
        self.assertFalse({item.rule_id for item in found} & {"SID-ENV-001", "SID-ENV-002"})

    def test_environment_present_in_template_but_missing_from_deploy_is_reported(self):
        source = "import os\nDATABASE_URL = os.getenv(\"DATABASE_URL\")\n"
        found = self.scan({
            "app.py": source,
            ".env.example": "DATABASE_URL=\n",
            ".gitignore": ".env\n.env.*\n!.env.example\n",
        })
        self.assertEqual(
            {item.rule_id for item in found if item.rule_id.startswith("SID-ENV-")},
            {"SID-ENV-002"},
        )


    def test_default_scanner_uses_core_pack_only(self):
        findings = self.scan({
            "app.py": "api_key = \"example-secret-value-123456\"\n",
            "Dockerfile": "FROM node:latest\n",
            ".gitignore": ".env\n.env.*\n",
        })
        ids = self.ids(findings)
        self.assertIn("SID-SEC-001", ids)
        self.assertNotIn("SID-DKR-001", ids)
        self.assertNotIn("SID-DKR-007", ids)

    def test_infrastructure_pack_retains_base_image_digest_check(self):
        found = self.scan({"Dockerfile": "FROM node:22\nUSER app\n"}, packs=["infrastructure"])
        self.assertIn("SID-DKR-001", self.ids(found))

    def test_core_pack_can_be_run_without_infrastructure_bonus_pack(self):
        found = self.scan({
            "Dockerfile": "FROM node:latest\n",
            "app.py": "api_key = \"example-secret-value-123456\"\n",
        }, packs=["core"])
        self.assertIn("SID-SEC-001", self.ids(found))
        self.assertNotIn("SID-DKR-001", self.ids(found))
        self.assertNotIn("SID-DKR-007", self.ids(found))

    def test_config_file_supplies_defaults_and_environment_overrides(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".sid.yml"
            path.write_text(
                "version: 1\npolicy:\n  severity_threshold: medium\n  fail_on_findings: true\n",
                encoding="utf-8",
            )
            config = _load_config(path)
            with patch.dict(os.environ, {}, clear=True):
                self.assertEqual(_config_value(config, "policy", "severity_threshold", "SID_SEVERITY_THRESHOLD", "high"), "medium")
                self.assertTrue(_config_value(config, "policy", "fail_on_findings", "SID_FAIL_ON_FINDINGS", False))
            with patch.dict(os.environ, {"SID_SEVERITY_THRESHOLD": "critical"}, clear=True):
                self.assertEqual(_config_value(config, "policy", "severity_threshold", "SID_SEVERITY_THRESHOLD", "high"), "critical")

    def test_status_colours_follow_highest_finding_severity(self):
        self.assertEqual(_status([]), "GREEN")
        self.assertEqual(_status([{"severity": "medium"}]), "YELLOW")
        self.assertEqual(_status([{"severity": "critical"}]), "RED")



    def test_prefixed_secret_key_names_are_detected(self):
        source = "database_password = \"example-password-placeholder-123\"\n"
        self.assertIn("SID-SEC-001", self.ids(self.scan({"app.py": source})))

    def test_pr_comment_is_created_or_updated(self):
        for existing in (False, True):
            with self.subTest(existing=existing), tempfile.TemporaryDirectory() as directory:
                event_path = Path(directory) / "event.json"
                event_path.write_text(json.dumps({"pull_request": {"number": 24}}), encoding="utf-8")
                comments = (
                    [{"id": 777, "body": "<!-- SID-SECURITY-REPORT --> previous"}]
                    if existing else []
                )
                with patch.dict(os.environ, {
                    "SID_GITHUB_TOKEN": "test-token",
                    "GITHUB_REPOSITORY": "owner/repo",
                    "GITHUB_EVENT_PATH": str(event_path),
                    "GITHUB_API_URL": "https://api.github.com",
                }, clear=True):
                    with patch("sid.cli._github_api", side_effect=[comments, {}]) as api:
                        warning = _upsert_pr_comment(
                            [{"severity": "high", "rule_id": "SID-SEC-001"}],
                            "A sample report",
                        )
                self.assertIsNone(warning)
                self.assertEqual(api.call_args_list[0].args[0], "GET")
                self.assertEqual(api.call_args_list[1].args[0], "PATCH" if existing else "POST")
                self.assertIn("RED", api.call_args_list[1].args[3]["body"])

    def test_github_and_sid_runtime_variables_are_not_app_env_contracts(self):
        source = (
            "import os\n"
            "output_path = os.getenv(\"GITHUB_OUTPUT\")\n"
            "sid_path = os.getenv(\"SID_SCAN_PATH\")\n"
        )
        found = self.scan({
            "app.py": source,
            ".gitignore": ".env\n.env.*\n",
        })
        self.assertFalse(
            {item.rule_id for item in found} & {"SID-ENV-001", "SID-ENV-002"}
        )

    def test_claude_triage_receives_short_redacted_context_and_returns_advisory(self):
        class Response:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self):
                answer = {
                    "items": [{
                        "index": 0,
                        "possible_false_positive": True,
                        "confidence": "high",
                        "priority": "P3",
                        "rationale": "The example appears to be a test fixture.",
                        "next_step": "Confirm the credential is not active.",
                    }]
                }
                return json.dumps({"content": [{"type": "text", "text": json.dumps(answer)}]}).encode()

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            secret = "sk_live_" + "ClaudeRedactionTest123456"
            (root / "app.py").write_text("api_key = \"" + secret + "\"\n", encoding="utf-8")
            finding = {
                "rule_id": "SID-SEC-001", "severity": "critical", "title": "Hard-coded secret",
                "message": "Secret-like literal found", "file": "app.py", "line": 1,
                "recommendation": "Rotate and remove it.",
            }
            with patch("sid.ai_triage.urllib.request.urlopen", return_value=Response()) as mocked:
                results, warning = triage_findings([finding], api_key="test-key", root=root)
            sent = json.loads(mocked.call_args.args[0].data.decode("utf-8"))
            sent_text = json.dumps(sent)
            self.assertNotIn("temperature", sent)
            self.assertIn("[REDACTED]", sent_text)
            self.assertNotIn(secret, sent_text)
            self.assertEqual(mocked.call_args.args[0].full_url, "https://api.anthropic.com/v1/messages")
            self.assertEqual(mocked.call_args.args[0].headers["Anthropic-version"], "2026-10-21")
            self.assertIsNone(warning)
            self.assertTrue(results[0]["ai_triage"]["possible_false_positive"])
            self.assertTrue(results[0]["ai_triage"]["advisory_only"])


if __name__ == "__main__":
    unittest.main()
