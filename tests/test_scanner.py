from pathlib import Path
import json
import tempfile
import unittest
from unittest.mock import patch

from sid.ai_triage import triage_findings
from sid.scanner import scan_path


class SIDTests(unittest.TestCase):
    def scan(self, files):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, content in files.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            return scan_path(root, enabled_packs=["core", "infrastructure"])

    def ids(self, findings):
        return {item.rule_id for item in findings}

    def test_unpinned_action_and_missing_permissions(self):
        text = "name: CI\non: [push]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n"
        found = self.scan({".github/workflows/ci.yml": text})
        self.assertIn("SID-CI-001", self.ids(found))
        self.assertIn("SID-CI-002", self.ids(found))

    def test_untrusted_expression_in_multiline_run(self):
        expr = "$" + "{{ github.event.pull_request.title }}"
        text = "name: PR\non: pull_request\npermissions:\n  contents: read\njobs:\n  check:\n    steps:\n      - run: |\n          echo " + expr + "\n"
        self.assertIn("SID-CI-006", self.ids(self.scan({".github/workflows/pr.yml": text})))

    def test_privileged_pull_request_target_checkout(self):
        expr = "$" + "{{ github.event.pull_request.head.sha }}"
        text = "name: Target\non:\n  pull_request_target:\njobs:\n  check:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: " + expr + "\n"
        self.assertIn("SID-CI-005", self.ids(self.scan({".github/workflows/target.yml": text})))

    def test_reusable_workflow_inheriting_all_secrets(self):
        pin = "0123456789abcdef0123456789abcdef01234567"
        text = "name: Call\non: [workflow_dispatch]\njobs:\n  deploy:\n    uses: org/repo/.github/workflows/deploy.yml@" + pin + "\n    secrets: inherit\n"
        self.assertIn("SID-CI-007", self.ids(self.scan({".github/workflows/call.yml": text})))

    def test_docker_action_image_requires_digest(self):
        text = "name: Docker action\non: [push]\npermissions:\n  contents: read\njobs:\n  build:\n    steps:\n      - uses: docker://alpine:3.20\n"
        self.assertIn("SID-CI-009", self.ids(self.scan({".github/workflows/docker.yml": text})))

    def test_dockerfile_detects_root_secret_and_latest(self):
        found = self.scan({"Dockerfile": "FROM python:latest\nENV API_TOKEN=literal-secret\nUSER root\n"})
        self.assertTrue({"SID-CORE-001", "SID-DKR-001", "SID-DKR-002", "SID-DKR-005"}.issubset(self.ids(found)))

    def test_dockerfile_detects_legacy_env_secret_syntax(self):
        found = self.scan({"Dockerfile": "FROM python:3.12\nENV API_TOKEN literal-secret\nUSER app\n"})
        self.assertIn("SID-DKR-005", self.ids(found))

    def test_dockerfile_detects_remote_add(self):
        found = self.scan({"Dockerfile": "FROM python:3.12\nADD https://example.org/tool.tar.gz /tmp/tool.tar.gz\nUSER app\n"})
        self.assertIn("SID-DKR-003", self.ids(found))

    def test_multistage_dockerfile_uses_final_stage_user(self):
        text = "FROM python:3.12 AS builder\nUSER app\nRUN make build\nFROM python:3.12-slim\nCOPY --from=builder /app /app\n"
        found = self.scan({"Dockerfile": text})
        self.assertIn("SID-DKR-006", self.ids(found))
        self.assertNotIn("SID-DKR-002", self.ids(found))

    def test_dockerfile_platform_option_does_not_hide_image(self):
        found = self.scan({"Dockerfile": "FROM --platform=linux/amd64 python:3.12 AS builder\nUSER app\n"})
        self.assertIn("SID-DKR-001", self.ids(found))

    def test_kubernetes_hardening_controls(self):
        text = (
            "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n"
            "      automountServiceAccountToken: true\n      containers:\n        - name: app\n"
            "          image: demo:1.0\n          ports:\n            - containerPort: 8080\n              hostPort: 8080\n"
            "          securityContext:\n            readOnlyRootFilesystem: false\n            capabilities:\n              add: [ALL]\n"
            "            seccompProfile:\n              type: Unconfined\n"
        )
        found = self.scan({"deployment.yaml": text})
        self.assertTrue({"SID-K8S-006", "SID-K8S-007", "SID-K8S-008", "SID-K8S-009", "SID-K8S-010", "SID-K8S-011"}.issubset(self.ids(found)))

    def test_kubernetes_root_user_and_host_path(self):
        text = (
            "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: app\n"
            "      securityContext:\n        runAsUser: 0\n"
            "  volumes:\n    - name: host\n      hostPath:\n        path: /var/run\n"
        )
        self.assertTrue({"SID-K8S-004", "SID-K8S-005"}.issubset(self.ids(self.scan({"pod.yaml": text}))))

    def test_terraform_detects_public_ssh_exact_port(self):
        text = 'resource "aws_security_group" "web" {\n ingress {\n  cidr_blocks = ["0.0.0.0/0"]\n  protocol = "tcp"\n  from_port = 22\n  to_port = 22\n }\n}\n'
        self.assertIn("SID-TF-001", self.ids(self.scan({"main.tf": text})))

    def test_terraform_detects_admin_ports_inside_wide_range(self):
        text = 'resource "aws_security_group" "web" {\n ingress {\n  cidr_blocks = ["0.0.0.0/0"]\n  protocol = "-1"\n  from_port = 0\n  to_port = 65535\n }\n}\n'
        ids = self.ids(self.scan({"main.tf": text}))
        self.assertTrue({"SID-TF-001", "SID-TF-002"}.issubset(ids))

    def test_terraform_detects_public_read_write_acl(self):
        text = 'resource "aws_s3_bucket_acl" "public" {\n acl = "public-read-write"\n}\n'
        self.assertIn("SID-TF-003", self.ids(self.scan({"bucket.tf": text})))

    def test_terraform_detects_public_database(self):
        text = 'resource "aws_db_instance" "db" {\n publicly_accessible = true\n}\n'
        self.assertIn("SID-TF-004", self.ids(self.scan({"database.tf": text})))

    def test_ai_skips_without_credentials(self):
        original = [{"rule_id": "SID-CI-001", "severity": "high"}]
        result, warning = triage_findings(original, api_key="", model="")
        self.assertIs(result, original)
        self.assertIsNotNone(warning)

    def test_ai_only_sends_finding_metadata(self):
        class Response:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self):
                answer = {"items": [{"index": 0, "priority": "P1", "confidence": "high", "rationale": "Review", "next_step": "Fix"}]}
                return json.dumps({"choices": [{"message": {"content": json.dumps(answer)}}]}).encode()
        finding = {"rule_id": "SID-CI-001", "severity": "high", "title": "Unpinned", "message": "Mutable ref",
                   "file": "ci.yml", "line": 4, "recommendation": "Pin it", "source_snippet": "private source"}
        with patch("sid.ai_triage.urllib.request.urlopen", return_value=Response()) as mocked:
            result, warning = triage_findings([finding], api_key="test", model="test", provider="openai-compatible", base_url="https://api.openai.com/v1")
        payload = json.loads(mocked.call_args.args[0].data.decode())
        self.assertNotIn("private source", payload["messages"][1]["content"])
        self.assertIsNone(warning)
        self.assertTrue(result[0]["ai_triage"]["advisory_only"])

    def test_clean_workflow_has_no_findings(self):
        pin = "0123456789abcdef0123456789abcdef01234567"
        text = (
            "name: CI\non: [push]\npermissions:\n  contents: read\njobs:\n  build:\n"
            "    steps:\n      - uses: actions/checkout@" + pin + "\n        with:\n"
            "          persist-credentials: false\n"
        )
        self.assertEqual(self.scan({".github/workflows/ci.yml": text, ".gitignore": ".env\n.env.*\n"}), [])

    def test_missing_path_raises(self):
        with self.assertRaises(FileNotFoundError):
            scan_path("/path/that/does/not/exist-for-sid")

    def test_docker_secret_variable_reference_is_not_flagged(self):
        value = "$" + "{API_TOKEN}"
        found = self.scan({"Dockerfile": "FROM python:3.12\nENV API_TOKEN=" + value + "\nUSER app\n"})
        self.assertNotIn("SID-DKR-005", self.ids(found))

    def test_rules_are_deterministically_sorted(self):
        found = self.scan({"Dockerfile": "FROM python:latest\n"})
        order = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        keys = [(-order[item.severity], item.file, item.line, item.rule_id) for item in found]
        self.assertEqual(keys, sorted(keys))


if __name__ == "__main__":
    unittest.main()
