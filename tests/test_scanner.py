from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import json
from sid.scanner import scan_path
from sid.ai_triage import triage_findings


class SIDTests(unittest.TestCase):
    def scan(self, files):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, content in files.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            return scan_path(root)

    def ids(self, findings):
        return {x.rule_id for x in findings}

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

    def test_dockerfile_root_secret_and_unpinned_image(self):
        found = self.scan({"Dockerfile": "FROM python:latest\nENV API_TOKEN=literal-secret\nUSER root\n"})
        self.assertTrue({"SID-DKR-001", "SID-DKR-002", "SID-DKR-005"}.issubset(self.ids(found)))

    def test_kubernetes_security_settings(self):
        text = "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          image: demo:latest\n          securityContext:\n            privileged: true\n            allowPrivilegeEscalation: true\n"
        found = self.scan({"deployment.yaml": text})
        self.assertTrue({"SID-K8S-001", "SID-K8S-002", "SID-K8S-006"}.issubset(self.ids(found)))

    def test_terraform_public_ssh(self):
        text = 'resource "aws_security_group" "web" {\n ingress {\n  cidr_blocks = ["0.0.0.0/0"]\n  to_port = 22\n  from_port = 22\n }\n}\n'
        self.assertIn("SID-TF-001", self.ids(self.scan({"main.tf": text})))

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
            result, warning = triage_findings([finding], api_key="test", model="test")
        payload = json.loads(mocked.call_args.args[0].data.decode())
        self.assertNotIn("private source", payload["messages"][1]["content"])
        self.assertIsNone(warning)
        self.assertTrue(result[0]["ai_triage"]["advisory_only"])

    def test_clean_workflow_has_no_findings(self):
        pin = "0123456789abcdef0123456789abcdef01234567"
        text = f"name: CI\non: [push]\npermissions:\n  contents: read\njobs:\n  build:\n    steps:\n      - uses: actions/checkout@{pin}\n        with:\n          persist-credentials: false\n"
        self.assertEqual(self.scan({".github/workflows/ci.yml": text}), [])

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
        keys = [(-order[x.severity], x.file, x.line, x.rule_id) for x in found]
        self.assertEqual(keys, sorted(keys))


if __name__ == "__main__":
    unittest.main()
