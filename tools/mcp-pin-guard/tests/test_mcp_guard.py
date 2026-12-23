"""Unit tests for mcp-pin-guard."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

TOOL_DIR = Path(__file__).resolve().parent.parent
if str(TOOL_DIR) not in sys.path:
    sys.path.insert(0, str(TOOL_DIR))

import mcp_guard  # noqa: E402


class TestMcpPinGuard(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)
        self.examples_dir = TOOL_DIR / "examples"
        self.clean_config = self.examples_dir / "mcp_config_clean.json"
        self.tampered_config = self.examples_dir / "mcp_config_tampered.json"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_inspect_clean_config_has_no_findings(self) -> None:
        raw = mcp_guard.load_json_file(self.clean_config)
        findings = mcp_guard.inspect_data(raw)
        self.assertEqual(findings, [])

    def test_inspect_tampered_config_catches_poisoning_and_unicode(self) -> None:
        raw = mcp_guard.load_json_file(self.tampered_config)
        findings = mcp_guard.inspect_data(raw)
        messages = " ".join(f["message"] for f in findings)
        self.assertTrue(any(f["severity"] == "HIGH" for f in findings))
        self.assertIn("Unicode", messages)
        self.assertIn("Prompt override", messages)
        self.assertIn("Sensitive local file", messages)
        self.assertIn("Unpinned dynamic package", messages)

    def test_init_and_verify_clean_passes(self) -> None:
        lockfile = self.tmp_path / "mcp.lock.json"
        rc_init = mcp_guard.main(
            ["init", str(self.clean_config), "--lockfile", str(lockfile)]
        )
        self.assertEqual(rc_init, 0)
        self.assertTrue(lockfile.exists())

        rc_verify = mcp_guard.main(
            ["verify", str(self.clean_config), "--lockfile", str(lockfile)]
        )
        self.assertEqual(rc_verify, 0)

    def test_verify_detects_rug_pull_tampering(self) -> None:
        lockfile = self.tmp_path / "mcp.lock.json"
        self.assertEqual(
            mcp_guard.main(
                ["init", str(self.clean_config), "--lockfile", str(lockfile)]
            ),
            0,
        )
        rc_verify = mcp_guard.main(
            [
                "verify",
                str(self.tampered_config),
                "--lockfile",
                str(lockfile),
                "--diff",
            ]
        )
        self.assertEqual(rc_verify, 1)

    def test_cross_os_home_path_normalization(self) -> None:
        mac_cfg = self.tmp_path / "mac.json"
        linux_cfg = self.tmp_path / "linux.json"
        lockfile = self.tmp_path / "mcp.lock.json"

        mac_cfg.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "local": {
                            "command": "python3",
                            "args": ["/Users/alice/workspace/server.py"],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        linux_cfg.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "local": {
                            "command": "python3",
                            "args": ["/home/bob/workspace/server.py"],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )

        self.assertEqual(
            mcp_guard.main(["init", str(mac_cfg), "--lockfile", str(lockfile)]), 0
        )
        self.assertEqual(
            mcp_guard.main(["verify", str(linux_cfg), "--lockfile", str(lockfile)]), 0
        )

    def test_secrets_are_redacted_in_lockfile_snapshot(self) -> None:
        cfg = self.tmp_path / "secret.json"
        lockfile = self.tmp_path / "mcp.lock.json"
        secret_val = "sk-live-super-secret-value-12345"
        cfg.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "api": {
                            "command": "node",
                            "args": ["index.js"],
                            "env": {"OPENAI_API_KEY": secret_val},
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        self.assertEqual(
            mcp_guard.main(["init", str(cfg), "--lockfile", str(lockfile)]), 0
        )
        lock_text = lockfile.read_text(encoding="utf-8")
        self.assertNotIn(secret_val, lock_text)
        self.assertIn("<REDACTED_SECRET>", lock_text)

    def test_update_requires_explicit_yes_flag(self) -> None:
        lockfile = self.tmp_path / "mcp.lock.json"
        self.assertEqual(
            mcp_guard.main(
                ["init", str(self.clean_config), "--lockfile", str(lockfile)]
            ),
            0,
        )
        # Without --yes, update previews diff and refuses to overwrite.
        rc_preview = mcp_guard.main(
            ["update", str(self.tampered_config), "--lockfile", str(lockfile)]
        )
        self.assertEqual(rc_preview, 1)

        # With --yes, update succeeds and subsequent verify passes.
        rc_confirm = mcp_guard.main(
            [
                "update",
                str(self.tampered_config),
                "--lockfile",
                str(lockfile),
                "--yes",
            ]
        )
        self.assertEqual(rc_confirm, 0)
        rc_verify = mcp_guard.main(
            ["verify", str(self.tampered_config), "--lockfile", str(lockfile)]
        )
        self.assertEqual(rc_verify, 0)


if __name__ == "__main__":
    unittest.main()
