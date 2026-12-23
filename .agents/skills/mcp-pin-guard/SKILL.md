---
name: mcp-pin-guard
description: Inspect MCP server configs and tool definitions for tool-poisoning payloads and verify cryptographic SHA-256 lockfiles to prevent post-approval rug-pull attacks.
---

# mcp-pin-guard Skill

Use this skill whenever a user adds, edits, or audits an MCP configuration file (`mcp_config.json`, `mcp.json`, `claude_desktop_config.json`) or an exported MCP `tools/list` JSON manifest.

## Procedure

1. **Static Inspection (Read-Only):**
   Run `inspect` first to check for hidden Unicode, prompt-injection markers, sensitive file references, unpinned `npx`/`uvx` packages, or plaintext `http://` endpoints:
   ```bash
   python3 tools/mcp-pin-guard/mcp_guard.py inspect <path-to-mcp-config.json>
   ```
2. **Verify Against Existing Lockfile (If Present):**
   If a lockfile (e.g., `mcp.lock.json`) exists, verify integrity before trusting or executing any MCP server:
   ```bash
   python3 tools/mcp-pin-guard/mcp_guard.py verify <path-to-mcp-config.json> --lockfile mcp.lock.json --diff
   ```
   - If exit code is `1`, **stop** and show the user the exact diff. Do not auto-approve with `--yes`.
3. **Create Initial Lockfile (Only When User Approves):**
   After the user confirms the inspected config is safe, pin it:
   ```bash
   python3 tools/mcp-pin-guard/mcp_guard.py init <path-to-mcp-config.json> --lockfile mcp.lock.json
   ```
