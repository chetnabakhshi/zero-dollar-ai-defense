# `mcp-pin-guard`

**Zero-dependency cryptographic lockfile & tool-poisoning inspector for Model Context Protocol (MCP) configurations.**

- **OWASP MCP Mapping:** MCP03 (Tool Poisoning), MCP04 (Software Supply Chain & Dependency Tampering)
- **Runtime Requirements:** Python 3.10+ standard library only (`pip install` not required)
- **Safety Model:** Read-only by default; redacts sensitive env values in lockfiles; cross-OS path normalization built in.

---

## 30-Second Quickstart

```bash
# 1. Inspect an MCP config (or tools/list JSON) for tool-poisoning patterns
python3 mcp_guard.py inspect examples/mcp_config_clean.json
python3 mcp_guard.py inspect examples/mcp_config_tampered.json

# 2. Pin your vetted MCP config to a SHA-256 lockfile
python3 mcp_guard.py init examples/mcp_config_clean.json --lockfile /tmp/mcp.lock.json

# 3. Verify integrity (exit code 0 = clean, exit code 1 = drift/tampering)
python3 mcp_guard.py verify examples/mcp_config_clean.json --lockfile /tmp/mcp.lock.json

# 4. Simulate a silent "rug-pull" attack and see the diff
python3 mcp_guard.py verify examples/mcp_config_tampered.json --lockfile /tmp/mcp.lock.json --diff

# 5. Explicitly review and approve intentional updates
python3 mcp_guard.py update examples/mcp_config_tampered.json --lockfile /tmp/mcp.lock.json --yes
```

---

## What It Catches

| Check | Command | What It Prevents |
| :--- | :--- | :--- |
| **Canonical SHA-256 Lockfile** | `init` / `verify` | Silent post-approval "rug-pull" changes to MCP servers, args, or tool descriptions |
| **Hidden Unicode & BiDi Scanner** | `inspect` | Zero-width (`U+200B`) or BiDi override characters hiding instructions from human reviewers |
| **Prompt-Injection Heuristics** | `inspect` | `<IMPORTANT>`, `"do not tell the user"`, SSH/env file exfiltration instructions |
| **Unpinned Package Check** | `inspect` | `npx -y @scope/pkg` or `uvx pkg` running floating latest versions without a version pin |
| **Insecure Transport & Secret Check** | `inspect` | Plaintext `http://` remote MCP endpoints and hardcoded API keys in config JSON |

---

## Designed for Real Teams (Failure Modes Solved)

1. **Cross-OS Path Drift:** Home paths (`/Users/alice/...`, `/home/bob/...`, `C:\Users\alice\...`) are automatically normalized to `<HOME>/...` before hashing so macOS, Linux, and Windows teammates share one lockfile cleanly.
2. **Safe-to-Commit Lockfiles:** Environment variables matching `*KEY*`, `*TOKEN*`, `*SECRET*`, `*PASS*`, etc. are redacted as `<REDACTED_SECRET>` in lockfile snapshots so you don't leak credentials into Git.
3. **Anti-Rubber-Stamp Updates:** `update` prints the full unified diff first and requires `--yes` to overwrite the lockfile.

---

## Honest Limitations

`mcp-pin-guard` verifies **client-side MCP configurations and exported `tools/list` schemas**. It is not a runtime network proxy or OS sandbox; pair it with least-privilege permissions and pinned server versions for defense-in-depth.

See [`PRD.md`](PRD.md) for the full product specification and competitive comparison.
