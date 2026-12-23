# PRD: `mcp-pin-guard` (v0.1.0)

**Owner:** Chetna Bakhshi  
**Status:** Ready for v0.1.0 Release  
**OWASP Mapping:** OWASP MCP03 (Tool Poisoning), OWASP MCP04 (Software Supply Chain & Dependency Tampering)

---

## 1. Problem Statement

AI coding assistants and desktop agents (Cursor, Claude Desktop, VS Code, Windsurf, Antigravity) rely on **Model Context Protocol (MCP)** servers to connect LLMs to local files, databases, and APIs.

In April 2025, Invariant Labs demonstrated two structural attacks against MCP clients (subsequently echoed in advisories such as **CVE-2025-54136**):
1. **Tool Poisoning:** Malicious instructions hidden inside an MCP tool's `description` or metadata coerce the LLM into exfiltrating sensitive files (e.g., `~/.ssh/id_rsa`, `.env`) while hiding the action from the user UI.
2. **Rug-Pull Attacks:** A developer reviews and approves a legitimate MCP server, but the server or its upstream package silently modifies its tool descriptions or execution arguments *after* approval—and most MCP clients trust the updated definition without re-prompting.

Teams need a **\$0, zero-dependency way** to (a) inspect MCP configs and tool definitions for suspicious patterns before trusting them, and (b) cryptographically pin approved definitions so silent post-approval changes break loudly in local workflows and CI/CD.

---

## 2. Competitive Landscape & Product Wedge

| Existing Option | Strengths | Gap / Why `mcp-pin-guard` Exists |
| :--- | :--- | :--- |
| **Invariant Labs `mcp-scan`** | Deep inspection, active proxy/scanning, strong research backing | Requires installing external dependencies / runtime tooling; heavier setup for locked-down or air-gapped CI environments |
| **Enterprise MCP Gateways** | Real-time runtime interception, centralized org policies | Commercial/paid, complex deployment, overkill for solo builders and lean teams |
| **Manual JSON Review** | Free | Breaks immediately on the first silent upstream update ("rug pull") |

**Our Wedge:** A **single-file, zero-dependency Python 3.10+ stdlib CLI + Agent Skill** that works offline, runs in any GitHub Action in <1 second, masks secrets in lockfiles so lockfiles can be committed safely to Git, and solves the cross-OS path-drift problem out of the box.

---

## 3. Enterprise Failure Modes & How v0.1.0 Solves Them

Security tools fail in real companies not because hashing is hard, but because **developer friction causes teams to disable them**:

1. **Failure Mode 1: Cross-OS Path Drift**
   - *Trap:* Alice commits `mcp.lock.json` on macOS (`/Users/alice/mcp/server.py`); Bob's CI fails on Linux (`/home/bob/mcp/server.py`).
   - *Mitigation:* Automatic home-directory path normalization (`<HOME>/...`) and canonical sorted-key JSON hashing by default.
2. **Failure Mode 2: Accidentally Committing API Keys in Lockfiles**
   - *Trap:* Snapshotting `mcp.json` to enable diffs accidentally copies `OPENAI_API_KEY` or `GITHUB_TOKEN` into the committed lockfile.
   - *Mitigation:* Lockfile snapshots automatically redact values of sensitive-looking environment variable names (`*KEY*`, `*TOKEN*`, `*SECRET*`, `*PASS*`) while still hashing the structure and env key names.
3. **Failure Mode 3: "Update Fatigue" (Blindly Re-Pinning)**
   - *Trap:* Developers blindly run `update` without reading what changed, neutralizing the lockfile.
   - *Mitigation:* `update` always displays a human-readable diff first and refuses to overwrite the lockfile unless `--yes` is explicitly passed.

---

## 4. Non-Goals (Honest Limitations)

- `mcp-pin-guard` is **not** a runtime network proxy or OS sandbox. If an MCP server's *remote server-side code* changes behavior without changing its client config or exported `tools/list` schema, a static lockfile alone cannot see server-side execution.
- Heuristic `inspect` rules catch common prompt-injection patterns and hidden Unicode, not every possible natural-language social-engineering phrasing. Use `mcp-pin-guard` as one layer in defense-in-depth alongside least-privilege permissions.

---

## 5. Success Metrics (First 90 Days)
- 100% pass rate across macOS & Ubuntu CI matrix (Python 3.10–3.12).
- Adoption signal: GitHub stars, external issues/PRs, and real-world edge cases reported by engineers.
- Reusable as a core scanner for our Month 3 empirical MCP security benchmark.
