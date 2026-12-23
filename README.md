# Zero-Dollar AI Defense

**Practical, zero-dependency open-source security guardrails and Agent Skills for teams building with AI agents, MCP servers, and LLMs.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

---

## Why This Repo Exists

Most teams adopting AI coding assistants, MCP (Model Context Protocol) servers, and RAG pipelines don't have a \$100k AI security platform—and shouldn't need one to establish basic hygiene.

Every tool in this suite follows four strict product rules:
1. **\$0 to run:** Zero paid APIs, zero SaaS lock-in.
2. **Zero external runtime dependencies:** Pure Python 3.10+ standard library (no supply-chain bloat just to run a security check).
3. **Safe by default:** Read-only unless you pass an explicit write flag; designed for real-world developer ergonomics (CI-ready, cross-OS, diff previews).
4. **Agent-native:** Every tool ships with both a CLI and a standardized `.agents/skills/<tool>/SKILL.md` so your AI coding agents can run security checks themselves.

---

## Tools in This Suite

| Tool | Threat Addressed | OWASP MCP / AI Mapping | Status |
| :--- | :--- | :--- | :--- |
| **[`mcp-pin-guard`](tools/mcp-pin-guard/)** | MCP tool poisoning & post-approval "rug-pull" tampering | OWASP MCP03 (Tool Poisoning), MCP04 (Supply Chain) | **v0.1.0 Ready** |
| `prompt-injection-linter` | Hidden Unicode, zero-width chars & indirect prompt injections in docs/RAG | OWASP MCP06 (Contextual Prompt Injection) | Planned (v0.2.0) |
| `slopsquatting-guard` | Hallucinated & maliciously registered PyPI/npm packages | Software Supply Chain | Planned (v0.3.0) |

---

## Quickstart (`mcp-pin-guard`)

```bash
# 1. Inspect an MCP config for suspicious tool-poisoning patterns (read-only)
python3 tools/mcp-pin-guard/mcp_guard.py inspect tools/mcp-pin-guard/examples/mcp_config_clean.json

# 2. Pin (cryptographically lock) your vetted MCP configuration
python3 tools/mcp-pin-guard/mcp_guard.py init tools/mcp-pin-guard/examples/mcp_config_clean.json \
  --lockfile /tmp/mcp.lock.json

# 3. Verify integrity (passes on clean config, fails with diff on tampered config)
python3 tools/mcp-pin-guard/mcp_guard.py verify tools/mcp-pin-guard/examples/mcp_config_clean.json \
  --lockfile /tmp/mcp.lock.json

# 4. Watch it catch a silent "rug-pull" modification
python3 tools/mcp-pin-guard/mcp_guard.py verify tools/mcp-pin-guard/examples/mcp_config_tampered.json \
  --lockfile /tmp/mcp.lock.json --diff
```

---

## Repository Structure

```text
zero-dollar-ai-defense/
├── .agents/skills/          # AI Agent Skills (SKILL.md) for each tool
├── .github/workflows/       # Cross-OS CI (Ubuntu + macOS)
├── tools/
│   └── mcp-pin-guard/       # PRD, CLI, examples, and unit tests
├── AGENTS.md                # Engineering & safety standards for contributors/agents
├── CITATION.cff             # Academic citation metadata (GitHub "Cite this repository")
├── SECURITY.md              # Vulnerability disclosure policy
└── LICENSE                  # MIT License
```

---

## Running Tests

```bash
python3 -m unittest discover -s tools/mcp-pin-guard/tests -p "test_*.py" -v
```

---

## Citation

If you use `zero-dollar-ai-defense` in research, benchmarks, or security audits, please use the **"Cite this repository"** button on GitHub (powered by [`CITATION.cff`](CITATION.cff)).

---

## Author

Built by **Chetna Bakhshi** — ML Program Manager building open-source AI security products.
Connect on [LinkedIn](https://www.linkedin.com/in/chetna-bakhshi/).
