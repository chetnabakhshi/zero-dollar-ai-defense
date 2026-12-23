# AGENTS.md — Repository Engineering & Safety Standards

This file defines mandatory rules for human contributors and AI coding agents working in `zero-dollar-ai-defense`.

## Core Principles
1. **Zero External Runtime Dependencies:** All tools must run on **Python 3.10+ standard library only**. Do not require `pip install` of third-party packages for core CLI execution.
2. **Read-Only / Fail-Safe by Default:** Scanning and verification commands must never mutate user files. Any write operation (such as creating or updating a lockfile) must require an explicit subcommand or flag (`init`, `update`).
3. **Cross-Platform Determinism:** All tools must behave identically on macOS and Linux (normalize paths, sort JSON keys canonically, avoid OS-specific shell assumptions).
4. **Clear Exit Codes for CI/CD:**
   - `0`: Clean / verified.
   - `1`: Security finding, integrity mismatch, or policy violation.
   - `2`: Usage error, missing file, or invalid configuration.
5. **Every Tool Must Include:**
   - `PRD.md` (1-page product spec: problem, competitive landscape, failure modes, non-goals)
   - `README.md` (30-second quickstart, limitations, enterprise adoption notes)
   - `tests/test_*.py` (`unittest` suite covering happy path, tampering/adversarial cases, and edge cases)
   - `examples/` (safe benign + simulated malicious fixtures for reproducible demos)
   - `.agents/skills/<tool-name>/SKILL.md` (standardized agent skill with YAML frontmatter)
6. **Citation Discipline:** Never include unverified CVEs, breach counts, or statistics in docs or specifications. Every factual claim must map to a verified primary source.
