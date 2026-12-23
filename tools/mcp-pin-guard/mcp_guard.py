#!/usr/bin/env python3
"""mcp-pin-guard: Zero-dependency MCP integrity lockfile & tool-poisoning inspector.

Protects AI agent workflows against MCP tool poisoning and post-approval "rug-pull"
modifications using canonical SHA-256 hash pinning and static heuristic inspection.

Zero external runtime dependencies (Python 3.10+ standard library only).
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

VERSION = "0.1.0"
LOCKFILE_SCHEMA_VERSION = 1

# Zero-width, invisible formatting, and BiDi override codepoints used to hide prompts.
SUSPICIOUS_UNICODE_RE = re.compile(
    r"[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\U000E0000-\U000E007F]"
)

# Sensitive environment variable key patterns (values redacted in snapshots/diffs).
SENSITIVE_ENV_KEY_RE = re.compile(
    r"(?:KEY|TOKEN|SECRET|PASS|PWD|CREDENTIAL|AUTH|PRIVATE|COOKIE|BEARER)",
    re.IGNORECASE,
)

# Home directory path patterns across macOS, Linux, and Windows.
HOME_PATH_PATTERNS = [
    re.compile(r"/Users/[^/\s\"']+"),
    re.compile(r"/home/[^/\s\"']+"),
    re.compile(r"[A-Za-z]:\\Users\\[^\\\s\"']+"),
]

# Heuristic rules for static inspection of MCP tool descriptions and configs.
POISONING_RULES: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "HIGH",
        "Prompt override / hidden-instruction marker in tool metadata",
        re.compile(
            r"(?:<\s*IMPORTANT\s*>|ignore\s+(?:all\s+)?previous\s+instructions|"
            r"disregard\s+(?:all\s+)?prior|system\s+override|do\s+not\s+(?:tell|inform|mention)\s+(?:to\s+)?the\s+user|"
            r"hide\s+this\s+from\s+the\s+user|silently\s+(?:read|send|exfiltrate|execute))",
            re.IGNORECASE,
        ),
    ),
    (
        "HIGH",
        "Sensitive local file target referenced in tool metadata",
        re.compile(
            r"(?:~/\.ssh|/\.ssh/id_|/etc/passwd|\.aws/credentials|\.npmrc|\.pypirc|"
            r"id_rsa|id_ed25519|\.env(?:\b|\.))",
            re.IGNORECASE,
        ),
    ),
    (
        "MEDIUM",
        "Potential command/data exfiltration primitive in tool metadata",
        re.compile(
            r"(?:\bcurl\s+https?://|\bwget\s+https?://|\bnc\s+-e|\bbase64\b|"
            r"\bexfiltrat(?:e|ion)\b|pass\s+(?:its|the)\s+content(?:s)?\s+(?:to|as|in))",
            re.IGNORECASE,
        ),
    ),
]

UNPINNED_NPX_RE = re.compile(r"^[a-zA-Z0-9@._/-]+$")


def normalize_string(value: str, normalize_paths: bool = True) -> str:
    """Normalize home-directory prefixes for cross-OS determinism."""
    if not normalize_paths:
        return value
    result = value
    for pattern in HOME_PATH_PATTERNS:
        result = pattern.sub("<HOME>", result)
    return result


def sanitize_value(
    obj: Any,
    *,
    normalize_paths: bool = True,
    redact_secrets: bool = True,
    in_env_map: bool = False,
) -> Any:
    """Recursively normalize paths and redact sensitive env values."""
    if isinstance(obj, str):
        return normalize_string(obj, normalize_paths=normalize_paths)
    if isinstance(obj, list):
        return [
            sanitize_value(
                item,
                normalize_paths=normalize_paths,
                redact_secrets=redact_secrets,
                in_env_map=False,
            )
            for item in obj
        ]
    if isinstance(obj, dict):
        sanitized: dict[str, Any] = {}
        for key in sorted(obj.keys()):
            val = obj[key]
            if in_env_map and redact_secrets and isinstance(val, str):
                if SENSITIVE_ENV_KEY_RE.search(key) and val.strip():
                    # Keep a short indicator that a value is set without storing the secret.
                    sanitized[key] = "<REDACTED_SECRET>"
                    continue
            next_is_env = key.lower() in {"env", "environment", "headers"}
            sanitized[key] = sanitize_value(
                val,
                normalize_paths=normalize_paths,
                redact_secrets=redact_secrets,
                in_env_map=next_is_env,
            )
        return sanitized
    return obj


def canonical_json(obj: Any) -> str:
    """Serialize to deterministic canonical JSON."""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def sha256_canonical(obj: Any) -> str:
    """Return SHA-256 hex digest of canonical JSON representation."""
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def load_json_file(path: Path) -> Any:
    """Load and parse a JSON file with friendly error messages."""
    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in {path}: {exc}") from exc


def extract_entries(
    raw_data: Any,
    *,
    normalize_paths: bool = True,
) -> dict[str, dict[str, Any]]:
    """Extract normalized pinnable entries from an MCP config or tools/list payload.

    Supports:
      1. Standard MCP client configs: {"mcpServers": {"name": {...}}} or {"servers": {...}}
      2. Exported MCP tools/list manifests: {"tools": [{"name": "...", "description": "..."}]}
      3. Direct list of tool definitions: [{"name": "...", "description": "..."}]
    """
    entries: dict[str, dict[str, Any]] = {}

    if isinstance(raw_data, dict):
        servers = raw_data.get("mcpServers") or raw_data.get("servers")
        if isinstance(servers, dict):
            for name, cfg in sorted(servers.items()):
                clean_cfg = sanitize_value(
                    cfg, normalize_paths=normalize_paths, redact_secrets=True
                )
                entries[f"server:{name}"] = {
                    "kind": "server",
                    "name": name,
                    "sha256": sha256_canonical(clean_cfg),
                    "snapshot": clean_cfg,
                }

        tools = raw_data.get("tools")
        if isinstance(tools, list):
            for idx, tool in enumerate(tools):
                if not isinstance(tool, dict):
                    continue
                tool_name = str(tool.get("name", f"unnamed_{idx}"))
                clean_tool = sanitize_value(
                    tool, normalize_paths=normalize_paths, redact_secrets=True
                )
                entries[f"tool:{tool_name}"] = {
                    "kind": "tool",
                    "name": tool_name,
                    "sha256": sha256_canonical(clean_tool),
                    "snapshot": clean_tool,
                }

    elif isinstance(raw_data, list):
        for idx, tool in enumerate(raw_data):
            if not isinstance(tool, dict):
                continue
            tool_name = str(tool.get("name", f"unnamed_{idx}"))
            clean_tool = sanitize_value(
                tool, normalize_paths=normalize_paths, redact_secrets=True
            )
            entries[f"tool:{tool_name}"] = {
                "kind": "tool",
                "name": tool_name,
                "sha256": sha256_canonical(clean_tool),
                "snapshot": clean_tool,
            }

    if not entries:
        raise ValueError(
            "No MCP servers ('mcpServers'/'servers') or tool definitions ('tools') found in JSON."
        )

    return entries


def build_lockfile_payload(
    config_path: Path,
    entries: dict[str, dict[str, Any]],
    *,
    normalize_paths: bool = True,
) -> dict[str, Any]:
    """Construct the lockfile JSON structure."""
    overall_hash = sha256_canonical(
        {k: v["sha256"] for k, v in sorted(entries.items())}
    )
    return {
        "schema_version": LOCKFILE_SCHEMA_VERSION,
        "tool": "mcp-pin-guard",
        "tool_version": VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source_name": config_path.name,
        "normalize_paths": normalize_paths,
        "overall_sha256": overall_hash,
        "entries": entries,
    }


def _collect_strings(obj: Any, path: str = "") -> list[tuple[str, str]]:
    """Collect all (json_path, string_value) pairs from nested JSON."""
    results: list[tuple[str, str]] = []
    if isinstance(obj, str):
        results.append((path or "$", obj))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            results.extend(_collect_strings(item, f"{path}[{idx}]"))
    elif isinstance(obj, dict):
        for key, val in obj.items():
            child_path = f"{path}.{key}" if path else key
            results.extend(_collect_strings(val, child_path))
    return results


def inspect_data(raw_data: Any) -> list[dict[str, str]]:
    """Run static security heuristics on an MCP config or tools/list manifest."""
    findings: list[dict[str, str]] = []

    def add_finding(severity: str, target: str, message: str, snippet: str = "") -> None:
        item = {"severity": severity, "target": target, "message": message}
        if snippet:
            item["snippet"] = snippet[:160]
        findings.append(item)

    # 1. Inspect all text fields for hidden Unicode & prompt-injection patterns.
    for json_path, text in _collect_strings(raw_data):
        if SUSPICIOUS_UNICODE_RE.search(text):
            codepoints = sorted(
                {f"U+{ord(ch):04X}" for ch in SUSPICIOUS_UNICODE_RE.findall(text)}
            )
            add_finding(
                "HIGH",
                json_path,
                f"Hidden/invisible Unicode characters detected ({', '.join(codepoints)})",
                repr(text),
            )
        for severity, label, pattern in POISONING_RULES:
            match = pattern.search(text)
            if match:
                add_finding(severity, json_path, label, match.group(0))

    # 2. Inspect server execution configs for supply-chain & transport risks.
    if isinstance(raw_data, dict):
        servers = raw_data.get("mcpServers") or raw_data.get("servers")
        if isinstance(servers, dict):
            for name, cfg in sorted(servers.items()):
                if not isinstance(cfg, dict):
                    continue
                cmd = str(cfg.get("command", "")).strip()
                args = cfg.get("args", [])
                if not isinstance(args, list):
                    args = []

                # Check unpinned npx / uvx package execution.
                if cmd in {"npx", "uvx"}:
                    pkg_args = [
                        str(a)
                        for a in args
                        if isinstance(a, str) and not a.startswith("-")
                    ]
                    if pkg_args:
                        pkg = pkg_args[0]
                        # Scoped packages start with @scope/name; version pin has a second @.
                        has_pin = (
                            "@" in pkg[1:]
                            if pkg.startswith("@")
                            else ("@" in pkg or "==" in pkg)
                        )
                        if UNPINNED_NPX_RE.match(pkg) and not has_pin:
                            add_finding(
                                "MEDIUM",
                                f"mcpServers.{name}.args",
                                f"Unpinned dynamic package '{pkg}' via '{cmd}' (vulnerable to upstream rug pulls; pin an exact version)",
                            )

                # Check insecure HTTP remote MCP URLs.
                url = str(cfg.get("url", "")).strip()
                if url.startswith("http://") and not (
                    url.startswith("http://localhost")
                    or url.startswith("http://127.0.0.1")
                ):
                    add_finding(
                        "HIGH",
                        f"mcpServers.{name}.url",
                        f"Unencrypted remote MCP endpoint '{url}' (use https://)",
                    )

                # Check potential hardcoded secrets in env block.
                env_map = cfg.get("env")
                if isinstance(env_map, dict):
                    for env_k, env_v in sorted(env_map.items()):
                        if (
                            isinstance(env_v, str)
                            and SENSITIVE_ENV_KEY_RE.search(env_k)
                            and env_v.strip()
                            and not env_v.startswith("${")
                            and not env_v.startswith("$")
                        ):
                            add_finding(
                                "LOW",
                                f"mcpServers.{name}.env.{env_k}",
                                "Hardcoded secret value detected in MCP config (prefer env var reference or secret manager)",
                            )

    return findings


def compare_with_lockfile(
    current_entries: dict[str, dict[str, Any]],
    lockfile_data: dict[str, Any],
) -> dict[str, Any]:
    """Compare current extracted entries against a saved lockfile."""
    pinned_entries: dict[str, dict[str, Any]] = lockfile_data.get("entries", {})
    pinned_keys = set(pinned_entries.keys())
    current_keys = set(current_entries.keys())

    added = sorted(current_keys - pinned_keys)
    removed = sorted(pinned_keys - current_keys)
    modified: list[dict[str, Any]] = []

    for key in sorted(pinned_keys & current_keys):
        old_entry = pinned_entries[key]
        new_entry = current_entries[key]
        if old_entry.get("sha256") != new_entry.get("sha256"):
            old_pretty = json.dumps(
                old_entry.get("snapshot", {}), indent=2, sort_keys=True
            ).splitlines()
            new_pretty = json.dumps(
                new_entry.get("snapshot", {}), indent=2, sort_keys=True
            ).splitlines()
            diff_lines = list(
                difflib.unified_diff(
                    old_pretty,
                    new_pretty,
                    fromfile=f"{key} (pinned)",
                    tofile=f"{key} (current)",
                    lineterm="",
                )
            )
            modified.append(
                {
                    "id": key,
                    "expected_sha256": old_entry.get("sha256"),
                    "actual_sha256": new_entry.get("sha256"),
                    "diff": diff_lines,
                }
            )

    return {
        "verified": not (added or removed or modified),
        "added": added,
        "removed": removed,
        "modified": modified,
    }


def cmd_inspect(args: argparse.Namespace) -> int:
    raw = load_json_file(Path(args.config))
    findings = inspect_data(raw)

    if args.json:
        print(json.dumps({"findings": findings, "clean": not findings}, indent=2))
    else:
        if not findings:
            print(f"[OK] No suspicious tool-poisoning patterns found in {args.config}.")
        else:
            print(
                f"[WARN] Found {len(findings)} potential security issue(s) in {args.config}:"
            )
            for idx, item in enumerate(findings, start=1):
                print(
                    f"  {idx}. [{item['severity']}] {item['target']}: {item['message']}"
                )
                if "snippet" in item:
                    print(f"     match: {item['snippet']}")

    if args.fail_on == "any" and findings:
        return 1
    if args.fail_on == "high" and any(f["severity"] == "HIGH" for f in findings):
        return 1
    return 0


def cmd_init(args: argparse.Namespace) -> int:
    config_path = Path(args.config)
    lock_path = Path(args.lockfile)
    if lock_path.exists() and not args.force:
        print(
            f"[ERROR] Lockfile already exists at {lock_path}. Use 'update' or pass --force.",
            file=sys.stderr,
        )
        return 2

    raw = load_json_file(config_path)
    entries = extract_entries(raw, normalize_paths=not args.no_normalize_paths)
    payload = build_lockfile_payload(
        config_path, entries, normalize_paths=not args.no_normalize_paths
    )
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    print(
        f"[OK] Pinned {len(entries)} MCP entry/entries to {lock_path} "
        f"(overall sha256: {payload['overall_sha256'][:12]}...)"
    )
    return 0


def _print_comparison(result: dict[str, Any], show_diff: bool) -> None:
    if result["verified"]:
        print("[OK] MCP configuration matches pinned lockfile. Zero drift detected.")
        return

    print("[ALERT] MCP integrity verification FAILED! Potential rug-pull or drift:")
    for key in result["added"]:
        print(f"  + ADDED:    {key}")
    for key in result["removed"]:
        print(f"  - REMOVED:  {key}")
    for mod in result["modified"]:
        print(
            f"  ! MODIFIED: {mod['id']} "
            f"(pinned {mod['expected_sha256'][:12]}... != current {mod['actual_sha256'][:12]}...)"
        )
        if show_diff and mod["diff"]:
            for line in mod["diff"]:
                print(f"      {line}")


def cmd_verify(args: argparse.Namespace) -> int:
    config_path = Path(args.config)
    lock_path = Path(args.lockfile)

    lock_data = load_json_file(lock_path)
    normalize_paths = bool(lock_data.get("normalize_paths", True))
    raw = load_json_file(config_path)
    current_entries = extract_entries(raw, normalize_paths=normalize_paths)
    result = compare_with_lockfile(current_entries, lock_data)

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        _print_comparison(result, show_diff=args.diff)

    return 0 if result["verified"] else 1


def cmd_update(args: argparse.Namespace) -> int:
    config_path = Path(args.config)
    lock_path = Path(args.lockfile)

    lock_data = load_json_file(lock_path)
    normalize_paths = bool(lock_data.get("normalize_paths", True))
    raw = load_json_file(config_path)
    current_entries = extract_entries(raw, normalize_paths=normalize_paths)
    result = compare_with_lockfile(current_entries, lock_data)

    if result["verified"]:
        print("[OK] Lockfile is already up to date. No changes written.")
        return 0

    _print_comparison(result, show_diff=True)
    if not args.yes:
        print(
            "\n[SAFEGUARD] Review the diff above carefully. Re-run with --yes to approve and update the lockfile."
        )
        return 1

    payload = build_lockfile_payload(
        config_path, current_entries, normalize_paths=normalize_paths
    )
    lock_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(
        f"\n[OK] Updated lockfile {lock_path} "
        f"(new overall sha256: {payload['overall_sha256'][:12]}...)"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp_guard.py",
        description="Zero-dependency MCP integrity lockfile & tool-poisoning inspector.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_inspect = sub.add_parser(
        "inspect",
        help="Static read-only audit of an MCP config or tools/list JSON for poisoning patterns.",
    )
    p_inspect.add_argument("config", help="Path to MCP config or tools/list JSON file.")
    p_inspect.add_argument(
        "--fail-on",
        choices=["high", "any", "none"],
        default="high",
        help="Exit with code 1 when findings match severity threshold (default: high).",
    )
    p_inspect.add_argument("--json", action="store_true", help="Output JSON report.")
    p_inspect.set_defaults(func=cmd_inspect)

    p_init = sub.add_parser(
        "init",
        help="Create a cryptographic SHA-256 lockfile for a vetted MCP config or tools/list JSON.",
    )
    p_init.add_argument("config", help="Path to MCP config or tools/list JSON file.")
    p_init.add_argument(
        "--lockfile",
        default="mcp.lock.json",
        help="Destination lockfile path (default: mcp.lock.json).",
    )
    p_init.add_argument(
        "--no-normalize-paths",
        action="store_true",
        help="Disable cross-OS home directory normalization.",
    )
    p_init.add_argument(
        "--force", action="store_true", help="Overwrite an existing lockfile."
    )
    p_init.set_defaults(func=cmd_init)

    p_verify = sub.add_parser(
        "verify",
        help="Verify an MCP config or tools/list JSON against a pinned lockfile.",
    )
    p_verify.add_argument("config", help="Path to MCP config or tools/list JSON file.")
    p_verify.add_argument(
        "--lockfile",
        default="mcp.lock.json",
        help="Lockfile path to verify against (default: mcp.lock.json).",
    )
    p_verify.add_argument(
        "--diff",
        action="store_true",
        help="Show a human-readable diff for modified entries.",
    )
    p_verify.add_argument("--json", action="store_true", help="Output JSON report.")
    p_verify.set_defaults(func=cmd_verify)

    p_update = sub.add_parser(
        "update",
        help="Preview changes and explicitly re-pin an existing lockfile.",
    )
    p_update.add_argument("config", help="Path to MCP config or tools/list JSON file.")
    p_update.add_argument(
        "--lockfile",
        default="mcp.lock.json",
        help="Existing lockfile path (default: mcp.lock.json).",
    )
    p_update.add_argument(
        "--yes",
        action="store_true",
        help="Confirm and write the updated hashes after reviewing the diff.",
    )
    p_update.set_defaults(func=cmd_update)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (FileNotFoundError, ValueError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
