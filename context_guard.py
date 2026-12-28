#!/usr/bin/env python3
"""AI Context Guard — pack a codebase for an LLM without leaking secrets.

Zero dependencies, runs fully offline. Scans a project folder, skips noise
(.git, node_modules, lockfiles, binaries), redacts secrets found *inside*
files (API keys, tokens, private keys, passwords in config/MCP files), and
writes one Markdown bundle with a file tree and an estimated token count.

Usage:
    python context_guard.py ./my-project -o context.md
    python context_guard.py ./my-project --check      # exit 2 if secrets found
    python context_guard.py ./my-project --max-tokens 120000
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import re
import sys
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist",
             "build", ".next", "target", ".idea", ".vscode"}
SKIP_FILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "Cargo.lock",
              "poetry.lock", "composer.lock"}
BINARY_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip",
              ".gz", ".mp4", ".mp3", ".woff", ".woff2", ".ttf", ".exe", ".dll",
              ".so", ".pyc", ".class", ".jar", ".db", ".sqlite"}
# Files that are secret-bearing by nature: never bundled, only reported.
SECRET_FILES = {".env", ".env.local", ".env.production", "id_rsa", "id_ed25519",
                "credentials.json", ".npmrc", ".pypirc"}
MAX_FILE_BYTES = 512_000

# (label, pattern) — value group named "v" when only part should be masked.
PATTERNS: list[tuple[str, re.Pattern]] = [
    ("private-key", re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
        re.S)),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b"
                                r"|\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9\-_]{20,}\b")),
    ("openai-key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9\-_]{20,}\b")),
    ("stripe-key", re.compile(r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
                       r"\.[A-Za-z0-9_-]{10,}\b")),
    ("bearer-token", re.compile(r"(?i)(?P<prefix>authorization\s*[:=]\s*bearer\s+)"
                                r"(?P<v>[A-Za-z0-9\-._~+/=]{12,})")),
    ("url-password", re.compile(r"(?P<prefix>[a-z][a-z0-9+.-]*://[^/\s:@]+:)"
                                r"(?P<v>[^/\s@]+)(?P<suffix>@)")),
    ("secret-assignment", re.compile(
        r"(?i)(?P<prefix>\b(?:api[_-]?key|secret|token|password|passwd|"
        r"private[_-]?key|access[_-]?key|auth)\b\s*[:=]\s*[\"'])"
        r"(?P<v>(?!\[REDACTED)[^\"'\s]{8,})(?P<suffix>[\"'])")),
]


def redact(text: str) -> tuple[str, list[dict]]:
    """Mask every recognised secret. Returns (clean_text, findings).

    Findings carry only the label and count — never the secret value.
    """
    findings: list[dict] = []
    for label, pattern in PATTERNS:
        hits = 0

        def _sub(m: re.Match, label: str = label) -> str:
            nonlocal hits
            hits += 1
            groups = m.groupdict()
            if groups.get("v") is not None:
                return (groups.get("prefix") or "") + f"[REDACTED:{label}]" \
                    + (groups.get("suffix") or "")
            return f"[REDACTED:{label}]"

        text = pattern.sub(_sub, text)
        if hits:
            findings.append({"type": label, "count": hits})
    return text, findings


def load_gitignore(root: Path) -> list[str]:
    gi = root / ".gitignore"
    if not gi.is_file():
        return []
    return [ln.strip().rstrip("/") for ln in gi.read_text(
        encoding="utf-8", errors="ignore").splitlines()
            if ln.strip() and not ln.strip().startswith("#")]


def ignored(rel: Path, patterns: list[str]) -> bool:
    posix = rel.as_posix()
    return any(fnmatch.fnmatch(posix, p) or fnmatch.fnmatch(posix, p + "/*")
               or fnmatch.fnmatch(rel.name, p) for p in patterns)


def collect(root: Path) -> tuple[list[Path], list[str]]:
    patterns = load_gitignore(root)
    files, secret_files = [], []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        if path.name in SECRET_FILES or path.suffix in {".pem", ".key"}:
            secret_files.append(rel.as_posix())
            continue
        if path.name in SKIP_FILES or path.suffix.lower() in BINARY_EXT:
            continue
        if ignored(rel, patterns) or path.stat().st_size > MAX_FILE_BYTES:
            continue
        files.append(path)
    return files, secret_files


def estimate_tokens(text: str) -> int:
    """Rough estimate (~4 chars/token). Real count depends on the model."""
    return max(1, len(text) // 4)


def build_bundle(root: Path) -> tuple[str, dict]:
    files, secret_files = collect(root)
    tree = "\n".join(f"- {p.relative_to(root).as_posix()}" for p in files)
    sections, report_files, total_redactions = [], [], 0
    for path in files:
        rel = path.relative_to(root).as_posix()
        raw = path.read_text(encoding="utf-8", errors="ignore")
        if "\x00" in raw:  # binary that slipped past the extension check
            continue
        clean, findings = redact(raw)
        total_redactions += sum(f["count"] for f in findings)
        lang = path.suffix.lstrip(".")
        sections.append(f"## File: {rel}\n\n```{lang}\n{clean}\n```")
        report_files.append({"path": rel, "findings": findings})
    bundle = (f"# Project context: {root.name}\n\n"
              f"Secrets were redacted locally by AI Context Guard before "
              f"bundling. Redaction is best-effort, not a guarantee — "
              f"review before sharing.\n\n## Files\n\n{tree}\n\n"
              + "\n\n".join(sections) + "\n")
    report = {
        "files_included": len(report_files),
        "secret_files_excluded": secret_files,
        "total_redactions": total_redactions,
        "estimated_tokens": estimate_tokens(bundle),
        "files": [f for f in report_files if f["findings"]],
    }
    return bundle, report


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("path", nargs="?", default=".", help="project folder")
    ap.add_argument("-o", "--output", default="context.md")
    ap.add_argument("--check", action="store_true",
                    help="only scan; exit 2 if any secret is found")
    ap.add_argument("--max-tokens", type=int, default=0,
                    help="warn if the bundle exceeds this token budget")
    ap.add_argument("--report", default="", help="write JSON report here")
    args = ap.parse_args(argv)

    root = Path(args.path).resolve()
    if not root.is_dir():
        print(f"error: {root} is not a folder", file=sys.stderr)
        return 1
    bundle, report = build_bundle(root)

    print(f"Files included : {report['files_included']}")
    print(f"Secret files excluded: {len(report['secret_files_excluded'])}"
          + (f" ({', '.join(report['secret_files_excluded'])})"
             if report["secret_files_excluded"] else ""))
    print(f"Secrets redacted inside files: {report['total_redactions']}")
    for f in report["files"]:
        kinds = ", ".join(f"{x['type']} x{x['count']}" for x in f["findings"])
        print(f"  ! {f['path']}: {kinds}")
    print(f"Estimated tokens: ~{report['estimated_tokens']:,}")
    if args.max_tokens and report["estimated_tokens"] > args.max_tokens:
        print(f"WARNING: over your {args.max_tokens:,}-token budget — "
              f"bundle a subfolder instead.", file=sys.stderr)

    if args.report:
        Path(args.report).write_text(json.dumps(report, indent=2),
                                      encoding="utf-8")
    if args.check:
        found = report["total_redactions"] + len(report["secret_files_excluded"])
        print("CHECK FAILED: secrets present." if found else "CHECK PASSED.")
        return 2 if found else 0
    Path(args.output).write_text(bundle, encoding="utf-8")
    print(f"Wrote {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
