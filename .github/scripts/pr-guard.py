#!/usr/bin/env python3
"""Review Git objects, never execute PR code or print potentially secret lines."""
import re
import subprocess
import sys

RULES = [
    (r"[\u202a-\u202e\u2066-\u2069\u200b-\u200d\ufeff]", "hidden Unicode"),
    (r"(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", "download piped to shell"),
    (r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----", "private key material"),
    (r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[A-Z0-9]{16})\b", "credential-like material"),
    (r"[A-Za-z0-9+/]{250,}={0,2}", "opaque encoded payload"),
]


def violations(line, workflow=False):
    findings = [reason for pattern, reason in RULES if re.search(pattern, line)]
    if workflow:
        if re.search(r"\b(?:pull_request_target|workflow_run)\s*:", line):
            findings.append("privileged PR trigger")
        match = re.search(r"\buses:\s*['\"]?([^\s'\"]+)", line)
        if match and not re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", match[1]):
            findings.append("action not pinned to full commit")
    return findings


def git(*args):
    return subprocess.check_output(["git", *args])


def main(base, head):
    blocked = False
    if not all(re.fullmatch(r"[0-9a-f]{40}", sha) for sha in (base, head)):
        raise ValueError("expected full commit IDs")
    base = git("merge-base", base, head).decode().strip()
    paths = git("diff", "--name-only", "-z", "--no-renames", base, head).split(b"\0")
    for raw in filter(None, paths):
        path = raw.decode("utf-8")
        def report(reason):
            nonlocal blocked
            blocked = True
            print(f"BLOCK {ascii(path)}: {reason}")
        if any(ord(char) < 32 or ord(char) > 126 for char in path):
            report("non-printable or non-ASCII path")
            continue
        entry = git("ls-tree", "-z", head, "--", path)
        if not entry:
            if path == ".github/scripts/pr-guard.py":
                report("removes base-branch guard")
            elif path.startswith(".github/"):
                print(f"REVIEW {ascii(path)}: automation removed")
            continue
        if entry.split(b" ", 1)[0] not in (b"100644", b"100755"):
            report("non-regular file (symlink or submodule)")
            continue
        data = git("show", f"{head}:{path}")
        if b"\0" in data or len(data) > 1024 * 1024:
            report("binary or oversized tracked file")
            continue
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            report("non-UTF-8 file")
            continue
        if path.startswith((".github/", "scripts/", "src/")) or path in ("Cargo.toml", "Cargo.lock", "SECURITY.md"):
            print(f"REVIEW {ascii(path)}: security-sensitive project file")
        diff = git("diff", "--no-ext-diff", "--no-textconv", "--unified=0", base, head, "--", path).decode("utf-8")
        for line in diff.split("\n"):
            if line.startswith("+") and not line.startswith("+++"):
                for reason in violations(line[1:], path.startswith(".github/workflows/")):
                    report(reason)
    return int(blocked)


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
