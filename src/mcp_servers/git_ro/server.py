"""Privilege-separated read-only MCP server for repository forensics."""

from __future__ import annotations

import logging
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

from src.core.artifacts import ArtifactStore

logging.basicConfig(stream=sys.stderr, level=logging.INFO)
logger = logging.getLogger("mcp_git_ro")

TARGET_REPO_PATH = Path(
    os.getenv("TARGET_REPO_PATH", "chaos_lab/checkout_service")
).resolve()
ARTIFACTS_DIR = os.getenv("ARTIFACTS_DIR", "artifacts")

_ALLOWED_SUBCOMMANDS = {"log", "diff", "show"}
_SAFE_REF_RE = re.compile(r"^[A-Za-z0-9._/~^-]{1,80}$")
_SAFE_PATH_RE = re.compile(r"^[A-Za-z0-9._/\-]{1,200}$")
_BLOCKED_FILENAMES = re.compile(
    r"(^|/)(\.env(\..+)?|id_rsa.*|.*\.pem|.*\.key|.*\.p12|credentials\.json)$",
    re.IGNORECASE,
)

store = ArtifactStore(ARTIFACTS_DIR)
mcp = FastMCP("mcp-git-ro")


def _validate_ref(ref: str) -> str:
    if not ref or ref.startswith("-") or ".." in ref or not _SAFE_REF_RE.match(ref):
        raise ValueError(f"Unsafe or invalid git ref: {ref!r}")
    return ref


def _validate_rel_path(file_path: str) -> str:
    if (
        not file_path
        or file_path.startswith(("/", "-"))
        or "\\" in file_path
        or ".." in Path(file_path).parts
        or not _SAFE_PATH_RE.match(file_path)
    ):
        raise ValueError(f"Unsafe or invalid repo path: {file_path!r}")
    if _BLOCKED_FILENAMES.search(file_path):
        raise ValueError(f"Access denied: sensitive file pattern blocked ({file_path!r})")
    return file_path


def _run_git_ro(args: list[str], repo_path: Path | None = None) -> str:
    if not args or args[0] not in _ALLOWED_SUBCOMMANDS:
        raise ValueError(f"Disallowed git subcommand: {args[0] if args else '<empty>'}")
    cwd = (repo_path or TARGET_REPO_PATH).resolve()
    env = {
        **os.environ,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_PAGER": "cat",
    }
    result = subprocess.run(
        ["git", "--no-pager", *args],
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        shell=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=10,
        check=True,
    )
    return result.stdout


@mcp.tool()
def git_log(incident_id: str, max_commits: int = 10) -> dict[str, Any]:
    """Return recent commit history (SHA, author, timestamp, refs, subject)."""
    clamped = max(1, min(max_commits, 30))
    raw = _run_git_ro(
        [
            "log",
            f"-n{clamped}",
            "--format=%H%x1f%an%x1f%aI%x1f%D%x1f%s%x1e",
            "--",
        ]
    )
    commits: list[dict[str, str]] = []
    for record in raw.strip("\x1e\n").split("\x1e"):
        record = record.strip()
        if not record:
            continue
        sha, author, ts, refs, subject = record.split("\x1f", 4)
        commits.append(
            {
                "sha": sha,
                "author": author,
                "timestamp": ts,
                "refs": refs,
                "subject": subject,
            }
        )
    return store.write_and_compact(
        incident_id=incident_id,
        name="git-log",
        full_payload={"commits": commits},
        inline_preview={"commits": commits},
    )


@mcp.tool()
def git_diff(
    incident_id: str,
    base_ref: str = "HEAD~1",
    target_ref: str = "HEAD",
) -> dict[str, Any]:
    """Return unified diff between two refs, offloading large diffs to artifacts/."""
    safe_base = _validate_ref(base_ref)
    safe_target = _validate_ref(target_ref)
    diff_text = _run_git_ro(
        ["diff", "--unified=3", safe_base, safe_target, "--"]
    )
    payload = {
        "base_ref": safe_base,
        "target_ref": safe_target,
        "line_count": len(diff_text.splitlines()),
        "diff": diff_text,
    }
    return store.write_and_compact(
        incident_id=incident_id,
        name="git-diff",
        full_payload=payload,
        inline_preview=payload,
    )


@mcp.tool()
def git_show_commit(incident_id: str, commit_ref: str) -> dict[str, Any]:
    """Inspect metadata, changed files, and patch for a single commit or tag."""
    safe_ref = _validate_ref(commit_ref)
    output = _run_git_ro(
        ["show", "--stat", "--patch", "--format=fuller", safe_ref, "--"]
    )
    payload = {"commit_ref": safe_ref, "output": output}
    return store.write_and_compact(
        incident_id=incident_id,
        name="git-show",
        full_payload=payload,
        inline_preview=payload,
    )


@mcp.tool()
def read_repo_file(
    incident_id: str,
    file_path: str,
    ref: str = "HEAD",
    start_line: int = 1,
    max_lines: int = 200,
) -> dict[str, Any]:
    """Read a paginated file slice at a specific Git revision without mutating HEAD."""
    safe_ref = _validate_ref(ref)
    safe_path = _validate_rel_path(file_path)
    clamped_start = max(1, start_line)
    clamped_lines = max(1, min(max_lines, 300))

    full_text = _run_git_ro(["show", f"{safe_ref}:{safe_path}"])
    all_lines = full_text.splitlines()
    start_idx = clamped_start - 1
    end_idx = min(start_idx + clamped_lines, len(all_lines))
    numbered = "\n".join(
        f"{idx + 1}: {all_lines[idx]}" for idx in range(start_idx, end_idx)
    )

    full_payload = {"ref": safe_ref, "file_path": safe_path, "content": full_text}
    preview = {
        "ref": safe_ref,
        "file_path": safe_path,
        "total_lines": len(all_lines),
        "start_line": clamped_start,
        "end_line": end_idx,
        "has_more": end_idx < len(all_lines),
        "snippet": numbered,
    }
    return store.write_and_compact(
        incident_id=incident_id,
        name="git-file",
        full_payload=full_payload,
        inline_preview=preview,
    )


if __name__ == "__main__":
    mcp.run()