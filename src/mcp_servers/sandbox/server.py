"""Isolated Docker MCP server enforcing deterministic Red-Green patch verification."""

from __future__ import annotations

import atexit
import logging
import os
import re
import subprocess
import sys
import datetime as dt
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

from src.core.artifacts import ArtifactStore
from src.core.contracts import VerificationProof

logging.basicConfig(stream=sys.stderr, level=logging.INFO)
logger = logging.getLogger("mcp_sandbox")

TARGET_REPO_PATH = Path(
    os.getenv("TARGET_REPO_PATH", "chaos_lab/checkout_service")
).resolve()
SANDBOX_IMAGE = os.getenv("SANDBOX_IMAGE", "sre-sandbox-checkout:latest")
ARTIFACTS_DIR = os.getenv("ARTIFACTS_DIR", "artifacts")

_SAFE_REF_RE = re.compile(r"^[A-Za-z0-9._/~^-]{1,80}$")
_SAFE_REPRO_TEST_RE = re.compile(r"^tests/test_repro_[A-Za-z0-9_]{1,40}\.py$")
_SAFE_SOURCE_PATH_RE = re.compile(r"^[A-Za-z0-9._/\-]{1,160}\.py$")

store = ArtifactStore(ARTIFACTS_DIR)
mcp = FastMCP("mcp-sandbox")


@dataclass
class SandboxSession:
    env_id: str
    container_name: str
    incident_id: str
    base_ref: str
    repro_test_path: str | None = None
    repro_cmd: str | None = None
    pre_patch_exit_code: int | None = None
    reproduced_failure: bool = False
    source_edited: bool = False


_SESSIONS: dict[str, SandboxSession] = {}


def _validate_ref(ref: str) -> str:
    if not ref or ref.startswith("-") or ".." in ref or not _SAFE_REF_RE.match(ref):
        raise ValueError(f"Unsafe or invalid git ref: {ref!r}")
    return ref


def _validate_repro_test_path(rel_path: str) -> str:
    if not _SAFE_REPRO_TEST_RE.match(rel_path):
        raise ValueError(
            "Reproduction test path must match 'tests/test_repro_<name>.py'"
        )
    return rel_path


def _validate_source_path(rel_path: str) -> str:
    if (
        not rel_path
        or rel_path.startswith(("/", "-", "tests/"))
        or "\\" in rel_path
        or ".." in Path(rel_path).parts
        or not _SAFE_SOURCE_PATH_RE.match(rel_path)
    ):
        raise ValueError(
            f"Disallowed source edit path {rel_path!r} (only non-test .py files allowed)"
        )
    return rel_path


def _docker_exec(
    container_name: str,
    cmd: list[str],
    input_bytes: bytes | None = None,
    timeout: int = 60,
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["docker", "exec", "-i", container_name, *cmd],
        input=input_bytes,
        capture_output=True,
        timeout=timeout,
        check=False,
    )


def _rm_container(container_name: str) -> None:
    subprocess.run(
        ["docker", "rm", "-f", container_name],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=15,
        check=False,
    )


def _reap_stale_sandboxes(max_age_seconds: int = 600) -> None:
    """Remove only old containers owned by this sandbox service."""
    listed = subprocess.run(
        ["docker", "ps", "-aq", "--filter", "label=managed_by=sre-swarm"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if listed.returncode != 0:
        logger.warning("Sandbox startup reaper could not list containers: %s", listed.stderr.strip())
        return

    now = dt.datetime.now(dt.timezone.utc)
    for container_id in listed.stdout.splitlines():
        inspected = subprocess.run(
            ["docker", "inspect", "--format", "{{.Created}}", container_id],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if inspected.returncode != 0:
            continue
        try:
            created = dt.datetime.fromisoformat(inspected.stdout.strip().replace("Z", "+00:00"))
            age_seconds = (now - created).total_seconds()
        except ValueError:
            logger.warning("Sandbox reaper could not parse creation time for %s", container_id)
            continue
        if age_seconds > max_age_seconds:
            logger.warning("Reaping stale managed sandbox %s (age %.0fs)", container_id, age_seconds)
            _rm_container(container_id)


def _cleanup_all_sandboxes() -> None:
    for sess in list(_SESSIONS.values()):
        _rm_container(sess.container_name)
    _SESSIONS.clear()


atexit.register(_cleanup_all_sandboxes)
_reap_stale_sandboxes()


def _get_session(env_id: str) -> SandboxSession:
    sess = _SESSIONS.get(env_id)
    if not sess:
        raise ValueError(f"Unknown or destroyed sandbox env_id: {env_id!r}")
    return sess


def _tail_lines(text: str, max_lines: int = 60) -> str:
    lines = text.splitlines()
    if len(lines) <= max_lines:
        return text
    return "...[TRUNCATED]...\n" + "\n".join(lines[-max_lines:])


@mcp.tool()
def create_sandbox(incident_id: str, base_ref: str = "HEAD") -> dict[str, Any]:
    """Start an ephemeral --network none container populated from git archive <base_ref>."""
    safe_ref = _validate_ref(base_ref)
    env_id = f"sbx-{uuid.uuid4().hex[:8]}"
    container_name = f"sre-{env_id}"

    # Export clean snapshot from host repo without touching host working tree
    archive = subprocess.run(
        ["git", "--no-pager", "archive", "--format=tar", safe_ref],
        cwd=TARGET_REPO_PATH,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=15,
        check=True,
    )

    # Boot locked-down ephemeral container
    run_res = subprocess.run(
        [
            "docker",
            "run",
            "-d",
            "--rm",
            "--name",
            container_name,
            "--label",
            "managed_by=sre-swarm",
            "--network",
            "none",
            "--memory",
            "512m",
            "--cpus",
            "1.0",
            "--pids-limit",
            "64",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            SANDBOX_IMAGE,
            "sleep",
            "600",
        ],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    if run_res.returncode != 0:
        raise RuntimeError(f"Failed to start sandbox container: {run_res.stderr.strip()}")

    try:
        unpack = _docker_exec(
            container_name,
            ["tar", "-xf", "-", "-C", "/workspace"],
            input_bytes=archive.stdout,
            timeout=20,
        )
        if unpack.returncode != 0:
            raise RuntimeError(
                f"Failed to unpack repo snapshot: {unpack.stderr.decode('utf-8', 'replace')}"
            )

        # Initialize local baseline git commit inside container for canonical git diff
        init_cmd = (
            "git init -q && git config user.name sandbox && git config user.email sandbox@local "
            "&& git add -A && git commit -q -m baseline"
        )
        git_init = _docker_exec(container_name, ["sh", "-c", init_cmd], timeout=20)
        if git_init.returncode != 0:
            raise RuntimeError(
                f"Sandbox git init failed: {git_init.stderr.decode('utf-8', 'replace')}"
            )
    except Exception:
        _rm_container(container_name)
        raise

    _SESSIONS[env_id] = SandboxSession(
        env_id=env_id,
        container_name=container_name,
        incident_id=incident_id,
        base_ref=safe_ref,
    )
    return {
        "env_id": env_id,
        "base_ref": safe_ref,
        "isolation": "network=none,cap-drop=ALL,mem=512m,non-root",
    }


@mcp.tool()
def read_sandbox_file(env_id: str, rel_path: str) -> dict[str, Any]:
    """Read a file inside the isolated sandbox workspace."""
    sess = _get_session(env_id)
    if not rel_path or rel_path.startswith(("/", "-")) or ".." in Path(rel_path).parts:
        raise ValueError(f"Invalid path: {rel_path!r}")

    res = _docker_exec(
        sess.container_name,
        [
            "python3",
            "-c",
            "import pathlib, sys; print(pathlib.Path(sys.argv[1]).read_text(encoding='utf-8'))",
            f"/workspace/{rel_path}",
        ],
    )
    if res.returncode != 0:
        raise RuntimeError(res.stderr.decode("utf-8", "replace").strip())

    text = res.stdout.decode("utf-8", "replace").replace("\r\n", "\n")
    return {"env_id": env_id, "rel_path": rel_path, "content": text[:3500]}


@mcp.tool()
def write_repro_test(
    env_id: str,
    test_rel_path: str,
    test_content: str,
) -> dict[str, Any]:
    """RED PHASE: Write a reproduction test and run pytest BEFORE any source patch."""
    sess = _get_session(env_id)
    if sess.source_edited:
        raise ValueError(
            "Cannot write reproduction test after source edits; reproduce on unpatched code first."
        )
    safe_test = _validate_repro_test_path(test_rel_path)
    normalized = test_content.replace("\r\n", "\n")

    write_res = _docker_exec(
        sess.container_name,
        [
            "python3",
            "-c",
            (
                "import pathlib, sys; p = pathlib.Path(sys.argv[1]); "
                "p.parent.mkdir(parents=True, exist_ok=True); "
                "p.write_bytes(sys.stdin.buffer.read())"
            ),
            f"/workspace/{safe_test}",
        ],
        input_bytes=normalized.encode("utf-8"),
    )
    if write_res.returncode != 0:
        raise RuntimeError(write_res.stderr.decode("utf-8", "replace"))

    repro_cmd = f"pytest -o cache_dir=/tmp/pytest_cache -q {safe_test}"
    run_res = _docker_exec(
        sess.container_name,
        ["pytest", "-o", "cache_dir=/tmp/pytest_cache", "-q", safe_test],
        timeout=60,
    )
    output = (
        run_res.stdout.decode("utf-8", "replace")
        + "\n"
        + run_res.stderr.decode("utf-8", "replace")
    ).strip()

    sess.repro_test_path = safe_test
    sess.repro_cmd = repro_cmd
    sess.pre_patch_exit_code = run_res.returncode
    sess.reproduced_failure = run_res.returncode != 0

    return {
        "env_id": env_id,
        "phase": "RED",
        "repro_test_path": safe_test,
        "pre_patch_exit_code": run_res.returncode,
        "reproduced_failure": sess.reproduced_failure,
        "output_tail": _tail_lines(output, 40),
    }


@mcp.tool()
def edit_source_file(
    env_id: str,
    rel_path: str,
    old_text: str,
    new_text: str,
) -> dict[str, Any]:
    """Patch a non-test Python source file (blocked until RED phase succeeds)."""
    sess = _get_session(env_id)
    if not sess.reproduced_failure:
        raise ValueError(
            "RED-GREEN GATE BLOCKED: You must reproduce the failure (non-zero exit code) "
            "via write_repro_test before editing any source file."
        )
    safe_src = _validate_source_path(rel_path)

    read_res = _docker_exec(
        sess.container_name,
        [
            "python3",
            "-c",
            "import pathlib, sys; sys.stdout.buffer.write(pathlib.Path(sys.argv[1]).read_bytes())",
            f"/workspace/{safe_src}",
        ],
    )
    if read_res.returncode != 0:
        raise RuntimeError(f"Could not read {safe_src}: {read_res.stderr.decode('utf-8', 'replace')}")

    original = read_res.stdout.decode("utf-8", "replace").replace("\r\n", "\n")
    norm_old = old_text.replace("\r\n", "\n")
    norm_new = new_text.replace("\r\n", "\n")

    occurrences = original.count(norm_old)
    if occurrences == 0:
        raise ValueError(f"old_text was not found in {safe_src}; read the file first for exact match.")
    if occurrences > 1:
        raise ValueError(f"old_text matched {occurrences} places in {safe_src}; include more context.")

    updated = original.replace(norm_old, norm_new, 1)
    eol = "\r\n" if b"\r\n" in read_res.stdout else "\n"
    updated_bytes = updated.replace("\n", eol).encode("utf-8")
    write_res = _docker_exec(
        sess.container_name,
        [
            "python3",
            "-c",
            "import pathlib, sys; pathlib.Path(sys.argv[1]).write_bytes(sys.stdin.buffer.read())",
            f"/workspace/{safe_src}",
        ],
        input_bytes=updated_bytes,
    )
    if write_res.returncode != 0:
        raise RuntimeError(write_res.stderr.decode("utf-8", "replace"))

    sess.source_edited = True
    diff_res = _docker_exec(
        sess.container_name,
        ["git", "--no-pager", "diff", "--", safe_src],
    )
    return {
        "env_id": env_id,
        "rel_path": safe_src,
        "status": "patched",
        "diff": diff_res.stdout.decode("utf-8", "replace")[:2500],
    }


@mcp.tool()
def verify_fix(env_id: str) -> dict[str, Any]:
    """GREEN PHASE: Run repro test + full regression suite and mint a VerificationProof."""
    sess = _get_session(env_id)
    if not sess.reproduced_failure or not sess.repro_test_path or sess.pre_patch_exit_code is None:
        raise ValueError("Cannot verify fix before RED phase succeeds via write_repro_test.")

    repro_res = _docker_exec(
        sess.container_name,
        ["pytest", "-o", "cache_dir=/tmp/pytest_cache", "-v", sess.repro_test_path],
        timeout=60,
    )
    suite_res = _docker_exec(
        sess.container_name,
        ["pytest", "-o", "cache_dir=/tmp/pytest_cache", "-v"],
        timeout=90,
    )

    # Capture canonical unified diff including the new reproduction test
    _docker_exec(sess.container_name, ["git", "add", "-N", sess.repro_test_path])
    diff_res = _docker_exec(sess.container_name, ["git", "--no-pager", "diff"])
    unified_diff = diff_res.stdout.decode("utf-8", "replace")

    repro_log = (
        repro_res.stdout.decode("utf-8", "replace")
        + "\n"
        + repro_res.stderr.decode("utf-8", "replace")
    ).strip()
    suite_log = (
        suite_res.stdout.decode("utf-8", "replace")
        + "\n"
        + suite_res.stderr.decode("utf-8", "replace")
    ).strip()

    saved = store.write_and_compact(
        incident_id=sess.incident_id,
        name=f"sandbox-verify-{sess.env_id}",
        full_payload={
            "env_id": sess.env_id,
            "base_ref": sess.base_ref,
            "repro_cmd": sess.repro_cmd,
            "pre_patch_exit_code": sess.pre_patch_exit_code,
            "post_patch_exit_code": repro_res.returncode,
            "regression_exit_code": suite_res.returncode,
            "repro_log": repro_log,
            "suite_log": suite_log,
            "unified_diff": unified_diff,
        },
        inline_preview={
            "repro_tail": _tail_lines(repro_log, 25),
            "suite_tail": _tail_lines(suite_log, 25),
        },
    )

    proof = VerificationProof(
        reproduced_failure=sess.reproduced_failure,
        failing_test_cmd=sess.repro_cmd or f"pytest {sess.repro_test_path}",
        pre_patch_exit_code=sess.pre_patch_exit_code,
        post_patch_exit_code=repro_res.returncode,
        regression_suite_passed=(suite_res.returncode == 0),
        sandbox_log_uri=saved["artifact_uri"],
    )

    return {
        "env_id": env_id,
        "phase": "GREEN",
        "is_valid_fix": proof.is_valid_fix,
        "verification_proof": proof.model_dump(mode="json"),
        "unified_diff": unified_diff[:3500],
        "suite_tail": _tail_lines(suite_log, 30),
    }


@mcp.tool()
def destroy_sandbox(env_id: str) -> dict[str, Any]:
    """Destroy the ephemeral Docker sandbox container immediately."""
    sess = _SESSIONS.pop(env_id, None)
    if sess:
        _rm_container(sess.container_name)
        return {"env_id": env_id, "destroyed": True}
    return {"env_id": env_id, "destroyed": False}


if __name__ == "__main__":
    mcp.run()
