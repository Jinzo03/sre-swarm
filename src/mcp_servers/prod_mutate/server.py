"""Privilege-separated mutating MCP server with HMAC verification and Postgres idempotency."""

from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import httpx
import psycopg
from mcp.server.fastmcp import FastMCP

from src.core.config import DEFAULT_POLICY_SIGNING_SECRET, settings
from src.policy.engine import verify_attestation_token

logging.basicConfig(stream=sys.stderr, level=logging.INFO)
logger = logging.getLogger("mcp_prod_mutate")

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent.parent
TARGET_REPO_PATH = Path(
    os.getenv("TARGET_REPO_PATH", str(PROJECT_ROOT / "chaos_lab" / "checkout_service"))
).resolve()
COMPOSE_FILE = Path(
    os.getenv("COMPOSE_FILE", str(PROJECT_ROOT / "chaos_lab" / "docker-compose.yml"))
).resolve()
CHECKOUT_HEALTH_URL = os.getenv("CHECKOUT_HEALTH_URL", "http://localhost:8000/health")

_SAFE_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/-]{1,80}$")

mcp = FastMCP("mcp-prod-mutate")

if (
    settings.environment.lower() == "production"
    and settings.policy_signing_secret == DEFAULT_POLICY_SIGNING_SECRET
):
    raise RuntimeError("POLICY_SIGNING_SECRET must be set to a non-development value in production")


def _ensure_ledger_table(conn: psycopg.Connection[Any]) -> None:
    with conn.cursor() as cur:
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS mutation_ledger (
                idempotency_key TEXT PRIMARY KEY,
                incident_id TEXT NOT NULL,
                action_type TEXT NOT NULL,
                target_service TEXT NOT NULL,
                approver TEXT NOT NULL,
                status TEXT NOT NULL,
                result_json JSONB NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
            """
        )
    conn.commit()


def _lookup_ledger(idempotency_key: str) -> dict[str, Any] | None:
    with psycopg.connect(settings.postgres_uri) as conn:
        _ensure_ledger_table(conn)
        with conn.cursor() as cur:
            cur.execute(
                "SELECT result_json FROM mutation_ledger WHERE idempotency_key = %s",
                (idempotency_key,),
            )
            row = cur.fetchone()
            return dict(row[0]) if row else None


def _record_ledger(
    *,
    idempotency_key: str,
    incident_id: str,
    action_type: str,
    target_service: str,
    approver: str,
    status: str,
    result: dict[str, Any],
) -> None:
    with psycopg.connect(settings.postgres_uri) as conn:
        _ensure_ledger_table(conn)
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO mutation_ledger (
                    idempotency_key, incident_id, action_type, target_service,
                    approver, status, result_json
                ) VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb)
                ON CONFLICT (idempotency_key) DO NOTHING
                """,
                (
                    idempotency_key,
                    incident_id,
                    action_type,
                    target_service,
                    approver,
                    status,
                    json.dumps(result),
                ),
            )
        conn.commit()


def _run_git(args: list[str], input_text: str | None = None) -> str:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0"}
    kwargs: dict[str, Any] = {
        "cwd": TARGET_REPO_PATH,
        "env": env,
        "capture_output": True,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "timeout": 20,
        "check": False,
    }
    if input_text is not None:
        kwargs["input"] = input_text
    else:
        # Critical on Windows stdio MCP: never let git inherit the JSON-RPC stdin pipe
        kwargs["stdin"] = subprocess.DEVNULL

    res = subprocess.run(["git", "--no-pager", *args], **kwargs)
    if res.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {res.stderr.strip()}")
    return res.stdout.strip()


def _rebuild_checkout_service(service_name: str) -> None:
    logger.info("[mutate] Rebuilding container %s via docker compose...", service_name)
    res = subprocess.run(
        [
            "docker",
            "compose",
            "-f",
            str(COMPOSE_FILE),
            "up",
            "-d",
            "--build",
            "--no-deps",
            service_name,
        ],
        cwd=PROJECT_ROOT,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=90,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"docker compose rebuild failed (rc={res.returncode}): {res.stderr.strip() or res.stdout.strip()}"
        )

    logger.info("[mutate] Container rebuilt; waiting for %s...", CHECKOUT_HEALTH_URL)
    deadline = time.time() + 25.0
    while time.time() < deadline:
        try:
            resp = httpx.get(CHECKOUT_HEALTH_URL, timeout=2.0)
            if resp.status_code == 200:
                logger.info("[mutate] %s returned 200 OK", CHECKOUT_HEALTH_URL)
                return
        except httpx.HTTPError:
            pass
        time.sleep(1.0)
    raise RuntimeError(f"Service {service_name} failed to pass /health after rebuild")

    deadline = time.time() + 20.0
    while time.time() < deadline:
        try:
            resp = httpx.get(CHECKOUT_HEALTH_URL, timeout=2.0)
            if resp.status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(1.0)
    raise RuntimeError(f"Service {service_name} failed to pass /health after rebuild")


@mcp.tool()
def deploy_verified_patch(
    incident_id: str,
    target_service: str,
    base_ref: str,
    unified_diff: str,
    idempotency_key: str,
    policy_attestation_token: str,
) -> dict[str, Any]:
    """Apply an approved, sandbox-verified diff on a fix branch and rebuild the target service."""
    logger.info("[mutate] 1/4 Verifying HMAC attestation token...")
    claims = verify_attestation_token(
        secret=settings.policy_signing_secret,
        token=policy_attestation_token,
        expected_incident_id=incident_id,
        expected_idempotency_key=idempotency_key,
        expected_service=target_service,
        expected_diff_or_payload=unified_diff,
    )

    logger.info("[mutate] 2/4 Checking Postgres mutation_ledger...")
    existing = _lookup_ledger(idempotency_key)
    if existing is not None:
        return {**existing, "idempotent_replay": True}

    safe_branch = f"fix/{re.sub(r'[^A-Za-z0-9._-]', '-', incident_id)}"
    if not _SAFE_BRANCH_RE.match(safe_branch):
        raise ValueError(f"Invalid branch name: {safe_branch!r}")

    logger.info("[mutate] 3/4 Applying diff to branch %s...", safe_branch)
    pre_sha = _run_git(["rev-parse", "HEAD"])
    _run_git(["checkout", "-B", safe_branch, base_ref])

    # Apply verified patch (tolerating CRLF/LF differences between Windows and Linux sandbox)
    _run_git(
        ["apply", "--ignore-space-change", "--ignore-whitespace", "-"],
        input_text=unified_diff,
    )
    _run_git(["add", "-A"])
    _run_git(["commit", "-m", f"fix(sre-swarm): remediate {incident_id}"])
    new_sha = _run_git(["rev-parse", "HEAD"])

    _rebuild_checkout_service(target_service)

    result = {
        "status": "deployed",
        "branch": safe_branch,
        "pre_deploy_sha": pre_sha,
        "deployed_sha": new_sha,
        "approver": claims["approver"],
        "idempotent_replay": False,
    }
    logger.info("[mutate] 4/4 Recording ledger & returning result.")
    _record_ledger(
        idempotency_key=idempotency_key,
        incident_id=incident_id,
        action_type="open_pr",
        target_service=target_service,
        approver=str(claims["approver"]),
        status="deployed",
        result=result,
    )
    return result


@mcp.tool()
def rollback_release(
    incident_id: str,
    target_service: str,
    rollback_ref: str,
    idempotency_key: str,
    policy_attestation_token: str,
) -> dict[str, Any]:
    """Deterministically roll back the target service to a known-good Git ref and rebuild."""
    claims = verify_attestation_token(
        secret=settings.policy_signing_secret,
        token=policy_attestation_token,
        expected_incident_id=incident_id,
        expected_idempotency_key=idempotency_key,
        expected_service=target_service,
        expected_diff_or_payload=rollback_ref,
    )

    existing = _lookup_ledger(idempotency_key)
    if existing is not None:
        return {**existing, "idempotent_replay": True}

    _run_git(["reset", "--hard"])
    _run_git(["clean", "-fd"])
    _run_git(["checkout", rollback_ref])
    restored_sha = _run_git(["rev-parse", "HEAD"])

    _rebuild_checkout_service(target_service)

    result = {
        "status": "rolled_back",
        "rollback_ref": rollback_ref,
        "restored_sha": restored_sha,
        "approver": claims["approver"],
        "idempotent_replay": False,
    }
    _record_ledger(
        idempotency_key=idempotency_key,
        incident_id=incident_id,
        action_type="rollback_deploy",
        target_service=target_service,
        approver=str(claims["approver"]),
        status="rolled_back",
        result=result,
    )
    return result


if __name__ == "__main__":
    mcp.run()
