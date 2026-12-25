import subprocess
from pathlib import Path

import pytest

from src.core.artifacts import ArtifactStore
from src.mcp_servers.git_ro.server import (
    _validate_ref,
    _validate_rel_path,
    read_repo_file,
)
from src.mcp_servers.observability_ro.server import _validate_identifier


def test_artifact_store_redacts_and_slices(tmp_path: Path):
    store = ArtifactStore(tmp_path / "artifacts")
    payload = {
        "auth": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        "email": "oncall@example.com",
        "api_key": "sk-1234567890abcdef123456",
        "detail": "A" * 1200,
    }
    out = store.write_and_compact(
        incident_id="inc-test",
        name="sample",
        full_payload=payload,
        inline_preview=payload,
        max_inline_chars=300,
    )
    assert out["truncated"] is True
    assert "eyJhbGciOi" not in out["data"]
    assert "oncall@example.com" not in out["data"]
    assert "sk-1234567890" not in out["data"]

    page = store.read_slice(out["artifact_uri"], offset=0, max_chars=200)
    assert page["returned_chars"] == 200
    assert page["has_more"] is True
    assert "[REDACTED]" in page["content"]


def test_artifact_store_blocks_path_traversal(tmp_path: Path):
    store = ArtifactStore(tmp_path / "artifacts")
    with pytest.raises(ValueError):
        store.read_slice("../../etc/passwd")


def test_logql_identifier_blocks_injection():
    assert _validate_identifier("checkout-api", "service") == "checkout-api"
    with pytest.raises(ValueError):
        _validate_identifier('checkout-api"} or {job=~".*"', "service")


def test_git_validators_block_flag_and_secret_access():
    with pytest.raises(ValueError):
        _validate_ref("--exec=id")
    with pytest.raises(ValueError):
        _validate_ref("HEAD~2..HEAD")
    with pytest.raises(ValueError):
        _validate_rel_path("../secret.txt")
    with pytest.raises(ValueError):
        _validate_rel_path(".env.production")
    assert _validate_rel_path("tests/test_pricing.py") == "tests/test_pricing.py"


def test_read_repo_file_reads_without_mutating_working_tree(tmp_path: Path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@local"], cwd=repo, check=True)

    (repo / "app.py").write_text("line1\nline2\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "v1"], cwd=repo, check=True, capture_output=True)

    (repo / "app.py").write_text("line1\nline2-v2\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "v2"], cwd=repo, check=True, capture_output=True)

    import src.mcp_servers.git_ro.server as git_srv

    monkeypatch.setattr(git_srv, "TARGET_REPO_PATH", repo.resolve())
    monkeypatch.setattr(git_srv, "store", ArtifactStore(tmp_path / "artifacts"))

    old_file = read_repo_file("inc-1", "app.py", ref="HEAD~1")
    assert "2: line2" in old_file["data"]["snippet"]
    assert "line2-v2" in (repo / "app.py").read_text(encoding="utf-8")