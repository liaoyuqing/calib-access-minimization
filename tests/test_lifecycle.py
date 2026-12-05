"""生命周期配置：结构可复现、桶名只来自环境变量、dry-run 不删任何东西。"""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from app.lifecycle import (
    DEFAULT_CONFIG_PATH,
    LifecycleConfigError,
    MissingEnvError,
    build_put_payload,
    dry_run_expiration,
    load_config,
    main,
    resolve_bucket,
    validate_structure,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = PROJECT_ROOT / "config" / "sample-objects-manifest.json"


def _valid() -> dict:
    return copy.deepcopy(load_config(DEFAULT_CONFIG_PATH))


def _manifest() -> dict:
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


def test_repo_config_is_structurally_valid():
    summary = validate_structure(load_config(DEFAULT_CONFIG_PATH))
    assert summary["retention_days"] == 180
    assert summary["presign_ttl_seconds"] == 3600
    assert summary["prefix"] == "calibration/"
    assert summary["status"] == "Enabled"
    assert summary["bucket_env"] == "CALIB_ARTIFACT_BUCKET"
    assert summary["abort_incomplete_multipart_days"] == 3


def test_config_file_has_no_bucket_name_or_placeholder():
    raw = (PROJECT_ROOT / "config" / "artifact-lifecycle.json").read_text(encoding="utf-8")
    assert "<" not in raw and ">" not in raw, "配置文件不得留 <占位符>"
    assert "Bucket\"" not in raw
    assert "CALIB_ARTIFACT_BUCKET" in raw


@pytest.mark.parametrize("days", [179, 181, 365])
def test_any_other_retention_days_is_rejected(days: int):
    config = _valid()
    config["retention_days"] = days
    with pytest.raises(LifecycleConfigError):
        validate_structure(config)


def test_disabled_rule_is_rejected():
    config = _valid()
    config["status"] = "Disabled"
    with pytest.raises(LifecycleConfigError):
        validate_structure(config)


def test_missing_abort_multipart_is_rejected():
    config = _valid()
    del config["abort_incomplete_multipart_days"]
    with pytest.raises(LifecycleConfigError):
        validate_structure(config)


def test_abort_multipart_other_than_three_days_is_rejected():
    config = _valid()
    config["abort_incomplete_multipart_days"] = 7
    with pytest.raises(LifecycleConfigError):
        validate_structure(config)


def test_noncurrent_version_days_must_match_retention():
    config = _valid()
    config["noncurrent_version_days"] = 365
    with pytest.raises(LifecycleConfigError):
        validate_structure(config)


def test_rule_outside_prefix_is_rejected():
    config = _valid()
    config["prefix"] = "exports/"
    with pytest.raises(LifecycleConfigError):
        validate_structure(config)


def test_bad_delete_policy_is_rejected():
    config = _valid()
    config["delete_policy"] = "keep-forever"
    with pytest.raises(LifecycleConfigError):
        validate_structure(config)


def test_bad_bucket_env_is_rejected():
    config = _valid()
    config["bucket_env"] = "calib-bucket"
    with pytest.raises(LifecycleConfigError):
        validate_structure(config)


def test_missing_schema_field_is_rejected():
    config = _valid()
    del config["schema_version"]
    with pytest.raises(LifecycleConfigError):
        validate_structure(config)


def test_every_problem_is_reported_at_once():
    config = _valid()
    config["retention_days"] = 30
    config["presign_ttl_seconds"] = 10
    config["status"] = "Disabled"
    with pytest.raises(LifecycleConfigError) as excinfo:
        validate_structure(config)
    message = str(excinfo.value)
    assert message.count("；") >= 2


def test_resolve_bucket_missing_env():
    config = _valid()
    with pytest.raises(MissingEnvError) as excinfo:
        resolve_bucket(config, environ={})
    assert str(excinfo.value) == "MISSING_ENV: CALIB_ARTIFACT_BUCKET"


def test_resolve_bucket_empty_env_is_treated_as_missing():
    with pytest.raises(MissingEnvError):
        resolve_bucket(_valid(), environ={"CALIB_ARTIFACT_BUCKET": "   "})


@pytest.mark.parametrize("bad", ["UPPER", "a", "-leading", "trailing-", "with space", "a" * 64])
def test_resolve_bucket_rejects_illegal_names(bad: str):
    with pytest.raises(LifecycleConfigError):
        resolve_bucket(_valid(), environ={"CALIB_ARTIFACT_BUCKET": bad})


def test_put_payload_shape():
    payload = build_put_payload(_valid(), "calib-artifacts-demo")
    assert payload["Bucket"] == "calib-artifacts-demo"
    rule = payload["LifecycleConfiguration"]["Rules"][0]
    assert rule["Expiration"]["Days"] == 180
    assert rule["AbortIncompleteMultipartUpload"]["DaysAfterInitiation"] == 3
    assert rule["Filter"]["Prefix"] == "calibration/"
    assert payload["LifecycleConfiguration"]["Rules"] and len(payload["LifecycleConfiguration"]["Rules"]) == 1


def test_cli_check_without_env_exits_two(monkeypatch, capsys):
    monkeypatch.delenv("CALIB_ARTIFACT_BUCKET", raising=False)
    assert main(["--check"]) == 2
    assert "MISSING_ENV: CALIB_ARTIFACT_BUCKET" in capsys.readouterr().out


def test_cli_check_with_env_exits_zero(monkeypatch, capsys):
    monkeypatch.setenv("CALIB_ARTIFACT_BUCKET", "calib-artifacts-demo")
    assert main(["--check"]) == 0
    out = capsys.readouterr().out
    assert "LIFECYCLE: OK" in out
    assert "retention_days=180" in out
    assert "bucket=calib-artifacts-demo" in out


def test_cli_check_bad_bucket_name_exits_two(monkeypatch, capsys):
    monkeypatch.setenv("CALIB_ARTIFACT_BUCKET", "BAD_BUCKET")
    assert main(["--check"]) == 2
    assert "LIFECYCLE: FAIL" in capsys.readouterr().out


def test_cli_print_json_without_env_exits_two(monkeypatch, capsys):
    monkeypatch.delenv("CALIB_ARTIFACT_BUCKET", raising=False)
    assert main(["--print-json"]) == 2
    assert "MISSING_ENV" in capsys.readouterr().out


def test_cli_print_json_with_env(capsys, monkeypatch):
    monkeypatch.setenv("CALIB_ARTIFACT_BUCKET", "calib-artifacts-demo")
    assert main(["--print-json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["LifecycleConfiguration"]["Rules"][0]["ID"] == "calib-artifacts-expire-180d"


def test_dry_run_lists_only_expired_objects():
    preview = dry_run_expiration(_valid(), _manifest())
    assert preview["objects_total"] == 5
    assert preview["objects_expired"] == 2
    assert preview["cutoff"] == "2026-06-08T00:00:00Z"
    assert preview["key_prefixes"] == [
        "calibration/11111111-1111-4111-8111-111111111111/",
        "calibration/22222222-2222-4222-8222-222222222222/",
    ]


def test_cli_dry_run_exits_zero_and_deletes_nothing(monkeypatch, capsys):
    monkeypatch.delenv("CALIB_ARTIFACT_BUCKET", raising=False)
    assert main(["--apply", "--dry-run", "--objects-manifest", str(MANIFEST_PATH)]) == 0
    out = capsys.readouterr().out
    assert "DRY-RUN: no object deleted" in out
    assert "objects_expired=2" in out
    assert "key_prefix=calibration/11111111-1111-4111-8111-111111111111/" in out


def test_cli_dry_run_requires_manifest(capsys):
    assert main(["--apply", "--dry-run"]) == 2
    assert "需要 --objects-manifest" in capsys.readouterr().out


def test_cli_broken_config_exit_code_two(tmp_path: Path, capsys):
    broken = _valid()
    broken["retention_days"] = 90
    path = tmp_path / "broken.json"
    path.write_text(json.dumps(broken), encoding="utf-8")
    assert main(["--check", "--config", str(path)]) == 2
    assert "LIFECYCLE: FAIL" in capsys.readouterr().out
