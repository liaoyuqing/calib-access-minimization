"""生命周期配置：180 天到期删除是硬约束，任何偏离都必须报错。"""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from app.lifecycle import (
    DEFAULT_CONFIG_PATH,
    LifecycleConfigError,
    build_put_payload,
    load_config,
    main,
    validate_config,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _valid() -> dict:
    return {
        "Bucket": "customer-calib-bucket",
        "LifecycleConfiguration": {
            "Rules": [
                {
                    "ID": "calib-artifacts-expire-180d",
                    "Status": "Enabled",
                    "Filter": {"Prefix": "calibration/"},
                    "Expiration": {"Days": 180},
                    "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 3},
                }
            ]
        },
    }


def test_repo_config_is_valid():
    summary = validate_config(load_config(DEFAULT_CONFIG_PATH))
    assert summary["expiration_days"] == 180
    assert summary["prefix"] == "calibration/"
    assert summary["status"] == "Enabled"
    assert summary["abort_incomplete_multipart_days"] == 3


def test_repo_config_file_contents():
    raw = json.loads((PROJECT_ROOT / "config" / "artifact-lifecycle.json").read_text(encoding="utf-8"))
    rule = raw["LifecycleConfiguration"]["Rules"][0]
    assert rule["Expiration"]["Days"] == 180
    assert rule["Filter"]["Prefix"] == "calibration/"
    assert rule["Status"] == "Enabled"
    assert raw["Bucket"].startswith("<"), "仓库里不允许写死真实桶名"


@pytest.mark.parametrize("days", [179, 181, 365])
def test_any_other_retention_days_is_rejected(days: int):
    config = _valid()
    config["LifecycleConfiguration"]["Rules"][0]["Expiration"]["Days"] = days
    with pytest.raises(LifecycleConfigError):
        validate_config(config)


def test_disabled_rule_is_rejected():
    config = _valid()
    config["LifecycleConfiguration"]["Rules"][0]["Status"] = "Disabled"
    with pytest.raises(LifecycleConfigError):
        validate_config(config)


def test_missing_abort_multipart_is_rejected():
    config = _valid()
    del config["LifecycleConfiguration"]["Rules"][0]["AbortIncompleteMultipartUpload"]
    with pytest.raises(LifecycleConfigError):
        validate_config(config)


def test_missing_expiration_is_rejected():
    config = _valid()
    del config["LifecycleConfiguration"]["Rules"][0]["Expiration"]
    with pytest.raises(LifecycleConfigError):
        validate_config(config)


def test_rule_outside_prefix_is_rejected():
    config = _valid()
    config["LifecycleConfiguration"]["Rules"][0]["Filter"] = {"Prefix": "exports/"}
    with pytest.raises(LifecycleConfigError):
        validate_config(config, prefix="calibration/")


def test_duplicate_prefix_rule_is_rejected():
    config = _valid()
    duplicate = copy.deepcopy(config["LifecycleConfiguration"]["Rules"][0])
    duplicate["ID"] = "second-rule-same-prefix"
    config["LifecycleConfiguration"]["Rules"].append(duplicate)
    with pytest.raises(LifecycleConfigError):
        validate_config(config)


def test_empty_rules_is_rejected():
    with pytest.raises(LifecycleConfigError):
        validate_config({"LifecycleConfiguration": {"Rules": []}})


def test_put_payload_shape():
    payload = build_put_payload(_valid(), "customer-calib-bucket")
    assert payload["Bucket"] == "customer-calib-bucket"
    assert payload["LifecycleConfiguration"]["Rules"][0]["Expiration"]["Days"] == 180


def test_cli_check_exit_code_zero(capsys):
    assert main(["--check"]) == 0
    out = capsys.readouterr().out
    assert "LIFECYCLE: OK" in out
    assert "expiration_days=180" in out


def test_cli_print_json_exit_code_zero(capsys):
    assert main(["--print-json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["LifecycleConfiguration"]["Rules"][0]["ID"] == "calib-artifacts-expire-180d"


def test_cli_check_on_broken_config_exit_code_two(tmp_path: Path, capsys):
    broken = _valid()
    broken["LifecycleConfiguration"]["Rules"][0]["Expiration"]["Days"] = 90
    path = tmp_path / "broken.json"
    path.write_text(json.dumps(broken), encoding="utf-8")
    assert main(["--check", "--config", str(path)]) == 2
    assert "LIFECYCLE: FAIL" in capsys.readouterr().out
