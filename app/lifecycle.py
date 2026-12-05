"""产物生命周期：180 天到期自动删除，配置随仓库交付、可校验、可下发。

用法：
    python -m app.lifecycle --check        # 校验 config/artifact-lifecycle.json，不连云
    python -m app.lifecycle --print-json   # 打印将下发给对象存储的 JSON
    python -m app.lifecycle --apply        # 真正下发（需要 boto3 与桶权限）
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .config import ARTIFACT_RETENTION_DAYS, PROJECT_ROOT

DEFAULT_CONFIG_PATH = PROJECT_ROOT / "config" / "artifact-lifecycle.json"


class LifecycleConfigError(ValueError):
    """生命周期配置不满足 180 天删除的硬要求。"""


def load_config(path: Path | str | None = None) -> dict[str, Any]:
    path = Path(path) if path else DEFAULT_CONFIG_PATH
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _iter_rules(config: dict[str, Any]) -> list[dict[str, Any]]:
    """兼容两种写法：LifecycleConfiguration.Rules 与顶层 Rules。"""
    if "LifecycleConfiguration" in config:
        return list(config["LifecycleConfiguration"].get("Rules", []))
    return list(config.get("Rules", []))


def _rule_prefix(rule: dict[str, Any]) -> str:
    flt = rule.get("Filter", {})
    if isinstance(flt, dict):
        return flt.get("Prefix", "")
    return ""


def _covers(rule_prefix: str, target_prefix: str) -> bool:
    return target_prefix.startswith(rule_prefix)


def validate_config(
    config: dict[str, Any],
    *,
    expected_days: int = ARTIFACT_RETENTION_DAYS,
    prefix: str = "calibration/",
) -> dict[str, Any]:
    """返回一份摘要；不满足要求时抛 LifecycleConfigError，并把所有问题一次列全。"""
    problems: list[str] = []
    rules = _iter_rules(config)
    if not rules:
        raise LifecycleConfigError("生命周期配置里没有任何规则")

    expiring = [r for r in rules if _covers(_rule_prefix(r), prefix)]
    if not expiring:
        problems.append(f"没有覆盖前缀 {prefix!r} 的规则")

    exact = [r for r in expiring if _rule_prefix(r) == prefix]
    if len(exact) != 1:
        problems.append(f"覆盖前缀 {prefix!r} 的规则应恰好 1 条，实际 {len(exact)} 条")

    chosen: dict[str, Any] | None = None
    for rule in expiring:
        if rule.get("Status") != "Enabled":
            problems.append(f"规则 {rule.get('ID')!r} 未启用")
            continue
        expiration = rule.get("Expiration") or {}
        days = expiration.get("Days")
        if days is None:
            problems.append(f"规则 {rule.get('ID')!r} 没有 Expiration.Days，不会按天删除")
            continue
        if int(days) > expected_days:
            problems.append(f"规则 {rule.get('ID')!r} 的保留天数 {days} 大于 {expected_days}，数据会被留得更久")
        elif int(days) < expected_days:
            problems.append(f"规则 {rule.get('ID')!r} 的保留天数 {days} 小于 {expected_days}，会提前删除业务数据")
        if not rule.get("AbortIncompleteMultipartUpload"):
            problems.append(f"规则 {rule.get('ID')!r} 缺少 AbortIncompleteMultipartUpload，残留分片不会清理")
        if _rule_prefix(rule) == prefix and int(days) == expected_days and rule.get("Status") == "Enabled":
            chosen = rule

    if chosen is None and not problems:
        problems.append("找不到一条启用且天数正确的规则")

    if problems:
        raise LifecycleConfigError("；".join(problems))

    assert chosen is not None
    return {
        "rule_id": chosen.get("ID"),
        "prefix": _rule_prefix(chosen),
        "expiration_days": int(chosen["Expiration"]["Days"]),
        "status": chosen.get("Status"),
        "abort_incomplete_multipart_days": (chosen.get("AbortIncompleteMultipartUpload") or {}).get("DaysAfterInitiation"),
    }


def build_put_payload(config: dict[str, Any], bucket: str) -> dict[str, Any]:
    """转成 boto3 put_bucket_lifecycle_configuration 需要的形状。"""
    return {"Bucket": bucket, "LifecycleConfiguration": {"Rules": _iter_rules(config)}}


def apply_config(config: dict[str, Any], bucket: str, *, client: Any | None = None) -> dict[str, Any]:
    """把配置下发到真实桶；调用前必须先 validate_config。"""
    summary = validate_config(config)
    if client is None:
        import boto3

        client = boto3.client("s3")
    client.put_bucket_lifecycle_configuration(**build_put_payload(config, bucket))
    summary["applied_to_bucket"] = bucket
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="校准产物生命周期配置校验与下发")
    parser.add_argument("--config", default=str(DEFAULT_CONFIG_PATH))
    parser.add_argument("--bucket", default=None, help="目标桶名；默认用配置里的 Bucket 字段")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--check", action="store_true", help="只校验配置")
    group.add_argument("--print-json", action="store_true", help="打印将下发的 JSON")
    group.add_argument("--apply", action="store_true", help="下发到对象存储")
    args = parser.parse_args(argv)

    config = load_config(args.config)
    try:
        summary = validate_config(config)
    except LifecycleConfigError as exc:
        print(f"LIFECYCLE: FAIL - {exc}")
        return 2

    if args.check:
        print("LIFECYCLE: OK")
        print(f"  rule_id={summary['rule_id']}")
        print(f"  prefix={summary['prefix']}")
        print(f"  expiration_days={summary['expiration_days']}")
        print(f"  abort_incomplete_multipart_days={summary['abort_incomplete_multipart_days']}")
        return 0

    if args.print_json:
        print(json.dumps(build_put_payload(config, args.bucket or config.get("Bucket", "")), ensure_ascii=False, indent=2))
        return 0

    bucket = args.bucket or config.get("Bucket", "")
    if not bucket or bucket.startswith("<"):
        print("LIFECYCLE: FAIL - 未指定目标桶（--bucket 或配置里的 Bucket）")
        return 2
    try:
        applied = apply_config(config, bucket)
    except Exception as exc:  # pragma: no cover - 需要真实云权限
        print(f"LIFECYCLE: FAIL - 下发失败：{exc}")
        return 1
    print(f"LIFECYCLE: APPLIED - {json.dumps(applied, ensure_ascii=False)}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())

