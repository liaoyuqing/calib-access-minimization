"""产物生命周期：180 天到期删除，配置只放结构、桶名由环境变量注入。

设计取舍：配置文件里不放任何桶名占位符（<...> 会被当成未填写的模板，也会让
"校验通过" 与 "真的能下发" 变成两件事）。这里把两件事拆开：

  1) 结构校验（不连云、不看桶）：字段完整、保留期 = 180 天、预签名 TTL = 3600 秒、
     删除策略枚举合法、分片清理与历史版本天数正确；
  2) 目标桶解析：运行时从 bucket_env 指向的环境变量读，读不到就报
     MISSING_ENV: CALIB_ARTIFACT_BUCKET 并以退出码 2 结束，绝不静默通过；
  3) 下发前可先 dry-run：只列出到期对象数与将删除的 key 前缀，不删任何东西。

用法：
    python -m app.lifecycle --check                          # 结构校验 + 桶解析
    CALIB_ARTIFACT_BUCKET=... python -m app.lifecycle --check
    python -m app.lifecycle --print-json                     # 打印将下发的 JSON
    python -m app.lifecycle --apply --dry-run --objects-manifest config/sample-objects-manifest.json
    python -m app.lifecycle --apply                          # 真正下发（需要 boto3 与桶权限）
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

from .config import ARTIFACT_RETENTION_DAYS, DOWNLOAD_URL_TTL_SECONDS, PROJECT_ROOT

DEFAULT_CONFIG_PATH = PROJECT_ROOT / "config" / "artifact-lifecycle.json"

BUCKET_ENV = "CALIB_ARTIFACT_BUCKET"
ARTIFACT_PREFIX = "calibration/"
DELETE_POLICIES = ("expire-and-abort-incomplete",)
ABORT_INCOMPLETE_DAYS = 3
SCHEMA_VERSION = 1

# 桶名按 S3 兼容命名收紧：小写字母/数字/点/连字符，3~63 字节，首尾不能是连字符或点。
_BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")


class LifecycleConfigError(ValueError):
    """生命周期配置不满足硬要求。"""


class MissingEnvError(LifecycleConfigError):
    """目标桶没有通过环境变量提供。"""

    def __init__(self, name: str) -> None:
        self.name = name
        super().__init__("MISSING_ENV: " + name)


def load_config(path: Path | str | None = None) -> dict[str, Any]:
    path = Path(path) if path else DEFAULT_CONFIG_PATH
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _as_int(config: dict[str, Any], key: str, problems: list[str]) -> int | None:
    value = config.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        problems.append(f"{key} 必须是整数，实际 {value!r}")
        return None
    return value


def validate_structure(
    config: dict[str, Any],
    *,
    retention_days: int = ARTIFACT_RETENTION_DAYS,
    presign_ttl_seconds: int = DOWNLOAD_URL_TTL_SECONDS,
    prefix: str = ARTIFACT_PREFIX,
) -> dict[str, Any]:
    """只校验结构，不解析桶、不连云；所有问题一次列全。"""
    problems: list[str] = []

    if config.get("schema_version") != SCHEMA_VERSION:
        problems.append(f"schema_version 必须是 {SCHEMA_VERSION}，实际 {config.get('schema_version')!r}")

    rule_id = config.get("rule_id")
    if not isinstance(rule_id, str) or not rule_id.strip():
        problems.append("rule_id 必须是非空字符串")

    bucket_env = config.get("bucket_env")
    if not isinstance(bucket_env, str) or not re.fullmatch(r"[A-Z][A-Z0-9_]*", bucket_env or ""):
        problems.append("bucket_env 必须是大写环境变量名（例如 CALIB_ARTIFACT_BUCKET）")

    if config.get("prefix") != prefix:
        problems.append(f"prefix 必须是 {prefix!r}，实际 {config.get('prefix')!r}")

    days = _as_int(config, "retention_days", problems)
    if days is not None and days != retention_days:
        problems.append(f"retention_days 必须是 {retention_days}，实际 {days}")

    ttl = _as_int(config, "presign_ttl_seconds", problems)
    if ttl is not None and ttl != presign_ttl_seconds:
        problems.append(f"presign_ttl_seconds 必须是 {presign_ttl_seconds}，实际 {ttl}")

    policy = config.get("delete_policy")
    if policy not in DELETE_POLICIES:
        problems.append(f"delete_policy 只能是 {DELETE_POLICIES}，实际 {policy!r}")

    abort_days = _as_int(config, "abort_incomplete_multipart_days", problems)
    if abort_days is not None and abort_days != ABORT_INCOMPLETE_DAYS:
        problems.append(
            f"abort_incomplete_multipart_days 必须是 {ABORT_INCOMPLETE_DAYS}，实际 {abort_days}（未完成分片必须清理）"
        )

    noncurrent = _as_int(config, "noncurrent_version_days", problems)
    if noncurrent is not None and noncurrent != retention_days:
        problems.append(f"noncurrent_version_days 必须是 {retention_days}，实际 {noncurrent}")

    status = config.get("status")
    if status != "Enabled":
        problems.append(f"status 必须是 'Enabled'，实际 {status!r}")

    if problems:
        raise LifecycleConfigError("；".join(problems))

    return {
        "schema_version": SCHEMA_VERSION,
        "rule_id": rule_id,
        "bucket_env": bucket_env,
        "prefix": prefix,
        "retention_days": retention_days,
        "presign_ttl_seconds": presign_ttl_seconds,
        "delete_policy": policy,
        "abort_incomplete_multipart_days": ABORT_INCOMPLETE_DAYS,
        "noncurrent_version_days": retention_days,
        "status": status,
    }


def resolve_bucket(config: dict[str, Any], environ: dict[str, str] | None = None) -> str:
    """从 bucket_env 指定的环境变量取目标桶；缺失即报 MISSING_ENV，不回落默认值。"""
    name = config.get("bucket_env") or BUCKET_ENV
    value = (environ if environ is not None else os.environ).get(name, "")
    value = (value or "").strip()
    if not value:
        raise MissingEnvError(name)
    if not _BUCKET_RE.fullmatch(value):
        raise LifecycleConfigError(
            "环境变量 " + name + " 的桶名不合法（只允许小写字母/数字/点/连字符，3~63 字节，首尾不是连字符或点）"
        )
    return value


def build_put_payload(config: dict[str, Any], bucket: str) -> dict[str, Any]:
    """转成 boto3 put_bucket_lifecycle_configuration 需要的形状。"""
    summary = validate_structure(config)
    rule = {
        "ID": summary["rule_id"],
        "Status": "Enabled",
        "Filter": {"Prefix": summary["prefix"]},
        "Expiration": {"Days": summary["retention_days"]},
        "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": summary["abort_incomplete_multipart_days"]},
        "NoncurrentVersionExpiration": {"NoncurrentDays": summary["noncurrent_version_days"]},
    }
    return {"Bucket": bucket, "LifecycleConfiguration": {"Rules": [rule]}}


def _parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def dry_run_expiration(
    config: dict[str, Any],
    manifest: dict[str, Any],
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """只算不删：按保留期算到期对象数，并给出将删除的 key 前缀。"""
    summary = validate_structure(config)
    as_of = now or _parse_ts(manifest.get("as_of") or datetime.now(timezone.utc).isoformat())
    cutoff = as_of - timedelta(days=summary["retention_days"])
    prefix = summary["prefix"]

    objects: Iterable[dict[str, Any]] = manifest.get("objects") or []
    total = 0
    expired: list[dict[str, Any]] = []
    for obj in objects:
        key = obj.get("key") or ""
        if not isinstance(key, str) or not key:
            continue
        total += 1
        if not key.startswith(prefix):
            continue
        try:
            modified = _parse_ts(obj["last_modified"])
        except (KeyError, TypeError, ValueError):
            continue
        if modified <= cutoff:
            expired.append(obj)

    prefixes = sorted({"/".join((obj["key"].split("/"))[:2]) + "/" for obj in expired})
    return {
        "as_of": as_of.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "cutoff": cutoff.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "retention_days": summary["retention_days"],
        "objects_total": total,
        "objects_expired": len(expired),
        "key_prefixes": prefixes,
    }


def apply_config(config: dict[str, Any], bucket: str, *, client: Any | None = None) -> dict[str, Any]:
    """把配置下发到真实桶；调用前必须先 validate_structure。"""
    summary = validate_structure(config)
    if client is None:
        import boto3

        client = boto3.client("s3")
    client.put_bucket_lifecycle_configuration(**build_put_payload(config, bucket))
    summary["applied_to_bucket"] = bucket
    return summary


def _print_summary(summary: dict[str, Any], bucket: str) -> None:
    print("LIFECYCLE: OK")
    print(f"  rule_id={summary['rule_id']}")
    print(f"  prefix={summary['prefix']}")
    print(f"  retention_days={summary['retention_days']}")
    print(f"  presign_ttl_seconds={summary['presign_ttl_seconds']}")
    print(f"  delete_policy={summary['delete_policy']}")
    print(f"  abort_incomplete_multipart_days={summary['abort_incomplete_multipart_days']}")
    print(f"  bucket_env={summary['bucket_env']}")
    print(f"  bucket={bucket}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="校准产物生命周期配置校验、dry-run 与下发")
    parser.add_argument("--config", default=str(DEFAULT_CONFIG_PATH))
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--check", action="store_true", help="结构校验 + 解析目标桶")
    group.add_argument("--print-json", action="store_true", help="打印将下发的 JSON")
    group.add_argument("--apply", action="store_true", help="下发到对象存储")
    parser.add_argument("--dry-run", action="store_true", help="配合 --apply：只算到期对象，不删不改")
    parser.add_argument("--objects-manifest", default=None, help="配合 --dry-run：对象清单 JSON 路径")
    args = parser.parse_args(argv)

    try:
        config = load_config(args.config)
        summary = validate_structure(config)
    except FileNotFoundError:
        print("LIFECYCLE: FAIL - 找不到配置文件 " + str(args.config))
        return 2
    except json.JSONDecodeError as exc:
        print("LIFECYCLE: FAIL - 配置文件不是合法 JSON：" + exc.msg)
        return 2
    except LifecycleConfigError as exc:
        print(f"LIFECYCLE: FAIL - {exc}")
        return 2

    if args.check:
        try:
            bucket = resolve_bucket(config)
        except MissingEnvError as exc:
            print(f"MISSING_ENV: {exc.name}")
            return 2
        except LifecycleConfigError as exc:
            print(f"LIFECYCLE: FAIL - {exc}")
            return 2
        _print_summary(summary, bucket)
        return 0

    if args.print_json:
        try:
            bucket = resolve_bucket(config)
        except MissingEnvError as exc:
            print(f"MISSING_ENV: {exc.name}")
            return 2
        except LifecycleConfigError as exc:
            print(f"LIFECYCLE: FAIL - {exc}")
            return 2
        print(json.dumps(build_put_payload(config, bucket), ensure_ascii=False, indent=2))
        return 0

    # --apply
    if args.dry_run:
        if not args.objects_manifest:
            print("LIFECYCLE: FAIL - --dry-run 需要 --objects-manifest 提供对象清单")
            return 2
        try:
            manifest = json.loads(Path(args.objects_manifest).read_text(encoding="utf-8"))
        except FileNotFoundError:
            print("LIFECYCLE: FAIL - 对象清单不存在：" + str(args.objects_manifest))
            return 2
        except json.JSONDecodeError as exc:
            print("LIFECYCLE: FAIL - 对象清单不是合法 JSON：" + exc.msg)
            return 2
        try:
            preview = dry_run_expiration(config, manifest)
        except LifecycleConfigError as exc:
            print(f"LIFECYCLE: FAIL - {exc}")
            return 2
        print("DRY-RUN: no object deleted")
        print(f"  as_of={preview['as_of']}")
        print(f"  cutoff={preview['cutoff']}")
        print(f"  retention_days={preview['retention_days']}")
        print(f"  objects_total={preview['objects_total']}")
        print(f"  objects_expired={preview['objects_expired']}")
        for prefix in preview["key_prefixes"]:
            print(f"  key_prefix={prefix}")
        return 0

    try:
        bucket = resolve_bucket(config)
    except MissingEnvError as exc:
        print(f"MISSING_ENV: {exc.name}")
        return 2
    except LifecycleConfigError as exc:
        print(f"LIFECYCLE: FAIL - {exc}")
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
