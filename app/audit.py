"""S2-AUDIT 接口桩：审计事件只记标识，不记敏感明文。

对接点：生产环境把 JsonlAuditSink 换成向 S2-AUDIT 的 POST /audit/events 客户端即可，
事件名、字段与调用点不用改。
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol

EVENT_ARTIFACT_WRITE = "calibration.artifact.write"
EVENT_ARTIFACT_DOWNLOAD_URL = "calibration.artifact.download_url"
EVENT_ARTIFACT_DOWNLOAD = "calibration.artifact.download"
EVENT_ARTIFACT_DENIED = "calibration.artifact.denied"
EVENT_VERSION_APPROVE = "calibration.version.approve"


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class AuditSink(Protocol):
    def emit(
        self,
        *,
        event: str,
        actor: str,
        resource: str,
        decision: str = "allow",
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]: ...


def _build_event(event: str, actor: str, resource: str, decision: str, meta: dict[str, Any] | None) -> dict[str, Any]:
    return {
        "event": event,
        "at": utcnow().isoformat().replace("+00:00", "Z"),
        "actor": actor,
        "resource": resource,
        "decision": decision,
        "meta": meta or {},
    }


@dataclass
class JsonlAuditSink:
    """本地 JSONL 追加写：一行一个事件，便于随证据一起归档。"""

    path: Path

    def emit(self, *, event: str, actor: str, resource: str, decision: str = "allow", meta: dict[str, Any] | None = None) -> dict[str, Any]:
        payload = _build_event(event, actor, resource, decision, meta)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, ensure_ascii=False) + "\n")
        return payload


@dataclass
class InMemoryAuditSink:
    """测试用：把事件留在内存里断言。"""

    events: list[dict[str, Any]] = field(default_factory=list)

    def emit(self, *, event: str, actor: str, resource: str, decision: str = "allow", meta: dict[str, Any] | None = None) -> dict[str, Any]:
        payload = _build_event(event, actor, resource, decision, meta)
        self.events.append(payload)
        return payload

