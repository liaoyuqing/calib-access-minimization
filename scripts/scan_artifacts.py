#!/usr/bin/env python3
"""校准产物敏感数据扫描：CSV / Parquet / JSON / HTML。

检测四类内容：
  1. 11 位大陆手机号格式（1[3-9] + 9 位数字，前后不能紧邻数字）
  2. 18 位统一社会信用代码格式（GB 32100-2015 字符集 + 模 31 校验位）
  3. 电子邮件地址格式
  4. 与联系人姓名哈希（HMAC-SHA256）匹配的字符串，含自由文本里的中文姓名片段

命中即报警：有 high 级命中时退出码 3，可直接挂进 CI 或定时任务。
报告里的样本一律脱敏，避免报告本身成为新的泄漏源。

用法：
    python scripts/scan_artifacts.py <目录或文件> [...] --name-hash-file hashes.txt \
        --report evidence/ac2-scan-report.md --json-out evidence/ac2-scan-report.json
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import hmac
import json
import os
import re
import sys
import unicodedata
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Iterator

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.namehash import KEY_ENV, NameHashKeyError, key_fingerprint, load_key  # noqa: E402

SUPPORTED_FORMATS: dict[str, str] = {
    ".csv": "csv",
    ".parquet": "parquet",
    ".json": "json",
    ".html": "html",
    ".htm": "html",
}

MOBILE_RE = re.compile(r"(?<![0-9])1[3-9][0-9]{9}(?![0-9])")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
# GB 32100-2015 字符集：去掉了容易混淆的 I、O、S、V、Z
USCC_CHARSET = "0123456789ABCDEFGHJKLMNPQRTUWXY"
USCC_RE = re.compile(r"(?<![0-9A-Z])[0-9A-HJ-NPQRTUWXY]{2}[0-9]{6}[0-9A-HJ-NPQRTUWXY]{10}(?![0-9A-Z])")
USCC_WEIGHTS = (1, 3, 9, 27, 19, 26, 16, 17, 20, 29, 25, 13, 8, 24, 10, 30, 28)

SEVERITY_ORDER = {"info": 0, "medium": 1, "high": 2}


def uscc_checksum_ok(code: str) -> bool:
    """按 GB 32100-2015 的模 31 规则校验第 18 位。"""
    if len(code) != 18 or any(ch not in USCC_CHARSET for ch in code):
        return False
    total = 0
    for ch, weight in zip(code[:17], USCC_WEIGHTS):
        total += USCC_CHARSET.index(ch) * weight
    expected = USCC_CHARSET[(31 - total % 31) % 31]
    return expected == code[17]


def normalize_text(value: str) -> str:
    """姓名归一化：全角转半角、去掉空白、大小写折叠。写库侧必须使用同一套规则。"""
    normalized = unicodedata.normalize("NFKC", value)
    return re.sub(r"\s+", "", normalized).casefold()


def name_hmac(value: str, key: bytes) -> str:
    return hmac.new(key, normalize_text(value).encode("utf-8"), hashlib.sha256).hexdigest()


def mask_mobile(value: str) -> str:
    return value[:3] + "****" + value[-2:]


def mask_email(value: str) -> str:
    local, _, domain = value.partition("@")
    domain_head, _, domain_tail = domain.partition(".")
    return local[:1] + "***@" + domain_head[:1] + "***." + domain_tail


def mask_code(value: str) -> str:
    return value[:4] + "**********" + value[-2:]


@dataclass
class Finding:
    file: str
    format: str
    location: str
    kind: str
    severity: str
    masked: str
    detail: str = ""


@dataclass
class ScanResult:
    root: str
    started_at: str
    finished_at: str = ""
    files_scanned: list[dict[str, Any]] = field(default_factory=list)
    skipped: list[dict[str, str]] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "high")


def _format_of(path: Path) -> str | None:
    return SUPPORTED_FORMATS.get(path.suffix.lower())


def _iter_csv(path: Path) -> Iterator[tuple[str, str]]:
    with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as fh:
        reader = csv.reader(fh)
        header: list[str] | None = None
        for row_no, row in enumerate(reader, start=1):
            if header is None:
                header = [cell.strip() or "col" + str(i) for i, cell in enumerate(row)]
                continue
            for col_no, cell in enumerate(row):
                name = header[col_no] if col_no < len(header) else "col" + str(col_no)
                if cell.strip():
                    yield "row " + str(row_no) + " col " + name, cell


def _walk_json(node: Any, path: str) -> Iterator[tuple[str, str]]:
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _walk_json(value, path + "." + str(key))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _walk_json(value, path + "[" + str(index) + "]")
    elif isinstance(node, bool) or node is None:
        return
    elif isinstance(node, (int, str)):
        text = str(node)
        if text.strip():
            yield path, text
    elif isinstance(node, float):
        return  # 浮点数不会是手机号或信用代码，跳过以免科学计数法噪声


def _iter_json(path: Path) -> Iterator[tuple[str, str]]:
    with path.open("r", encoding="utf-8-sig", errors="replace") as fh:
        try:
            payload = json.load(fh)
        except json.JSONDecodeError as exc:
            raise ValueError("JSON 解析失败：" + str(exc)) from exc
    yield from _walk_json(payload, "root")


class _Collector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.chunks: list[str] = []

    def handle_data(self, data: str) -> None:
        if data.strip():
            self.chunks.append(data)


def _iter_html(path: Path) -> Iterator[tuple[str, str]]:
    html = path.read_text(encoding="utf-8-sig", errors="replace")
    collector = _Collector()
    collector.feed(html)
    collector.close()
    for index, chunk in enumerate(collector.chunks, start=1):
        yield "text#" + str(index), chunk


def _iter_parquet(path: Path) -> Iterator[tuple[str, str]]:
    try:
        import pyarrow.parquet as pq
    except ImportError as exc:  # pragma: no cover - 依赖缺失时给出明确提示
        raise ValueError("缺少 pyarrow，无法读取 Parquet；请先 pip install pyarrow") from exc
    table = pq.read_table(path)
    for column in table.column_names:
        values = table[column].to_pylist()
        for row_index, value in enumerate(values):
            if value is None or isinstance(value, (bytes, bytearray, bool)):
                continue
            if isinstance(value, (str, int)):
                text = str(value)
                if text.strip():
                    yield "row " + str(row_index) + " col " + column, text


READERS = {
    "csv": _iter_csv,
    "json": _iter_json,
    "html": _iter_html,
    "parquet": _iter_parquet,
}


def _cjk_name_candidates(token: str, max_len: int = 4) -> Iterator[str]:
    """自由文本里的中文姓名片段：2~4 个连续汉字。"""
    if not any("\u4e00" <= ch <= "\u9fff" for ch in token):
        return
    for size in range(2, min(max_len, len(token)) + 1):
        for start in range(0, len(token) - size + 1):
            piece = token[start : start + size]
            if all("\u4e00" <= ch <= "\u9fff" for ch in piece):
                yield piece


def _candidates(text: str) -> Iterator[str]:
    """整值 + 分隔后的 token + 中文姓名片段；宁多勿漏，命中后用哈希确认。"""
    yield text
    for token in re.split(r"[^\w\u4e00-\u9fff]+", text):
        if 1 <= len(token) <= 64:
            yield token
            yield from _cjk_name_candidates(token)


class Scanner:
    def __init__(self, *, name_hashes: set[str] | None = None, hash_key: bytes | None = None) -> None:
        self.name_hashes = name_hashes or set()
        self.hash_key = hash_key
        self.result = ScanResult(root="", started_at=datetime.now(timezone.utc).isoformat())

    def scan_paths(self, paths: list[Path]) -> ScanResult:
        files: list[Path] = []
        for path in paths:
            if path.is_dir():
                files.extend(sorted(p for p in path.rglob("*") if p.is_file()))
            elif path.is_file():
                files.append(path)
            else:
                self.result.skipped.append({"file": str(path), "reason": "路径不存在"})
        self.result.root = "; ".join(str(p).replace("\\", "/") for p in paths)

        for path in files:
            fmt = _format_of(path)
            if fmt is None:
                self.result.skipped.append(
                    {"file": self._rel(path), "reason": "扩展名不在 CSV/Parquet/JSON/HTML 之内"}
                )
                continue
            try:
                units = list(READERS[fmt](path))
            except Exception as exc:  # noqa: BLE001 - 读不了要如实记录，不能悄悄跳过
                self.result.skipped.append({"file": self._rel(path), "reason": "读取失败：" + str(exc)})
                continue
            self.result.files_scanned.append(
                {
                    "file": self._rel(path),
                    "format": fmt,
                    "bytes": path.stat().st_size,
                    "text_units": len(units),
                }
            )
            for location, text in units:
                self._inspect_unit(self._rel(path), fmt, location, text)

        if not self.name_hashes:
            self.result.notes.append(
                "未提供联系人姓名哈希清单：姓名哈希匹配本次未启用（这是覆盖缺口，不等于通过）"
            )
        self.result.notes.append(
            "样本一律脱敏：手机号与信用代码只保留首尾，邮箱遮盖本地部分，姓名只输出哈希前缀"
        )
        self.result.finished_at = datetime.now(timezone.utc).isoformat()
        return self.result

    def _rel(self, path: Path) -> str:
        return str(path).replace("\\", "/")

    def _inspect_unit(self, file: str, fmt: str, location: str, text: str) -> None:
        for match in MOBILE_RE.finditer(text):
            self._add(Finding(file, fmt, location, "cn_mobile", "high", mask_mobile(match.group(0)), "11 位手机号格式"))
        for match in EMAIL_RE.finditer(text):
            self._add(Finding(file, fmt, location, "email", "high", mask_email(match.group(0)), "电子邮件地址格式"))
        for match in USCC_RE.finditer(text):
            code = match.group(0)
            if uscc_checksum_ok(code):
                self._add(
                    Finding(file, fmt, location, "uscc", "high", mask_code(code), "18 位统一社会信用代码（校验位通过）")
                )
            else:
                self._add(
                    Finding(
                        file,
                        fmt,
                        location,
                        "uscc_candidate",
                        "info",
                        mask_code(code),
                        "18 位代码格式但校验位不通过，需人工确认",
                    )
                )
        if self.hash_key is not None and self.name_hashes:
            seen: set[str] = set()
            for candidate in _candidates(text):
                digest = name_hmac(candidate, self.hash_key)
                if digest in self.name_hashes and digest not in seen:
                    seen.add(digest)
                    self._add(
                        Finding(
                            file,
                            fmt,
                            location,
                            "contact_name_hash",
                            "high",
                            "hmac:" + digest[:8] + "...",
                            "与联系人姓名哈希匹配（明文姓名不进入报告）",
                        )
                    )

    def _add(self, finding: Finding) -> None:
        key = (finding.file, finding.location, finding.kind, finding.masked)
        for existing in self.result.findings:
            if (existing.file, existing.location, existing.kind, existing.masked) == key:
                return
        self.result.findings.append(finding)


KIND_LABEL = {
    "cn_mobile": "手机号",
    "email": "邮箱",
    "uscc": "统一社会信用代码",
    "uscc_candidate": "信用代码格式候选",
    "contact_name_hash": "联系人姓名哈希",
}


def render_markdown(result: ScanResult) -> str:
    lines: list[str] = []
    lines.append("# 校准产物敏感数据扫描报告")
    lines.append("")
    lines.append("- 扫描对象：" + result.root)
    lines.append("- 开始时间：" + result.started_at)
    lines.append("- 结束时间：" + result.finished_at)
    lines.append("- 扫描文件：" + str(len(result.files_scanned)) + " 个")
    lines.append("- 命中：" + str(len(result.findings)) + " 条（high " + str(result.high_count) + " 条）")
    lines.append("")
    lines.append("## 结论")
    lines.append("")
    if result.high_count:
        lines.append(
            "**报警**：发现 " + str(result.high_count) + " 条敏感数据命中，产物在对外交付前必须处理并重跑。"
        )
    elif result.findings:
        lines.append("未发现 high 级命中，仅有需人工确认的格式候选。")
    else:
        lines.append("未发现敏感数据命中。")
    lines.append("")
    lines.append("## 扫描范围")
    lines.append("")
    lines.append("| 文件 | 格式 | 大小(字节) | 文本单元 |")
    lines.append("| --- | --- | ---: | ---: |")
    for item in result.files_scanned:
        lines.append(
            "| " + item["file"] + " | " + item["format"] + " | " + str(item["bytes"]) + " | " + str(item["text_units"]) + " |"
        )
    lines.append("")
    lines.append("## 命中明细")
    lines.append("")
    if result.findings:
        lines.append("| 文件 | 位置 | 类型 | 级别 | 脱敏样本 | 说明 |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for finding in result.findings:
            lines.append(
                "| "
                + finding.file
                + " | "
                + finding.location
                + " | "
                + KIND_LABEL.get(finding.kind, finding.kind)
                + " | "
                + finding.severity
                + " | "
                + finding.masked
                + " | "
                + finding.detail
                + " |"
            )
    else:
        lines.append("无。")
    lines.append("")
    if result.skipped:
        lines.append("## 未扫描")
        lines.append("")
        lines.append("| 文件 | 原因 |")
        lines.append("| --- | --- |")
        for item in result.skipped:
            lines.append("| " + item["file"] + " | " + item["reason"] + " |")
        lines.append("")
    lines.append("## 说明")
    lines.append("")
    for note in result.notes:
        lines.append("- " + note)
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="扫描校准产物中的手机号 / 信用代码 / 邮箱 / 联系人姓名哈希")
    parser.add_argument("paths", nargs="+", help="要扫描的文件或目录")
    parser.add_argument("--name-hash-file", default=None, help="联系人姓名 HMAC 清单，一行一个十六进制")
    parser.add_argument("--hash-key", default=None, help="已禁用：密钥只能来自环境变量 CALIB_NAME_HASH_KEY")
    parser.add_argument("--report", default=None, help="输出 Markdown 报告路径")
    parser.add_argument("--json-out", default=None, help="输出 JSON 结果路径")
    parser.add_argument("--fail-on", choices=["high", "medium", "info", "none"], default="high")
    parser.add_argument("--quiet", action="store_true", help="不在标准输出打印明细")
    args = parser.parse_args(argv)

    if args.hash_key:
        print("SCAN: FAIL - --hash-key 已禁用：HMAC 密钥只能来自环境变量 " + KEY_ENV)
        return 2

    hashes: set[str] = set()
    if args.name_hash_file:
        hash_path = Path(args.name_hash_file)
        if not hash_path.is_file():
            print("SCAN: FAIL - 哈希清单不存在：" + str(hash_path))
            return 2
        for line in hash_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                hashes.add(line.lower())

    key = None
    if hashes:
        try:
            key = load_key()
        except NameHashKeyError as exc:
            print("SCAN: FAIL - " + str(exc))
            return 2
        print("NAME-HASH: key_env=" + KEY_ENV + " key_fingerprint=" + key_fingerprint(key))

    scanner = Scanner(name_hashes=hashes, hash_key=key)
    result = scanner.scan_paths([Path(p) for p in args.paths])

    markdown = render_markdown(result)
    if args.report:
        report_path = Path(args.report)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(markdown, encoding="utf-8")
    if args.json_out:
        json_path = Path(args.json_out)
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(
            json.dumps(
                {
                    "root": result.root,
                    "started_at": result.started_at,
                    "finished_at": result.finished_at,
                    "files_scanned": result.files_scanned,
                    "skipped": result.skipped,
                    "findings": [asdict(f) for f in result.findings],
                    "notes": result.notes,
                },
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )

    if not args.quiet:
        print(
            "SCAN: files=" + str(len(result.files_scanned))
            + " findings=" + str(len(result.findings))
            + " high=" + str(result.high_count)
        )
        for finding in result.findings:
            print(
                "  [" + finding.severity + "] " + finding.kind + " " + finding.file
                + " :: " + finding.location + " :: " + finding.masked
            )
        for item in result.skipped:
            print("  [skipped] " + item["file"] + " :: " + item["reason"])

    if args.fail_on == "none":
        return 0
    threshold = SEVERITY_ORDER[args.fail_on]
    worst = max((SEVERITY_ORDER[f.severity] for f in result.findings), default=-1)
    return 3 if worst >= threshold else 0


if __name__ == "__main__":
    sys.exit(main())
