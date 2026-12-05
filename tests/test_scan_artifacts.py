"""扫描脚本：注入样例必须报警，干净样例必须放行，报告不得二次泄漏。"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from scripts.scan_artifacts import (
    Scanner,
    USCC_CHARSET,
    USCC_WEIGHTS,
    main,
    name_hmac,
    render_markdown,
    uscc_checksum_ok,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
CLEAN = PROJECT_ROOT / "samples" / "clean"
INJECTED = PROJECT_ROOT / "samples" / "injected"


def _scan(path: Path) -> "object":
    return Scanner().scan_paths([path])


def test_clean_samples_pass():
    result = _scan(CLEAN)
    assert result.findings == []
    assert len(result.files_scanned) == 2
    assert main([str(CLEAN), "--quiet"]) == 0


def test_injected_samples_alert_with_exit_code_three(tmp_path: Path):
    report = tmp_path / "report.md"
    json_out = tmp_path / "report.json"
    exit_code = main([str(INJECTED), "--report", str(report), "--json-out", str(json_out)])
    assert exit_code == 3
    payload = json.loads(json_out.read_text(encoding="utf-8"))
    kinds = {finding["kind"] for finding in payload["findings"]}
    assert {"cn_mobile", "email", "uscc"} <= kinds
    assert payload["findings"], "注入样例必须产生命中"
    assert all(f["severity"] == "high" for f in payload["findings"])


def test_report_does_not_leak_plaintext(tmp_path: Path):
    result = _scan(INJECTED)
    markdown = render_markdown(result)
    for forbidden in ("13812345678", "13900001111", "13612345678", "13712345678",
                      "ops.demo@example.com", "91330100MA2H3K7X47"):
        assert forbidden not in markdown
    assert "****" in markdown


def test_parquet_is_scanned(tmp_path: Path):
    pyarrow = pytest.importorskip("pyarrow")
    import pyarrow.parquet as pq

    table = pyarrow.table({"contact_id": ["c-1", "c-2"], "mobile": ["13812345678", None]})
    path = tmp_path / "partner_upload.parquet"
    pq.write_table(table, path)

    result = Scanner().scan_paths([path])
    assert [f["format"] for f in result.files_scanned] == ["parquet"]
    assert any(f.kind == "cn_mobile" and f.location == "row 0 col mobile" for f in result.findings)


def test_name_hash_match_without_plaintext(tmp_path: Path, monkeypatch, capsys):
    key = b"unit-test-key-0123456789abcdef-32b"[:32]
    monkeypatch.setenv("CALIB_NAME_HASH_KEY", key.decode())
    expected = name_hmac("张伟", key)
    hash_file = tmp_path / "name_hashes.txt"
    hash_file.write_text("# 每行一个十六进制\n" + expected + "\n", encoding="utf-8")
    doc = tmp_path / "note.html"
    doc.write_text("<html><body><p>对接人张伟，请回访。</p></body></html>", encoding="utf-8")

    report = tmp_path / "r.md"
    exit_code = main([
        str(doc),
        "--name-hash-file", str(hash_file),
        "--report", str(report),
        "--quiet",
    ])
    assert exit_code == 3
    out = capsys.readouterr().out
    assert "NAME-HASH: key_env=CALIB_NAME_HASH_KEY key_fingerprint=" in out
    assert key.decode() not in out
    text = report.read_text(encoding="utf-8")
    assert "联系人姓名哈希" in text
    assert "张伟" not in text
    assert "hmac:" in text


def test_hash_key_on_command_line_is_rejected(tmp_path: Path):
    hash_file = tmp_path / "h.txt"
    hash_file.write_text("0" * 64, encoding="utf-8")
    assert main([str(CLEAN), "--name-hash-file", str(hash_file), "--hash-key", "x" * 32, "--quiet"]) == 2


def test_missing_key_for_hash_list_is_usage_error(tmp_path: Path):
    hash_file = tmp_path / "h.txt"
    hash_file.write_text("0" * 64, encoding="utf-8")
    assert main([str(CLEAN), "--name-hash-file", str(hash_file), "--quiet"]) == 2


def test_short_key_is_usage_error(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CALIB_NAME_HASH_KEY", "too-short-key")
    hash_file = tmp_path / "h.txt"
    hash_file.write_text("0" * 64, encoding="utf-8")
    assert main([str(CLEAN), "--name-hash-file", str(hash_file), "--quiet"]) == 2


def test_uscc_checksum_rule_accepts_valid_and_rejects_invalid():
    valid = "91330100MA2H3K7X47"
    assert uscc_checksum_ok(valid) is True
    assert uscc_checksum_ok(valid[:-1] + "0") is False
    assert uscc_checksum_ok("91330100MA2H3K7X4") is False


def test_invalid_checksum_downgrades_to_info(tmp_path: Path):
    doc = tmp_path / "code.txt"
    doc.write_text("91330100MA2H3K7X40", encoding="utf-8")
    # .txt 不在支持列表里，改用 .json
    path = tmp_path / "code.json"
    path.write_text(json.dumps({"uscc": "91330100MA2H3K7X40"}), encoding="utf-8")
    result = Scanner().scan_paths([path])
    assert [f.kind for f in result.findings] == ["uscc_candidate"]
    assert result.findings[0].severity == "info"


def test_unsupported_extension_is_recorded_not_silently_skipped(tmp_path: Path):
    junk = tmp_path / "notes.txt"
    junk.write_text("13812345678", encoding="utf-8")
    result = Scanner().scan_paths([junk])
    assert result.findings == []
    assert result.skipped and result.skipped[0]["reason"].startswith("扩展名不在")


def test_no_name_hash_list_is_reported_as_gap():
    result = _scan(CLEAN)
    assert any("姓名哈希匹配本次未启用" in note for note in result.notes)
