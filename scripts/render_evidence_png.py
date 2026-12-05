#!/usr/bin/env python3
"""把真实命令输出渲染成 PNG 证据图（AC1 的 psql 会话即由此渲染）。

只渲染真实命令产生的正文，不手工拼文字：图片内容与源文件逐字一致，方便核对。
字体优先微软雅黑/宋体（含 CJK），其次 Consolas、DejaVu Sans Mono，都没有就退回内置位图字体。

用法：
    python scripts/render_evidence_png.py --in evidence/ac1.log --out evidence/ac1.png \
        --title "AC1 calib_reader 查询敏感列被拒绝"
"""
from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

# 日志里有中文说明，必须用带 CJK 字形的字体，否则中文会渲染成方块。
# 字体目录从环境变量推导（Windows 取 SystemRoot），仓库里不写任何本机绝对路径。
_WIN_FONT_DIR = Path(os.environ.get("SystemRoot", "C:/Windows")) / "Fonts"
FONT_CANDIDATES = (
    str(_WIN_FONT_DIR / "msyh.ttc"),
    str(_WIN_FONT_DIR / "simsun.ttc"),
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    str(_WIN_FONT_DIR / "consola.ttf"),
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
)
FONT_SIZE = 16
LINE_HEIGHT = 22
PADDING = 24
MAX_CHARS = 116
BG = (24, 26, 30)
FG = (222, 226, 232)
TITLE_BG = (36, 40, 46)
TITLE_FG = (150, 210, 190)
PROMPT_FG = (120, 190, 255)
ERROR_FG = (255, 138, 128)


def _load_font() -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    for candidate in FONT_CANDIDATES:
        path = Path(candidate)
        if path.is_file():
            return ImageFont.truetype(str(path), FONT_SIZE)
    return ImageFont.load_default()


def _wrap(line: str, limit: int = MAX_CHARS) -> list[str]:
    if len(line) <= limit:
        return [line]
    out: list[str] = []
    current = line
    while len(current) > limit:
        out.append(current[:limit])
        current = "  " + current[limit:]
    out.append(current)
    return out


def render(text: str, title: str) -> Image.Image:
    font = _load_font()
    lines: list[str] = []
    for raw in text.splitlines():
        lines.extend(_wrap(raw))
    width = PADDING * 2 + int(MAX_CHARS * FONT_SIZE * 0.52)
    body_height = max(len(lines), 1) * LINE_HEIGHT + PADDING * 2
    title_height = 44
    image = Image.new("RGB", (width, title_height + body_height), BG)
    draw = ImageDraw.Draw(image)
    draw.rectangle([0, 0, width, title_height], fill=TITLE_BG)
    draw.text((PADDING, 13), title[:100], font=font, fill=TITLE_FG)
    y = title_height + PADDING
    for line in lines:
        color = FG
        if line.startswith("$") or re.match(r"^[\w.-]+(=>|->)", line):
            color = PROMPT_FG
        elif "ERROR:" in line or "SQLSTATE" in line:
            color = ERROR_FG
        draw.text((PADDING, y), line, font=font, fill=color)
        y += LINE_HEIGHT
    return image


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="文本日志渲染为 PNG")
    parser.add_argument("--in", dest="src", required=True)
    parser.add_argument("--out", dest="dst", required=True)
    parser.add_argument("--title", default="evidence")
    args = parser.parse_args(argv)

    src = Path(args.src)
    if not src.is_file():
        print("RENDER: FAIL - 源日志不存在：" + str(src))
        return 2
    text = src.read_text(encoding="utf-8")
    image = render(text, args.title)
    dst = Path(args.dst)
    dst.parent.mkdir(parents=True, exist_ok=True)
    image.save(dst, format="PNG")
    print("RENDER: " + str(dst) + " " + str(image.width) + "x" + str(image.height))
    return 0


if __name__ == "__main__":
    sys.exit(main())
