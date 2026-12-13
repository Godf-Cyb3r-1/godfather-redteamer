"""Annotated proof frames for validator/report evidence."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

try:
    from PIL import Image, ImageDraw, ImageFont
    PIL_AVAILABLE = True
except ImportError:  # pragma: no cover - dependency is declared, but keep CLI importable
    Image = ImageDraw = ImageFont = None  # type: ignore
    PIL_AVAILABLE = False

from .base import ToolContext, ToolResult, ToolSpec
from ..evidence import EvidenceStore
from ..util import ensure_dir, json_dumps

FONT_CANDIDATES = [
    "/system/fonts/Roboto-Regular.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "C:/Windows/Fonts/arial.ttf",
    "/System/Library/Fonts/Supplemental/Arial.ttf",
]


def _font(size: int) -> ImageFont.ImageFont:
    for candidate in FONT_CANDIDATES:
        if Path(candidate).exists():
            try:
                return ImageFont.truetype(candidate, size)
            except OSError:
                continue
    return ImageFont.load_default()


def _wrap(draw: ImageDraw.ImageDraw, text: str, font: ImageFont.ImageFont, width: int) -> list[str]:
    words = text.split()
    lines: list[str] = []
    current = ""
    for word in words:
        candidate = (current + " " + word).strip()
        try:
            length = draw.textlength(candidate, font=font)
        except AttributeError:
            length = len(candidate) * 7
        if length <= width or not current:
            current = candidate
        else:
            lines.append(current)
            current = word
    if current:
        lines.append(current)
    return lines


def build_proof_tools() -> list[ToolSpec]:
    def proof_frame(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        if not PIL_AVAILABLE:
            return ToolResult("Pillow is required for proof_frame; install it with tool_ensure pillow", is_error=True)
        image_path = Path(str(args.get("image_path") or "")).expanduser()
        if not image_path.is_file():
            return ToolResult(f"image not found: {image_path}", is_error=True)
        title = str(args.get("title") or "Proof of concept")
        target = str(args.get("target") or "")
        finding_id = str(args.get("finding_id") or "")
        footer = str(args.get("footer") or "Authorized red-team evidence — review before external distribution")
        annotations = args.get("annotations") or []
        if not isinstance(annotations, list):
            return ToolResult("annotations must be an array", is_error=True)

        source = Image.open(image_path).convert("RGB")
        header = 112
        bottom = 56
        canvas = Image.new("RGB", (source.width, source.height + header + bottom), "#0b1220")
        canvas.paste(source, (0, header))
        draw = ImageDraw.Draw(canvas)
        title_font = _font(26)
        meta_font = _font(15)
        label_font = _font(14)
        draw.rectangle([0, 0, canvas.width, 4], fill="#f78166")
        draw.text((20, 18), title[:120], font=title_font, fill="#f0f6fc")
        draw.text((20, 54), f"Target: {target}"[:160], font=meta_font, fill="#9da7b3")
        draw.text((20, 78), f"Finding: {finding_id or 'unassigned'}   {time.strftime('%Y-%m-%d %H:%M:%SZ', time.gmtime())}", font=meta_font, fill="#9da7b3")
        draw.text((20, canvas.height - 38), footer[:180], font=meta_font, fill="#9da7b3")

        for item in annotations:
            if not isinstance(item, dict):
                continue
            try:
                x = int(item.get("x", 0))
                y = int(item.get("y", 0)) + header
                w = int(item.get("w", 0))
                h = int(item.get("h", 0))
            except (TypeError, ValueError):
                continue
            if w <= 0 or h <= 0:
                continue
            redact = bool(item.get("redact", False))
            color = "#000000" if redact else "#f78166"
            draw.rectangle([x, y, x + w, y + h], outline=color, width=3)
            if redact:
                draw.rectangle([x, y, x + w, y + h], fill="#000000")
            label = str(item.get("label") or "")[:80]
            if label and not redact:
                lines = _wrap(draw, label, label_font, max(120, min(520, source.width - x - 10)))
                box_h = 10 + len(lines) * 18
                draw.rectangle([x, max(0, y - box_h), x + max(160, min(540, source.width - x)), y], fill="#f78166")
                for idx, line in enumerate(lines):
                    draw.text((x + 6, max(2, y - box_h + 4 + idx * 18)), line, font=label_font, fill="#0b1220")

        proof_dir = ensure_dir(ctx.engagement_dir / "evidence")
        stamp = f"{int(time.time())}-{abs(hash(finding_id)) % 10000}"
        png_path = proof_dir / f"proof-{stamp}.png"
        html_path = proof_dir / f"proof-{stamp}.html"
        canvas.save(png_path, "PNG")
        html_path.write_text(
            "<!doctype html><meta charset='utf-8'><title>Proof</title>"
            "<style>body{background:#0b1220;color:#e6edf3;font-family:Arial,sans-serif;padding:24px}"
            "img{max-width:100%;border:1px solid #30363d}code{color:#f78166}</style>"
            f"<h1>{title}</h1><p>Target: <code>{target}</code></p>"
            f"<p>Finding: <code>{finding_id}</code></p>"
            f"<img src='{png_path.name}' alt='proof'>",
            encoding="utf-8",
        )
        evidence = EvidenceStore(ctx.engagement_dir, redact=ctx.config.redact_evidence).save(
            "screenshot",
            png_path.read_bytes(),
            f"proof: {title}",
            metadata={"target": target, "finding_id": finding_id, "html": str(html_path), "png": str(png_path)},
        )
        return ToolResult(
            json_dumps(
                {
                    "png": str(png_path),
                    "html": str(html_path),
                    "evidence_id": evidence["id"],
                    "sha256": evidence["sha256"],
                }
            ),
            meta={"evidence_id": evidence["id"]},
            evidence_id=evidence["id"],
        )

    return [
        ToolSpec(
            name="proof_frame",
            description="Annotate a screenshot with title, target, finding ID, callouts, and redaction boxes; saves PNG/HTML evidence.",
            parameters={
                "type": "object",
                "properties": {
                    "image_path": {"type": "string"},
                    "title": {"type": "string"},
                    "target": {"type": "string"},
                    "finding_id": {"type": "string"},
                    "footer": {"type": "string"},
                    "annotations": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "x": {"type": "integer"},
                                "y": {"type": "integer"},
                                "w": {"type": "integer"},
                                "h": {"type": "integer"},
                                "label": {"type": "string"},
                                "redact": {"type": "boolean"},
                            },
                        },
                    },
                },
                "required": ["image_path", "title"],
            },
            handler=proof_frame,
            action="evidence",
        )
    ]
