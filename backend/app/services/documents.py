"""Secure document validation, sanitization, preview rendering, and per-viewer watermarking."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import math
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath

import pypdfium2 as pdfium
from PIL import Image, ImageDraw, ImageFont, ImageOps, UnidentifiedImageError

from app.core.constants import ALLOWED_UPLOAD_CONTENT_TYPES

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f\"\\/:*?<>|]+")


class DocumentValidationError(ValueError):
    """Raised when an uploaded document fails security or format validation."""


@dataclass(frozen=True)
class RenderedPage:
    page_number: int
    png_bytes: bytes
    width: int
    height: int


def sanitize_filename(filename: str | None) -> str:
    """Return a safe display/Content-Disposition filename without directory traversal characters."""
    if not filename:
        return "document"
    # Strip both POSIX and Windows directory prefixes.
    base = PureWindowsPath(PurePosixPath(filename).name).name
    cleaned = _CONTROL_CHARS_RE.sub("_", base).strip(". ")
    if not cleaned:
        return "document"
    return cleaned[:255]


def detect_content_type(data: bytes) -> str:
    """Detect file type strictly from magic bytes (never trusting client headers or extensions)."""
    if data.startswith(b"%PDF-"):
        return "application/pdf"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    raise DocumentValidationError(
        f"Unsupported or unrecognized file signature. Allowed types: {', '.join(ALLOWED_UPLOAD_CONTENT_TYPES)}"
    )


def compute_sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def render_document_previews(
    data: bytes,
    content_type: str,
    *,
    max_pages: int,
    max_pixels: int,
) -> list[RenderedPage]:
    """Decode and render uploaded PDF/image into clean PNG preview pages within pixel/page budgets."""
    if content_type in ("image/png", "image/jpeg"):
        return [_render_image_preview(data, max_pixels=max_pixels)]
    if content_type == "application/pdf":
        return _render_pdf_previews(data, max_pages=max_pages, max_pixels=max_pixels)
    raise DocumentValidationError("Unsupported content type for preview generation")


def _sanitized_worker_env() -> dict[str, str]:
    """Return a minimal environment for the render subprocess with all secrets stripped."""
    allowlist = ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP", "TMPDIR", "HOME")
    env = {key: os.environ[key] for key in allowlist if key in os.environ}
    env["PYTHONNOUSERSITE"] = "1"
    return env


async def render_document_previews_isolated(
    data: bytes,
    content_type: str,
    *,
    max_pages: int,
    max_pixels: int,
    timeout_seconds: int,
    cpu_seconds: int,
    memory_limit_mb: int,
) -> list[RenderedPage]:
    """Render untrusted PDF/image bytes in an isolated subprocess with resource & timeout limits."""
    backend_root = str(Path(__file__).resolve().parents[2])
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "app.services.render_worker",
        "--content-type",
        content_type,
        "--max-pages",
        str(max_pages),
        "--max-pixels",
        str(max_pixels),
        "--cpu-seconds",
        str(cpu_seconds),
        "--memory-limit-mb",
        str(memory_limit_mb),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        cwd=backend_root,
        env=_sanitized_worker_env(),
    )
    try:
        stdout_bytes, _stderr_bytes = await asyncio.wait_for(
            proc.communicate(input=data),
            timeout=timeout_seconds,
        )
    except asyncio.TimeoutError as exc:
        proc.kill()
        await proc.wait()
        raise DocumentValidationError("Document rendering timed out") from exc

    if proc.returncode != 0:
        detail = "Document preview rendering failed"
        try:
            err_payload = json.loads(stdout_bytes.decode("utf-8", errors="replace"))
            if isinstance(err_payload, dict) and isinstance(err_payload.get("error"), str):
                detail = err_payload["error"]
        except ValueError:
            pass
        raise DocumentValidationError(detail)

    try:
        parsed = json.loads(stdout_bytes.decode("utf-8"))
        pages = [
            RenderedPage(
                page_number=int(item["page_number"]),
                width=int(item["width"]),
                height=int(item["height"]),
                png_bytes=base64.b64decode(item["png_b64"]),
            )
            for item in parsed["pages"]
        ]
    except Exception as exc:  # noqa: BLE001
        raise DocumentValidationError("Invalid output from preview renderer") from exc
    if not pages:
        raise DocumentValidationError("Document produced no preview pages")
    return pages


def _render_image_preview(data: bytes, *, max_pixels: int) -> RenderedPage:
    try:
        # Inspect header dimensions BEFORE decoding/allocating pixel buffers (no global state mutation).
        with Image.open(io.BytesIO(data)) as header_img:
            hw, hh = header_img.size
            if hw <= 0 or hh <= 0 or (hw * hh) > max_pixels:
                raise DocumentValidationError("Image dimensions exceed safety limits")
        with Image.open(io.BytesIO(data)) as verify_img:
            verify_img.verify()
        with Image.open(io.BytesIO(data)) as img:
            normalized = ImageOps.exif_transpose(img).convert("RGB")
            w, h = normalized.size
            if w <= 0 or h <= 0 or (w * h) > max_pixels:
                raise DocumentValidationError("Image dimensions exceed safety limits")
            buf = io.BytesIO()
            normalized.save(buf, format="PNG", optimize=True)
            return RenderedPage(page_number=1, png_bytes=buf.getvalue(), width=w, height=h)
    except DocumentValidationError:
        raise
    except (UnidentifiedImageError, Image.DecompressionBombError, OSError) as exc:
        raise DocumentValidationError(f"Invalid or unsafe image file: {exc}") from exc


def _render_pdf_previews(data: bytes, *, max_pages: int, max_pixels: int) -> list[RenderedPage]:
    try:
        pdf = pdfium.PdfDocument(data)
    except Exception as exc:
        raise DocumentValidationError(f"Invalid or corrupted PDF document: {exc}") from exc

    try:
        page_count = len(pdf)
        if page_count < 1:
            raise DocumentValidationError("PDF contains zero pages")
        if page_count > max_pages:
            raise DocumentValidationError(f"PDF has {page_count} pages, exceeding limit of {max_pages}")

        rendered: list[RenderedPage] = []
        for idx in range(page_count):
            page = pdf[idx]
            try:
                pts_w, pts_h = page.get_size()
                base_pixels = max(1.0, pts_w * pts_h)
                scale = 2.0
                if base_pixels * (scale * scale) > max_pixels:
                    scale = max(0.25, math.sqrt(max_pixels / base_pixels) * 0.95)
                bitmap = page.render(scale=scale)
                try:
                    pil_img = bitmap.to_pil().convert("RGB")
                finally:
                    bitmap.close()
                w, h = pil_img.size
                if w <= 0 or h <= 0 or (w * h) > max_pixels:
                    raise DocumentValidationError("Rendered PDF page exceeds pixel safety budget")
                buf = io.BytesIO()
                pil_img.save(buf, format="PNG", optimize=True)
                rendered.append(
                    RenderedPage(page_number=idx + 1, png_bytes=buf.getvalue(), width=w, height=h)
                )
            finally:
                page.close()
        return rendered
    except DocumentValidationError:
        raise
    except Exception as exc:
        raise DocumentValidationError(f"Failed to render PDF preview: {exc}") from exc
    finally:
        pdf.close()


def apply_viewer_watermark(png_bytes: bytes, viewer_email: str) -> bytes:
    """Stamp a subtle per-viewer watermark on a preview PNG before returning it to the client."""
    with Image.open(io.BytesIO(png_bytes)) as base:
        rgba = base.convert("RGBA")
        w, h = rgba.size
        overlay = Image.new("RGBA", (w, h), (0, 0, 0, 0))
        draw = ImageDraw.Draw(overlay)
        font = ImageFont.load_default()
        label = f"TrustVault • {viewer_email}"
        step_x = max(240, w // 3)
        step_y = max(160, h // 4)
        for y in range(40, h, step_y):
            for x in range(30, w, step_x):
                draw.text((x, y), label, fill=(100, 116, 139, 72), font=font)
        combined = Image.alpha_composite(rgba, overlay).convert("RGB")
        buf = io.BytesIO()
        combined.save(buf, format="PNG")
        return buf.getvalue()
