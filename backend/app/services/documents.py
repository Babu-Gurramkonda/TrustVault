"""Secure document validation, sanitization, preview rendering, and per-viewer watermarking."""
from __future__ import annotations

import asyncio
import base64
import csv
import hashlib
import io
import json
import math
import os
import re
import struct
import sys
import textwrap
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath

import pypdfium2 as pdfium
from PIL import Image, ImageDraw, ImageFont, ImageOps, UnidentifiedImageError

from app.core.constants import ALLOWED_UPLOAD_CONTENT_TYPES, EXTENSION_CONTENT_TYPES

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f\"\\/:*?<>|]+")
_DISALLOWED_TEXT_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x0c\x0e-\x1f\x7f]")
_DISALLOWED_XML_DECL_RE = re.compile(rb"<!(?:DOCTYPE|ENTITY)", re.IGNORECASE)
_RTF_CONTROL_RE = re.compile(r"\\[a-zA-Z]+-?\d*\s?|[{}]")

_OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_DANGEROUS_BINARY_PREFIXES = (
    b"MZ",
    b"\x7fELF",
    b"\xca\xfe\xba\xbe",
    b"%PDF-",
    b"PK\x03\x04",
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff",
    _OLE2_MAGIC,
)

_LEGACY_OFFICE_STREAMS: dict[str, tuple[str, ...]] = {
    "application/msword": ("WordDocument",),
    "application/vnd.ms-excel": ("Workbook", "Book"),
    "application/vnd.ms-powerpoint": ("PowerPoint Document",),
}
_IMAGE_EXPECTED_FORMATS: dict[str, str] = {
    "image/png": "PNG",
    "image/jpeg": "JPEG",
    "image/webp": "WEBP",
}
_OOXML_MARKERS: dict[str, str] = {
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": "word/",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": "xl/",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": "ppt/",
}
_ODF_CONTENT_TYPES = {
    "application/vnd.oasis.opendocument.text",
    "application/vnd.oasis.opendocument.spreadsheet",
    "application/vnd.oasis.opendocument.presentation",
}
_LEGACY_OFFICE_LABELS: dict[str, str] = {
    "application/msword": "Microsoft Word Legacy Binary (.doc)",
    "application/vnd.ms-excel": "Microsoft Excel Legacy Binary (.xls)",
    "application/vnd.ms-powerpoint": "Microsoft PowerPoint Legacy Binary (.ppt)",
}

_MAX_ZIP_ENTRIES = 4000
_MAX_ZIP_ENTRY_BYTES = 10 * 1024 * 1024
_MAX_ZIP_TOTAL_UNCOMPRESSED = 150 * 1024 * 1024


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


def _read_zip_entry_bounded(zf: zipfile.ZipFile, name: str) -> bytes:
    with zf.open(name, "r") as handle:
        chunk = handle.read(_MAX_ZIP_ENTRY_BYTES + 1)
    if len(chunk) > _MAX_ZIP_ENTRY_BYTES:
        raise DocumentValidationError("Archive entry exceeds safe size limit")
    return chunk


def _open_verified_zip(data: bytes) -> zipfile.ZipFile:
    if not data.startswith(b"PK\x03\x04"):
        raise DocumentValidationError("File signature does not match ZIP-based document format")
    try:
        zf = zipfile.ZipFile(io.BytesIO(data), "r")
    except zipfile.BadZipFile as exc:
        raise DocumentValidationError("Corrupted or invalid ZIP-based document") from exc

    infos = zf.infolist()
    if len(infos) == 0 or len(infos) > _MAX_ZIP_ENTRIES:
        zf.close()
        raise DocumentValidationError("Document archive entry count is outside allowed bounds")

    total_declared = sum(max(0, info.file_size) for info in infos)
    if total_declared > _MAX_ZIP_TOTAL_UNCOMPRESSED:
        zf.close()
        raise DocumentValidationError("Document archive uncompressed size exceeds safety limit")
    return zf


def _validate_ooxml(data: bytes, expected_content_type: str) -> None:
    prefix = _OOXML_MARKERS[expected_content_type]
    expected_root_entries = {
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document": ("word/document.xml",),
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": ("xl/workbook.xml",),
        "application/vnd.openxmlformats-officedocument.presentationml.presentation": ("ppt/presentation.xml",),
    }[expected_content_type]

    with _open_verified_zip(data) as zf:
        names = set(zf.namelist())
        if "[Content_Types].xml" not in names or not any(n.startswith(prefix) for n in names):
            raise DocumentValidationError("File contents do not match the declared Office document format")
        _parse_xml_safely(_read_zip_entry_bounded(zf, "[Content_Types].xml"))

        core_target = next((n for n in expected_root_entries if n in names), None)
        if core_target is None:
            core_target = next((n for n in sorted(names) if n.startswith(prefix) and n.lower().endswith(".xml")), None)
        if core_target is None:
            raise DocumentValidationError("Office archive is missing required XML document structure")
        _parse_xml_safely(_read_zip_entry_bounded(zf, core_target))


def _validate_odf(data: bytes, expected_content_type: str) -> None:
    with _open_verified_zip(data) as zf:
        names = set(zf.namelist())
        if "mimetype" not in names or "content.xml" not in names:
            raise DocumentValidationError("File contents do not match OpenDocument structure")
        declared_mime = _read_zip_entry_bounded(zf, "mimetype").decode("ascii", errors="strict").strip()
        if declared_mime != expected_content_type:
            raise DocumentValidationError("OpenDocument internal mimetype does not match file extension")
        _parse_xml_safely(_read_zip_entry_bounded(zf, "content.xml"))
        if "META-INF/manifest.xml" in names:
            _parse_xml_safely(_read_zip_entry_bounded(zf, "META-INF/manifest.xml"))


def _validate_ole2_office(data: bytes, expected_content_type: str) -> None:
    if len(data) < 512 or not data.startswith(_OLE2_MAGIC):
        raise DocumentValidationError("File signature does not match Microsoft Office compound binary format")

    minor_ver, major_ver, byte_order, sector_shift = struct.unpack_from("<HHHH", data, 24)
    _ = minor_ver
    if byte_order != 0xFFFE or major_ver not in (3, 4) or sector_shift not in (9, 12):
        raise DocumentValidationError("Corrupted or invalid Microsoft Office compound file header")
    sector_size = 1 << sector_shift
    if len(data) < sector_size * 2:
        raise DocumentValidationError("Truncated Microsoft Office compound binary document")

    num_fat_sectors, first_dir_sector = struct.unpack_from("<II", data, 44)
    difat_entries = struct.unpack_from("<109I", data, 76)
    fat_sectors = [s for s in difat_entries[: max(1, min(num_fat_sectors, 109))] if s < 0xFFFFFFFA]
    if not fat_sectors:
        raise DocumentValidationError("Microsoft Office compound file has no valid FAT allocation table")

    fat: list[int] = []
    entries_per_sector = sector_size // 4
    for fat_sec in fat_sectors:
        sec_offset = (fat_sec + 1) * sector_size
        if sec_offset + sector_size > len(data):
            raise DocumentValidationError("Microsoft Office FAT sector points past end of file")
        fat.extend(struct.unpack_from(f"<{entries_per_sector}I", data, sec_offset))

    stream_names: set[str] = set()
    has_root = False
    visited: set[int] = set()
    dir_sec = first_dir_sector
    while dir_sec < 0xFFFFFFFA and len(visited) < 256:
        if dir_sec in visited:
            raise DocumentValidationError("Corrupted directory loop in Microsoft Office compound file")
        visited.add(dir_sec)
        sec_offset = (dir_sec + 1) * sector_size
        if sec_offset + sector_size > len(data):
            raise DocumentValidationError("Microsoft Office directory sector points past end of file")

        for entry_offset in range(sec_offset, sec_offset + sector_size, 128):
            name_len = struct.unpack_from("<H", data, entry_offset + 64)[0]
            obj_type = data[entry_offset + 66]
            if obj_type not in (0, 1, 2, 5):
                raise DocumentValidationError("Invalid directory entry in Microsoft Office compound file")
            if obj_type != 0 and 2 <= name_len <= 64 and name_len % 2 == 0:
                entry_name = data[entry_offset : entry_offset + name_len - 2].decode("utf-16-le", errors="ignore")
                if obj_type == 5 and entry_name == "Root Entry":
                    has_root = True
                elif obj_type == 2:
                    stream_names.add(entry_name)

        if dir_sec >= len(fat):
            break
        dir_sec = fat[dir_sec]

    if not has_root:
        raise DocumentValidationError("Microsoft Office compound file is missing Root Entry")
    required_streams = _LEGACY_OFFICE_STREAMS[expected_content_type]
    if not any(req in stream_names for req in required_streams):
        raise DocumentValidationError(
            "Microsoft Office compound stream structure does not match the declared file extension"
        )


def _decode_safe_text(data: bytes, *, allow_rtf: bool = False) -> str:
    if b"\x00" in data:
        raise DocumentValidationError("Binary null bytes are not permitted in text documents")
    stripped_start = data.lstrip()
    for prefix in _DANGEROUS_BINARY_PREFIXES:
        if data.startswith(prefix) or stripped_start.startswith(prefix):
            raise DocumentValidationError("File content signature does not match a plain text document")
    if data.startswith(b"RIFF") and len(data) >= 12 and data[8:12] == b"WEBP":
        raise DocumentValidationError("Image content cannot be uploaded as a text document")

    if allow_rtf:
        if not stripped_start.startswith(b"{\\rtf"):
            raise DocumentValidationError("File does not start with a valid RTF header")

    try:
        text_val = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        try:
            text_val = data.decode("cp1252")
        except UnicodeDecodeError as exc:
            raise DocumentValidationError("Text document contains undecodable binary content") from exc

    if _DISALLOWED_TEXT_CTRL_RE.search(text_val):
        raise DocumentValidationError("Text document contains disallowed control bytes")

    if allow_rtf:
        depth = 0
        max_depth = 0
        i = 0
        n = len(text_val)
        while i < n:
            ch = text_val[i]
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "{":
                depth += 1
                if depth > max_depth:
                    max_depth = depth
            elif ch == "}":
                depth -= 1
                if depth < 0:
                    raise DocumentValidationError("Malformed RTF brace nesting")
            i += 1
        if depth != 0 or max_depth == 0:
            raise DocumentValidationError("Corrupted or unclosed RTF document structure")
    return text_val


def _validate_csv_text(text_val: str) -> None:
    try:
        rows = list(csv.reader(io.StringIO(text_val)))
    except csv.Error as exc:
        raise DocumentValidationError(f"Malformed CSV syntax: {exc}") from exc
    if not rows:
        raise DocumentValidationError("CSV document is empty")


def _validate_by_expected_type(data: bytes, content_type: str) -> str:
    if content_type == "application/pdf":
        if not data.startswith(b"%PDF-"):
            raise DocumentValidationError("File signature does not match PDF format")
        return content_type
    if content_type == "image/png":
        if not data.startswith(b"\x89PNG\r\n\x1a\n"):
            raise DocumentValidationError("File signature does not match PNG format")
        return content_type
    if content_type == "image/jpeg":
        if not data.startswith(b"\xff\xd8\xff"):
            raise DocumentValidationError("File signature does not match JPEG format")
        return content_type
    if content_type == "image/webp":
        if not (data.startswith(b"RIFF") and len(data) >= 12 and data[8:12] == b"WEBP"):
            raise DocumentValidationError("File signature does not match WebP format")
        return content_type
    if content_type in _LEGACY_OFFICE_LABELS:
        _validate_ole2_office(data, content_type)
        return content_type
    if content_type in _OOXML_MARKERS:
        _validate_ooxml(data, content_type)
        return content_type
    if content_type in _ODF_CONTENT_TYPES:
        _validate_odf(data, content_type)
        return content_type
    if content_type == "application/rtf":
        _decode_safe_text(data, allow_rtf=True)
        return content_type
    if content_type == "text/csv":
        _validate_csv_text(_decode_safe_text(data))
        return content_type
    if content_type in ("text/plain", "text/markdown"):
        _decode_safe_text(data)
        return content_type

    raise DocumentValidationError(
        f"Unsupported or unrecognized file signature. Allowed types: {', '.join(ALLOWED_UPLOAD_CONTENT_TYPES)}"
    )


def detect_content_type(data: bytes, filename: str | None = None) -> str:
    """Detect and validate file type using extension allowlist and raw file signatures/structure."""
    if filename is not None:
        ext = PurePosixPath(sanitize_filename(filename)).suffix.lower()
        if not ext or ext not in EXTENSION_CONTENT_TYPES:
            allowed_exts = ", ".join(sorted(EXTENSION_CONTENT_TYPES.keys()))
            raise DocumentValidationError(f"Unsupported file extension. Allowed extensions: {allowed_exts}")
        expected_type = EXTENSION_CONTENT_TYPES[ext]
        return _validate_by_expected_type(data, expected_type)

    if data.startswith(b"%PDF-"):
        return "application/pdf"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data.startswith(b"RIFF") and len(data) >= 12 and data[8:12] == b"WEBP":
        return "image/webp"
    raise DocumentValidationError(
        f"Unsupported or unrecognized file signature. Allowed types: {', '.join(ALLOWED_UPLOAD_CONTENT_TYPES)}"
    )


def compute_sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _parse_xml_safely(xml_bytes: bytes) -> ET.Element:
    if _DISALLOWED_XML_DECL_RE.search(xml_bytes):
        raise DocumentValidationError("Unsafe XML declaration detected")
    try:
        return ET.fromstring(xml_bytes)
    except ET.ParseError as exc:
        raise DocumentValidationError(f"Invalid XML content in document archive: {exc}") from exc


def _extract_ooxml_text_lines(data: bytes, content_type: str) -> list[str]:
    lines: list[str] = []
    with _open_verified_zip(data) as zf:
        names = sorted(zf.namelist())
        if content_type == "application/vnd.openxmlformats-officedocument.wordprocessingml.document":
            targets = [n for n in names if n == "word/document.xml"]
        elif content_type == "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":
            targets = [n for n in names if n == "xl/sharedStrings.xml" or re.fullmatch(r"xl/worksheets/sheet\d+\.xml", n)]
        else:
            targets = sorted(
                [n for n in names if re.fullmatch(r"ppt/slides/slide\d+\.xml", n)],
                key=lambda s: int(re.search(r"\d+", s).group(0)),  # type: ignore[union-attr]
            )
        for idx, name in enumerate(targets[:25], start=1):
            root = _parse_xml_safely(_read_zip_entry_bounded(zf, name))
            texts = [t.strip() for t in root.itertext() if t and t.strip()]
            if texts:
                if name.startswith("ppt/slides/"):
                    lines.append(f"--- Slide {idx} ---")
                elif name.startswith("xl/worksheets/"):
                    lines.append(f"--- Sheet {idx} ---")
                lines.append(" ".join(texts))
    return lines or ["(Document verified; no extractable text body found.)"]


def _extract_odf_text_lines(data: bytes) -> list[str]:
    with _open_verified_zip(data) as zf:
        root = _parse_xml_safely(_read_zip_entry_bounded(zf, "content.xml"))
    texts = [t.strip() for t in root.itertext() if t and t.strip()]
    return texts or ["(OpenDocument verified; no extractable text body found.)"]


def _extract_rtf_lines(data: bytes) -> list[str]:
    raw_text = _decode_safe_text(data, allow_rtf=True)
    plain = _RTF_CONTROL_RE.sub(" ", raw_text)
    cleaned = [line.strip() for line in plain.splitlines() if line.strip()]
    return cleaned or ["(RTF document verified; no plain-text lines extracted.)"]


def _render_lines_to_pages(
    lines: list[str],
    *,
    header: str,
    max_pages: int,
    max_pixels: int,
) -> list[RenderedPage]:
    width, height = 1000, 1280
    if width * height > max_pixels:
        scale = math.sqrt(max_pixels / float(width * height))
        width = max(320, int(width * scale))
        height = max(400, int(height * scale))

    font = ImageFont.load_default()
    wrap_cols = max(45, (width - 80) // 7)
    wrapped: list[str] = []
    for raw_line in lines:
        expanded = raw_line.replace("\t", "    ")
        if not expanded.strip():
            wrapped.append("")
            continue
        wrapped.extend(textwrap.wrap(expanded, width=wrap_cols, break_long_words=True) or [""])

    if not wrapped:
        wrapped = ["(Empty content)"]

    line_height = 18
    lines_per_page = max(12, (height - 110) // line_height)
    chunks = [wrapped[i : i + lines_per_page] for i in range(0, len(wrapped), lines_per_page)][:max_pages]

    rendered: list[RenderedPage] = []
    for page_idx, chunk in enumerate(chunks, start=1):
        img = Image.new("RGB", (width, height), (248, 250, 252))
        draw = ImageDraw.Draw(img)
        draw.rectangle([(0, 0), (width, 52)], fill=(18, 22, 28))
        draw.text((28, 18), f"TrustVault Safe Preview — {header} (Page {page_idx}/{len(chunks)})", fill=(226, 232, 240), font=font)
        y = 74
        for text_line in chunk:
            draw.text((32, y), text_line, fill=(15, 23, 42), font=font)
            y += line_height
        buf = io.BytesIO()
        img.save(buf, format="PNG", optimize=True)
        rendered.append(RenderedPage(page_number=page_idx, png_bytes=buf.getvalue(), width=width, height=height))
    return rendered


def render_document_previews(
    data: bytes,
    content_type: str,
    *,
    max_pages: int,
    max_pixels: int,
) -> list[RenderedPage]:
    """Decode and render uploaded documents into clean PNG preview pages within pixel/page budgets."""
    if content_type in _IMAGE_EXPECTED_FORMATS:
        return [_render_image_preview(data, max_pixels=max_pixels, expected_format=_IMAGE_EXPECTED_FORMATS[content_type])]
    if content_type == "application/pdf":
        return _render_pdf_previews(data, max_pages=max_pages, max_pixels=max_pixels)
    if content_type in ("text/plain", "text/markdown"):
        text_val = _decode_safe_text(data)
        return _render_lines_to_pages(
            text_val.splitlines(), header=content_type, max_pages=max_pages, max_pixels=max_pixels
        )
    if content_type == "text/csv":
        text_val = _decode_safe_text(data)
        _validate_csv_text(text_val)
        csv_lines = [" | ".join(row) for row in csv.reader(io.StringIO(text_val))]
        return _render_lines_to_pages(
            csv_lines, header="CSV Spreadsheet", max_pages=max_pages, max_pixels=max_pixels
        )
    if content_type == "application/rtf":
        return _render_lines_to_pages(
            _extract_rtf_lines(data), header="RTF Document", max_pages=max_pages, max_pixels=max_pixels
        )
    if content_type in _OOXML_MARKERS:
        _validate_ooxml(data, content_type)
        return _render_lines_to_pages(
            _extract_ooxml_text_lines(data, content_type),
            header="Office Open XML Preview",
            max_pages=max_pages,
            max_pixels=max_pixels,
        )
    if content_type in _ODF_CONTENT_TYPES:
        _validate_odf(data, content_type)
        return _render_lines_to_pages(
            _extract_odf_text_lines(data),
            header="OpenDocument Preview",
            max_pages=max_pages,
            max_pixels=max_pixels,
        )
    if content_type in _LEGACY_OFFICE_LABELS:
        _validate_ole2_office(data, content_type)
        info_lines = [
            _LEGACY_OFFICE_LABELS[content_type],
            "",
            f"Size: {len(data)} bytes",
            f"SHA-256: {compute_sha256_hex(data)}",
            "",
            "Inline pixel rendering is unavailable for legacy binary Office formats (.doc/.xls/.ppt).",
            "OLE2 file signature passed validation; use Download Original when DOWNLOAD access is granted.",
        ]
        return _render_lines_to_pages(
            info_lines, header="Legacy Office Summary", max_pages=1, max_pixels=max_pixels
        )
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
    """Render untrusted document bytes in an isolated subprocess with resource & timeout limits."""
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


def _render_image_preview(
    data: bytes,
    *,
    max_pixels: int,
    expected_format: str | None = None,
) -> RenderedPage:
    try:
        # Inspect header dimensions BEFORE decoding/allocating pixel buffers (no global state mutation).
        with Image.open(io.BytesIO(data)) as header_img:
            if expected_format and header_img.format != expected_format:
                raise DocumentValidationError("Image format does not match the declared file extension")
            hw, hh = header_img.size
            if hw <= 0 or hh <= 0 or (hw * hh) > max_pixels:
                raise DocumentValidationError("Image dimensions exceed safety limits")
        with Image.open(io.BytesIO(data)) as verify_img:
            if expected_format and verify_img.format != expected_format:
                raise DocumentValidationError("Image format does not match the declared file extension")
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
