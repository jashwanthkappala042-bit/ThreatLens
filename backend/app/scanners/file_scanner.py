"""Safe extraction and analysis for uploaded email/message attachments.

This module never executes uploaded content. It extracts bounded text and
metadata for the existing ThreatLens analysis pipelines.
"""

from __future__ import annotations

import email
import io
import mimetypes
import os
import re
import tempfile
import zipfile
from email import policy
from email.message import Message
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

from flask import current_app
from werkzeug.utils import secure_filename

from ..detection.email_heuristics import analyze_email_text
from ..detection.findings import finding
from ..utils.text import clamp, clean_excerpt, extract_urls, normalize_whitespace
from .image_scanner import InvalidImage, analyze_image
from .url_enrichment import analyze_extracted_urls

ALLOWED_ATTACHMENT_EXTENSIONS = {".eml", ".txt", ".pdf", ".docx", ".png", ".jpg", ".jpeg"}
ALLOWED_ATTACHMENT_MIME_TYPES = {
    ".eml": {"message/rfc822", "application/octet-stream", "text/plain"},
    ".txt": {"text/plain", "application/octet-stream"},
    ".pdf": {"application/pdf", "application/octet-stream"},
    ".docx": {
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/zip",
        "application/octet-stream",
    },
    ".png": {"image/png", "application/octet-stream"},
    ".jpg": {"image/jpeg", "application/octet-stream"},
    ".jpeg": {"image/jpeg", "application/octet-stream"},
}

_SIGNATURES = {
    ".pdf": [b"%PDF-"],
    ".png": [b"\x89PNG\r\n\x1a\n"],
    ".jpg": [b"\xff\xd8\xff"],
    ".jpeg": [b"\xff\xd8\xff"],
    ".zip": [b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"],
}


class InvalidAttachment(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class _HTMLTextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self._parts: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag: str, attrs):  # type: ignore[override]
        if tag.lower() in {"script", "style", "noscript"}:
            self._skip += 1
        if tag.lower() in {"br", "p", "div", "li", "tr", "td", "th"}:
            self._parts.append("\n")

    def handle_endtag(self, tag: str):  # type: ignore[override]
        if tag.lower() in {"script", "style", "noscript"} and self._skip:
            self._skip -= 1
        if tag.lower() in {"p", "div", "li", "tr"}:
            self._parts.append("\n")

    def handle_data(self, data: str):  # type: ignore[override]
        if not self._skip and data:
            self._parts.append(data)

    def get_text(self) -> str:
        text = "".join(self._parts)
        text = re.sub(r"\n{3,}", "\n\n", text)
        return normalize_whitespace(text.replace("\r", " ")).strip()


def _sniff_mime(data: bytes, ext: str) -> str | None:
    if data.startswith(_SIGNATURES[".pdf"][0]):
        return "application/pdf"
    if data.startswith(_SIGNATURES[".png"][0]):
        return "image/png"
    if any(data.startswith(sig) for sig in _SIGNATURES[".jpg"]):
        return "image/jpeg"
    if any(data.startswith(sig) for sig in _SIGNATURES[".zip"]):
        return "application/zip"
    # Text-like files: reject obvious binary NUL bytes.
    if ext in {".txt", ".eml"}:
        sample = data[:4096]
        if b"\x00" in sample:
            return "application/octet-stream"
        return "text/plain"
    return None


def _safe_decode_text(data: bytes, limit: int) -> str:
    if not data:
        return ""
    # Bound the bytes we attempt to decode.
    chunk = data[: max(limit * 4, 65_536)]
    for encoding in ("utf-8", "utf-16", "cp1252", "latin-1"):
        try:
            return chunk.decode(encoding, errors="replace")[:limit]
        except Exception:
            continue
    return chunk.decode("latin-1", errors="replace")[:limit]


def _html_to_text(value: str, limit: int) -> str:
    parser = _HTMLTextExtractor()
    try:
        parser.feed(value[:limit * 4])
        parser.close()
        text = parser.get_text()
    except Exception:
        text = re.sub(r"<[^>]+>", " ", value)
        text = normalize_whitespace(text)
    return text[:limit]


def _file_base_result(filename: str, ext: str, size: int) -> dict[str, Any]:
    return {
        "file_name": filename,
        "file_type": ext.lstrip(".").lower(),
        "file_size": size,
        "status": "selected",
        "analysis_status": "pending",
        "content_extracted": False,
        "extracted_text_preview": "",
        "extracted_urls": [],
        "findings": [],
        "stages": [],
        "limitations": [],
        "evidence": {},
    }


def validate_attachment(filename: str, declared_type: str, data: bytes) -> dict[str, Any]:
    max_bytes = int(current_app.config.get("MAX_ATTACHMENT_BYTES", 5 * 1024 * 1024))
    safe_name = secure_filename(filename or "") or "attachment"
    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_ATTACHMENT_EXTENSIONS:
        raise InvalidAttachment(
            "unsupported_file_type",
            f"{safe_name}: unsupported file type. Allowed: .eml, .txt, .pdf, .docx, .png, .jpg, .jpeg.",
        )
    if not data:
        raise InvalidAttachment("empty_file", f"{safe_name}: the file is empty.")
    if len(data) > max_bytes:
        raise InvalidAttachment(
            "file_too_large",
            f"{safe_name}: file exceeds the {max_bytes // (1024 * 1024)} MB per-file limit.",
        )

    sniffed = _sniff_mime(data, ext)
    declared = (declared_type or "").split(";")[0].strip().lower()
    allowed_mimes = ALLOWED_ATTACHMENT_MIME_TYPES.get(ext, set())
    if declared and declared not in allowed_mimes:
        # We do not trust browser MIME types; reject obvious mismatches.
        # Allow octet-stream because browsers are inconsistent.
        if declared != "application/octet-stream":
            raise InvalidAttachment(
                "mime_mismatch",
                f"{safe_name}: declared file type does not match the allowed type for {ext}.",
            )

    # Content signatures for formats where we can be strict.
    if ext == ".pdf" and not data.startswith(b"%PDF-"):
        raise InvalidAttachment("invalid_pdf", f"{safe_name}: file does not appear to be a valid PDF.")
    if ext == ".png" and not data.startswith(_SIGNATURES[".png"][0]):
        raise InvalidAttachment("invalid_image", f"{safe_name}: file does not appear to be a valid PNG image.")
    if ext in {".jpg", ".jpeg"} and not any(data.startswith(sig) for sig in _SIGNATURES[".jpg"]):
        raise InvalidAttachment("invalid_image", f"{safe_name}: file does not appear to be a valid JPEG image.")
    if ext == ".docx":
        if not any(data.startswith(sig) for sig in _SIGNATURES[".zip"]):
            raise InvalidAttachment("invalid_docx", f"{safe_name}: file does not appear to be a valid DOCX document.")
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                names = set(archive.namelist())
                if "[Content_Types].xml" not in names or "word/document.xml" not in names:
                    raise InvalidAttachment("invalid_docx", f"{safe_name}: DOCX structure is missing required parts.")
                # Basic decompression-bomb guard.
                total_uncompressed = sum(info.file_size for info in archive.infolist())
                total_compressed = sum(max(info.compress_size, 1) for info in archive.infolist())
                ratio = total_uncompressed / max(total_compressed, 1)
                if total_uncompressed > 25 * 1024 * 1024 or ratio > 100:
                    raise InvalidAttachment(
                        "docx_too_large",
                        f"{safe_name}: DOCX contents exceed safe extraction limits.",
                    )
        except InvalidAttachment:
            raise
        except (zipfile.BadZipFile, OSError, RuntimeError):
            raise InvalidAttachment("invalid_docx", f"{safe_name}: DOCX file is corrupted or unreadable.")

    if ext in {".txt", ".eml"} and sniffed == "application/octet-stream":
        raise InvalidAttachment("invalid_text_file", f"{safe_name}: file appears to be binary, not text.")

    return {"filename": safe_name, "extension": ext, "declared_type": declared, "size": len(data)}

def _analyze_text_content(
    *,
    filename: str,
    ext: str,
    size: int,
    subject: str,
    sender: str,
    body: str,
    source_label: str,
    extra_stages: list[dict[str, Any]] | None = None,
    extra_limitations: list[str] | None = None,
    evidence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    config = current_app.config
    result = _file_base_result(filename, ext, size)
    result["status"] = "analysed"
    result["analysis_status"] = "completed"
    result["evidence"] = evidence or {}
    if extra_stages:
        result["stages"].extend(extra_stages)

    text_analysis = analyze_email_text(subject, sender, body)
    result["findings"].extend(text_analysis["signals"])
    result["stages"].extend(text_analysis["stages"])
    result["limitations"].extend(text_analysis["limitations"])
    if extra_limitations:
        result["limitations"].extend(extra_limitations)

    extracted_urls = list(text_analysis.get("extracted_urls") or [])
    result["extracted_urls"] = extracted_urls
    result["extracted_text_preview"] = clean_excerpt(body, 500)
    result["content_extracted"] = bool((subject or "").strip() or (sender or "").strip() or (body or "").strip())

    # Reuse the existing ML pipeline by running through email_scanner logic lightly.
    # We import lazily to avoid circular imports.
    from .email_scanner import analyze_email

    ml_analysis = analyze_email(subject, sender, body)
    # Keep only ML-specific findings/stages/limitations to avoid duplicating
    # heuristic and URL-enrichment findings already present from text_analysis.
    ml_findings = [
        item for item in (ml_analysis.get("signals") or [])
        if str(item.get("indicator_id", "")).startswith("ml_")
    ]
    for item in ml_findings:
        item = dict(item)
        item["evidence"] = {**(item.get("evidence") or {}), "file_name": filename, "source_context": source_label}
        result["findings"].append(item)
    result["stages"].extend(
        stage for stage in (ml_analysis.get("stages") or [])
        if "ML" in str(stage.get("name", ""))
    )
    result["limitations"].extend(
        lim for lim in (ml_analysis.get("limitations") or [])
        if "ML" in lim or "classifier" in lim.lower() or "model" in lim.lower()
    )
    result["ml"] = ml_analysis.get("ml") or {"available": False}

    # Enrich extracted URLs once per file.
    enrichment = analyze_extracted_urls(
        extracted_urls,
        limit=int(config.get("MAX_EXTRACTED_URLS_EMAIL", 3)),
        source_label=f"{source_label} ({filename})",
    )
    result["findings"].extend(enrichment["findings"])
    result["stages"].append(enrichment["stage"])
    result["limitations"].extend(enrichment["limitations"])
    result["url_results"] = enrichment.get("results") or []

    # Tag all findings with file context for UI/reporting.
    tagged: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()
    for item in result["findings"]:
        tagged_item = dict(item)
        evidence_payload = dict(tagged_item.get("evidence") or {})
        evidence_payload.setdefault("file_name", filename)
        evidence_payload.setdefault("file_type", ext.lstrip(".").lower())
        tagged_item["evidence"] = evidence_payload
        # Deduplicate identical indicator+title within the same file.
        dedupe_key = (str(tagged_item.get("indicator_id", "")), str(tagged_item.get("title", "")))
        if dedupe_key in seen_keys and dedupe_key != ("", ""):
            continue
        if dedupe_key != ("", ""):
            seen_keys.add(dedupe_key)
        tagged.append(tagged_item)
    result["findings"] = tagged
    result["limitations"] = list(dict.fromkeys([str(x) for x in result["limitations"] if x]))
    result["evidence"].update(
        {
            "subject": subject[:300],
            "sender": sender[:300],
            "text_length": len(body or ""),
            "url_count": len(extracted_urls),
        }
    )
    return result


def _analyze_eml(filename: str, data: bytes) -> dict[str, Any]:
    size = len(data)
    ext = ".eml"
    stages = [{
        "name": "EML parsing",
        "status": "completed",
        "detail": "Parsed RFC 822 message headers and body without executing attachments.",
    }]
    limitations: list[str] = [
        "Email attachments inside the .eml file are not executed or opened; only metadata is recorded.",
        "Header authentication results (SPF/DKIM/DMARC) are not validated from a live mail gateway.",
    ]
    evidence: dict[str, Any] = {"attachments": []}
    try:
        msg: Message = email.message_from_bytes(data, policy=policy.default)
    except Exception:
        return {
            **_file_base_result(filename, ext, size),
            "status": "failed",
            "analysis_status": "failed",
            "content_extracted": False,
            "stages": [{"name": "EML parsing", "status": "failed", "detail": "The .eml file could not be parsed."}],
            "limitations": ["The .eml file is malformed or could not be safely parsed."],
            "findings": [finding(
                "attachment_parse_error",
                "Attachment could not be parsed",
                f"The file '{filename}' could not be parsed safely, so its contents were not analysed.",
                "low",
                "attachment",
                "heuristic",
                evidence={"file_name": filename, "file_type": "eml"},
            )],
        }

    subject = str(msg.get("subject", "") or "")[:300]
    sender = str(msg.get("from", "") or "")[:300]
    reply_to = str(msg.get("reply-to", "") or "")[:300]
    to_header = str(msg.get("to", "") or "")[:300]
    received_headers = [str(v)[:500] for v in (msg.get_all("received") or [])[:5]]
    body_text = ""
    html_text = ""
    attachments: list[dict[str, Any]] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            content_disposition = (part.get_content_disposition() or "").lower()
            content_type = (part.get_content_type() or "").lower()
            part_filename = part.get_filename()
            if part_filename or content_disposition == "attachment":
                payload = part.get_payload(decode=True) or b""
                attachments.append({
                    "name": clamp(str(part_filename or "attachment"), 200),
                    "content_type": content_type[:120],
                    "size": len(payload),
                    "disposition": content_disposition or "attachment",
                })
                continue
            if content_type == "text/plain" and not body_text:
                try:
                    body_text = str(part.get_content())[: int(current_app.config.get("MAX_TEXT_CHARS", 20_000))]
                except Exception:
                    payload = part.get_payload(decode=True) or b""
                    body_text = _safe_decode_text(payload, int(current_app.config.get("MAX_TEXT_CHARS", 20_000)))
            elif content_type == "text/html" and not html_text:
                try:
                    html_raw = str(part.get_content())[:100_000]
                except Exception:
                    payload = part.get_payload(decode=True) or b""
                    html_raw = _safe_decode_text(payload, 100_000)
                html_text = _html_to_text(html_raw, int(current_app.config.get("MAX_TEXT_CHARS", 20_000)))
    else:
        content_type = (msg.get_content_type() or "").lower()
        try:
            raw = str(msg.get_content())
        except Exception:
            raw = _safe_decode_text(msg.get_payload(decode=True) or b"", 100_000)
        if content_type == "text/html":
            html_text = _html_to_text(raw, int(current_app.config.get("MAX_TEXT_CHARS", 20_000)))
        else:
            body_text = raw[: int(current_app.config.get("MAX_TEXT_CHARS", 20_000))]

    body = body_text.strip() or html_text.strip()
    if html_text and body_text:
        limitations.append("Both plain-text and HTML bodies were present; plain text was preferred for analysis.")
    elif html_text and not body_text:
        limitations.append("Only an HTML body was available; it was converted to plain text before analysis.")

    evidence.update({
        "subject": subject,
        "sender": sender,
        "reply_to": reply_to,
        "to": to_header,
        "received_header_count": len(received_headers),
        "attachments": attachments[:20],
        "has_html_body": bool(html_text),
        "has_plain_body": bool(body_text),
    })
    if reply_to and sender and reply_to.lower() not in sender.lower():
        stages.append({
            "name": "Header review",
            "status": "completed",
            "detail": "Reply-To differs from From; this was included in the extracted evidence.",
        })
    return _analyze_text_content(
        filename=filename,
        ext=ext,
        size=size,
        subject=subject,
        sender=sender,
        body=body[: int(current_app.config.get("MAX_TEXT_CHARS", 20_000))],
        source_label="email attachment (.eml)",
        extra_stages=stages,
        extra_limitations=limitations,
        evidence=evidence,
    )

def _analyze_txt(filename: str, data: bytes) -> dict[str, Any]:
    size = len(data)
    ext = ".txt"
    text = _safe_decode_text(data, int(current_app.config.get("MAX_TEXT_CHARS", 20_000)))
    if not text.strip():
        return {
            **_file_base_result(filename, ext, size),
            "status": "analysed",
            "analysis_status": "completed",
            "content_extracted": False,
            "stages": [{"name": "Text extraction", "status": "completed", "detail": "The text file was readable but contained no text."}],
            "limitations": ["The text file contained no extractable content."],
            "evidence": {"text_length": 0},
        }
    return _analyze_text_content(
        filename=filename,
        ext=ext,
        size=size,
        subject="",
        sender="",
        body=text,
        source_label="text attachment (.txt)",
        extra_stages=[{"name": "Text extraction", "status": "completed", "detail": f"Extracted {len(text)} characters of text."}],
        evidence={"text_length": len(text)},
    )


def _analyze_pdf(filename: str, data: bytes) -> dict[str, Any]:
    size = len(data)
    ext = ".pdf"
    max_pages = int(current_app.config.get("MAX_PDF_PAGES", 25))
    max_chars = int(current_app.config.get("MAX_PDF_TEXT_CHARS", 50_000))
    try:
        from pypdf import PdfReader  # type: ignore
    except Exception:
        return {
            **_file_base_result(filename, ext, size),
            "status": "failed",
            "analysis_status": "unavailable",
            "limitations": ["PDF extraction library (pypdf) is not installed; PDF text could not be analysed."],
            "stages": [{"name": "PDF extraction", "status": "unavailable", "detail": "pypdf is not installed."}],
            "findings": [finding(
                "attachment_analysis_unavailable",
                "PDF analysis unavailable",
                f"The file '{filename}' could not be analysed because the PDF extraction dependency is missing.",
                "info",
                "attachment",
                "heuristic",
                evidence={"file_name": filename, "file_type": "pdf"},
            )],
        }

    try:
        reader = PdfReader(io.BytesIO(data))
        if getattr(reader, "is_encrypted", False):
            try:
                decrypted = reader.decrypt("")
            except Exception:
                decrypted = 0
            if not decrypted:
                return {
                    **_file_base_result(filename, ext, size),
                    "status": "failed",
                    "analysis_status": "failed",
                    "limitations": ["The PDF is encrypted or password-protected; text could not be extracted."],
                    "stages": [{"name": "PDF extraction", "status": "failed", "detail": "Encrypted PDF cannot be read without a password."}],
                    "findings": [finding(
                        "attachment_encrypted",
                        "Encrypted PDF could not be analysed",
                        f"The file '{filename}' is encrypted. ThreatLens did not attempt to bypass encryption.",
                        "low",
                        "attachment",
                        "heuristic",
                        evidence={"file_name": filename, "file_type": "pdf"},
                    )],
                }
        pages = list(reader.pages[:max_pages])
        text_parts: list[str] = []
        for page in pages:
            try:
                text_parts.append((page.extract_text() or "")[:max_chars])
            except Exception:
                continue
            if sum(len(p) for p in text_parts) >= max_chars:
                break
        text = "\n".join(text_parts)[:max_chars]
        page_count = len(reader.pages)
    except Exception:
        return {
            **_file_base_result(filename, ext, size),
            "status": "failed",
            "analysis_status": "failed",
            "limitations": ["The PDF is corrupted or could not be safely parsed."],
            "stages": [{"name": "PDF extraction", "status": "failed", "detail": "PDF parsing failed."}],
            "findings": [finding(
                "attachment_parse_error",
                "PDF could not be parsed",
                f"The file '{filename}' could not be parsed safely, so its contents were not analysed.",
                "low",
                "attachment",
                "heuristic",
                evidence={"file_name": filename, "file_type": "pdf"},
            )],
        }

    limitations: list[str] = []
    if page_count > max_pages:
        limitations.append(f"Only the first {max_pages} of {page_count} PDF pages were analysed.")
    if not text.strip():
        limitations.append("No extractable text was found. The PDF may be scanned/image-only; OCR is not applied to PDF pages.")
        return {
            **_file_base_result(filename, ext, size),
            "status": "analysed",
            "analysis_status": "completed",
            "content_extracted": False,
            "extracted_text_preview": "",
            "extracted_urls": [],
            "stages": [{"name": "PDF extraction", "status": "completed", "detail": f"Parsed PDF ({min(page_count, max_pages)} page(s) inspected) but found no extractable text."}],
            "limitations": limitations,
            "evidence": {"page_count": page_count, "pages_analysed": min(page_count, max_pages), "text_length": 0},
        }

    return _analyze_text_content(
        filename=filename,
        ext=ext,
        size=size,
        subject="",
        sender="",
        body=text,
        source_label="PDF attachment",
        extra_stages=[{"name": "PDF extraction", "status": "completed", "detail": f"Extracted text from {min(page_count, max_pages)} of {page_count} page(s)."}],
        extra_limitations=limitations,
        evidence={"page_count": page_count, "pages_analysed": min(page_count, max_pages), "text_length": len(text)},
    )


def _analyze_docx(filename: str, data: bytes) -> dict[str, Any]:
    size = len(data)
    ext = ".docx"
    max_paragraphs = int(current_app.config.get("MAX_DOCX_PARAGRAPHS", 2_000))
    max_chars = int(current_app.config.get("MAX_DOCX_TEXT_CHARS", 50_000))
    try:
        from docx import Document  # type: ignore
    except Exception:
        return {
            **_file_base_result(filename, ext, size),
            "status": "failed",
            "analysis_status": "unavailable",
            "limitations": ["DOCX extraction library (python-docx) is not installed; document text could not be analysed."],
            "stages": [{"name": "DOCX extraction", "status": "unavailable", "detail": "python-docx is not installed."}],
            "findings": [finding(
                "attachment_analysis_unavailable",
                "DOCX analysis unavailable",
                f"The file '{filename}' could not be analysed because the DOCX extraction dependency is missing.",
                "info",
                "attachment",
                "heuristic",
                evidence={"file_name": filename, "file_type": "docx"},
            )],
        }

    try:
        document = Document(io.BytesIO(data))
        parts: list[str] = []
        # Paragraphs
        for para in document.paragraphs[:max_paragraphs]:
            text = (para.text or "").strip()
            if text:
                parts.append(text[:2000])
            if sum(len(p) for p in parts) >= max_chars:
                break
        # Tables
        table_cells = 0
        for table in getattr(document, "tables", [])[:50]:
            for row in table.rows[:200]:
                for cell in row.cells[:20]:
                    table_cells += 1
                    cell_text = normalize_whitespace(cell.text or "")[:500]
                    if cell_text and cell_text not in parts:
                        parts.append(cell_text)
                    if sum(len(p) for p in parts) >= max_chars or table_cells > 2000:
                        break
                if sum(len(p) for p in parts) >= max_chars or table_cells > 2000:
                    break
            if sum(len(p) for p in parts) >= max_chars or table_cells > 2000:
                break

        # Hyperlinks (best-effort; python-docx exposes relationships)
        hyperlinks: list[str] = []
        try:
            rels = getattr(document.part, "rels", {})
            for rel in rels.values():
                reltype = getattr(rel, "reltype", "")
                if reltype.endswith("/hyperlink"):
                    target = str(getattr(rel, "_target", "") or "")
                    if target.startswith(("http://", "https://")):
                        hyperlinks.append(target[:2048])
        except Exception:
            pass
        hyperlinks = list(dict.fromkeys(hyperlinks))[:50]
        text = "\n".join(parts)[:max_chars]
        if hyperlinks:
            text = (text + "\n" + "\n".join(hyperlinks))[:max_chars]
    except Exception:
        return {
            **_file_base_result(filename, ext, size),
            "status": "failed",
            "analysis_status": "failed",
            "limitations": ["The DOCX file is corrupted or could not be safely parsed."],
            "stages": [{"name": "DOCX extraction", "status": "failed", "detail": "DOCX parsing failed."}],
            "findings": [finding(
                "attachment_parse_error",
                "DOCX could not be parsed",
                f"The file '{filename}' could not be parsed safely, so its contents were not analysed.",
                "low",
                "attachment",
                "heuristic",
                evidence={"file_name": filename, "file_type": "docx"},
            )],
        }

    limitations: list[str] = ["Macros and embedded objects were not executed or inspected."]
    if not text.strip():
        limitations.append("No extractable text was found in the document.")
        return {
            **_file_base_result(filename, ext, size),
            "status": "analysed",
            "analysis_status": "completed",
            "content_extracted": False,
            "stages": [{"name": "DOCX extraction", "status": "completed", "detail": "DOCX parsed but no text was extracted."}],
            "limitations": limitations,
            "evidence": {"paragraph_count": len(parts), "hyperlink_count": len(hyperlinks)},
        }

    return _analyze_text_content(
        filename=filename,
        ext=ext,
        size=size,
        subject="",
        sender="",
        body=text,
        source_label="DOCX attachment",
        extra_stages=[{"name": "DOCX extraction", "status": "completed", "detail": f"Extracted text from {len(parts)} text block(s) and {len(hyperlinks)} hyperlink(s)."}],
        extra_limitations=limitations,
        evidence={"paragraph_count": len(parts), "hyperlink_count": len(hyperlinks), "text_length": len(text)},
    )

def _analyze_image_attachment(filename: str, declared_type: str, data: bytes) -> dict[str, Any]:
    size = len(data)
    ext = Path(filename).suffix.lower() or ".png"
    result = _file_base_result(filename, ext, size)
    try:
        analysis = analyze_image(data, filename, declared_type)
    except InvalidImage as exc:
        return {
            **result,
            "status": "failed",
            "analysis_status": "failed",
            "limitations": [exc.message],
            "stages": [{"name": "Image analysis", "status": "failed", "detail": exc.message}],
            "findings": [finding(
                "attachment_invalid_image",
                "Image attachment could not be analysed",
                f"The file '{filename}' could not be analysed: {exc.message}",
                "low",
                "attachment",
                "heuristic",
                evidence={"file_name": filename, "file_type": ext.lstrip('.'), "error_code": exc.code},
            )],
        }

    result["status"] = "analysed"
    result["analysis_status"] = "completed"
    result["content_extracted"] = bool(analysis.get("content_extracted"))
    result["extracted_text_preview"] = clean_excerpt(analysis.get("extracted_text") or "", 500)
    result["extracted_urls"] = list(analysis.get("extracted_urls") or [])
    result["stages"] = list(analysis.get("stages") or [])
    result["limitations"] = list(analysis.get("limitations") or [])
    result["url_results"] = list(analysis.get("url_results") or [])
    result["evidence"] = {
        "file_name": filename,
        "file_type": ext.lstrip("."),
        "image": analysis.get("file") or {},
        "qr_values": analysis.get("qr_values") or [],
        "ocr_text_length": len(analysis.get("ocr_text") or ""),
    }
    # Tag findings with file context.
    tagged = []
    for item in list(analysis.get("signals") or []):
        tagged_item = dict(item)
        ev = dict(tagged_item.get("evidence") or {})
        ev.setdefault("file_name", filename)
        ev.setdefault("file_type", ext.lstrip(".").lower())
        tagged_item["evidence"] = ev
        tagged.append(tagged_item)
    result["findings"] = tagged
    return result


def analyze_attachment(filename: str, declared_type: str, data: bytes) -> dict[str, Any]:
    meta = validate_attachment(filename, declared_type, data)
    safe_name = meta["filename"]
    ext = meta["extension"]
    try:
        if ext == ".eml":
            return _analyze_eml(safe_name, data)
        if ext == ".txt":
            return _analyze_txt(safe_name, data)
        if ext == ".pdf":
            return _analyze_pdf(safe_name, data)
        if ext == ".docx":
            return _analyze_docx(safe_name, data)
        if ext in {".png", ".jpg", ".jpeg"}:
            return _analyze_image_attachment(safe_name, declared_type, data)
    except InvalidAttachment:
        raise
    except Exception:
        return {
            **_file_base_result(safe_name, ext, len(data)),
            "status": "failed",
            "analysis_status": "failed",
            "limitations": ["An unexpected error occurred while analysing this file."],
            "stages": [{"name": "File analysis", "status": "failed", "detail": "Unexpected analysis error."}],
            "findings": [finding(
                "attachment_analysis_error",
                "Attachment analysis failed",
                f"The file '{safe_name}' could not be analysed due to an internal processing error.",
                "low",
                "attachment",
                "heuristic",
                evidence={"file_name": safe_name, "file_type": ext.lstrip(".")},
            )],
        }
    raise InvalidAttachment("unsupported_file_type", f"{safe_name}: unsupported file type.")


def analyze_attachments(files: list[tuple[str, str, bytes]]) -> dict[str, Any]:
    """Analyze a list of (filename, declared_mime, data) attachments.

    Returns an aggregate structure suitable for embedding in scan analysis.
    """
    max_files = int(current_app.config.get("MAX_ATTACHMENTS_PER_SCAN", 5))
    max_total = int(current_app.config.get("MAX_TOTAL_ATTACHMENT_BYTES", 10 * 1024 * 1024))
    if len(files) > max_files:
        raise InvalidAttachment("too_many_files", f"Upload at most {max_files} files per scan.")

    total = sum(len(data) for _, _, data in files)
    if total > max_total:
        raise InvalidAttachment(
            "total_size_too_large",
            f"Combined attachment size exceeds the {max_total // (1024 * 1024)} MB limit.",
        )

    # Reject duplicate names+size as a simple guard (not security-critical).
    seen: set[tuple[str, int]] = set()
    deduped: list[tuple[str, str, bytes]] = []
    for name, mime, data in files:
        key = ((secure_filename(name or "") or "attachment").lower(), len(data))
        if key in seen:
            continue
        seen.add(key)
        deduped.append((name, mime, data))

    results: list[dict[str, Any]] = []
    for name, mime, data in deduped:
        try:
            results.append(analyze_attachment(name, mime, data))
        except InvalidAttachment as exc:
            safe_name = secure_filename(name or "") or "attachment"
            ext = Path(safe_name).suffix.lower().lstrip(".") or "unknown"
            results.append({
                **_file_base_result(safe_name, f".{ext}", len(data)),
                "status": "failed",
                "analysis_status": "failed",
                "limitations": [exc.message],
                "stages": [{"name": "File validation", "status": "failed", "detail": exc.message}],
                "findings": [finding(
                    "attachment_invalid",
                    "Attachment was not analysed",
                    exc.message,
                    "info",
                    "attachment",
                    "heuristic",
                    evidence={"file_name": safe_name, "file_type": ext, "error_code": exc.code},
                )],
                "error": {"code": exc.code, "message": exc.message},
            })

    all_findings: list[dict[str, Any]] = []
    all_urls: list[str] = []
    all_limitations: list[str] = []
    for item in results:
        all_findings.extend(item.get("findings") or [])
        all_urls.extend(item.get("extracted_urls") or [])
        all_limitations.extend(item.get("limitations") or [])
    # Deduplicate URLs while preserving order.
    seen_urls: set[str] = set()
    deduped_urls: list[str] = []
    for url in all_urls:
        key = url.strip().lower()
        if not key or key in seen_urls:
            continue
        seen_urls.add(key)
        deduped_urls.append(url)

    return {
        "file_results": results,
        "attachments": {
            "count": len(results),
            "analysed_count": sum(1 for r in results if r.get("status") == "analysed"),
            "failed_count": sum(1 for r in results if r.get("status") == "failed"),
            "total_bytes": sum(int(r.get("file_size") or 0) for r in results),
            "names": [r.get("file_name") for r in results],
        },
        "findings": all_findings,
        "extracted_urls": deduped_urls[:20],
        "limitations": list(dict.fromkeys(all_limitations)),
    }
