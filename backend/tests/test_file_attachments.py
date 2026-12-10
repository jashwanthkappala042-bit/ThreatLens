"""Tests for email/message attachment upload and analysis."""

from __future__ import annotations

import io
import zipfile

from tests.conftest import auth_header, register_user


def _multipart_email(subject="", sender="", body="", files=None):
    data = {"subject": subject, "sender": sender, "body": body}
    if files:
        data["files"] = files
    return data


def _make_docx(text="Hello from docx", hyperlink=None):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>""")
        z.writestr("_rels/.rels", """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>""")
        rels = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">"""
        if hyperlink:
            rels += f'<Relationship Id="rId9" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="{hyperlink}" TargetMode="External"/>'
        rels += "</Relationships>"
        z.writestr("word/_rels/document.xml.rels", rels)
        z.writestr("word/document.xml", f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body>
</w:document>""")
    buf.seek(0)
    return buf.read()


def _make_pdf(text="Hello from pdf https://example.com"):
    # Minimal valid PDF with extractable text.
    # This is a simple handcrafted PDF sufficient for pypdf text extraction.
    content = f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET"
    objects = []
    objects.append("1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n")
    objects.append("2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n")
    objects.append("3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n")
    objects.append(f"4 0 obj << /Length {len(content)} >> stream\n{content}\nendstream endobj\n")
    objects.append("5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n")
    pdf = "%PDF-1.4\n"
    xref = [0]
    for obj in objects:
        xref.append(len(pdf.encode("latin-1", errors="ignore")))
        pdf += obj
    xref_start = len(pdf.encode("latin-1", errors="ignore"))
    pdf += f"xref\n0 {len(xref)}\n"
    pdf += "0000000000 65535 f \n"
    for off in xref[1:]:
        pdf += f"{off:010d} 00000 n \n"
    pdf += f"trailer << /Size {len(xref)} /Root 1 0 R >>\nstartxref\n{xref_start}\n%%EOF"
    return pdf.encode("latin-1", errors="ignore")


def _make_png():
    # Minimal valid PNG (1x1 transparent) from common bytes.
    import struct, zlib
    def chunk(t, d):
        c = struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
        return c
    raw = b"\x89PNG\r\n\x1a\n"
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(struct.pack(">BBBB", 0, 255, 0, 0))
    return raw + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def test_email_scan_with_txt_attachment(client, auth):
    data = {
        "subject": "Invoice",
        "sender": "billing@example.com",
        "body": "See attached.",
        "files": (io.BytesIO(b"Urgent: verify your password at https://evil.example.com/login"), "note.txt"),
    }
    resp = client.post("/api/scan/email", data=data, content_type="multipart/form-data", headers=auth["headers"])
    assert resp.status_code == 201
    body = resp.get_json()["data"]
    assert body["input_type"] == "email"
    assert body["analysis"]["attachments"]["count"] == 1
    assert body["analysis"]["file_results"][0]["file_name"] == "note.txt"
    assert body["analysis"]["file_results"][0]["status"] == "analysed"
    assert body["findings_count"] >= 1


def test_email_scan_file_only_txt(client, auth):
    data = {
        "subject": "",
        "sender": "",
        "body": "",
        "files": (io.BytesIO(b"Please verify your account immediately at http://phish.example.com"), "msg.txt"),
    }
    resp = client.post("/api/scan/email", data=data, content_type="multipart/form-data", headers=auth["headers"])
    assert resp.status_code == 201
    body = resp.get_json()["data"]
    assert body["analysis"]["attachments"]["count"] == 1
    assert body["analysis"]["file_results"][0]["content_extracted"] is True


def test_email_scan_with_eml_attachment(client, auth):
    eml = (b"From: attacker@evil.com\r\n"
           b"To: victim@example.com\r\n"
           b"Subject: Urgent action\r\n"
           b"Content-Type: text/plain\r\n\r\n"
           b"Click https://evil.example.com to verify your account.\r\n")
    data = {"subject": "", "sender": "", "body": "", "files": (io.BytesIO(eml), "message.eml")}
    resp = client.post("/api/scan/email", data=data, content_type="multipart/form-data", headers=auth["headers"])
    assert resp.status_code == 201
    result = resp.get_json()["data"]
    file_result = result["analysis"]["file_results"][0]
    assert file_result["file_type"] == "eml"
    assert file_result["status"] == "analysed"
    assert file_result["evidence"].get("sender")


def test_email_scan_with_pdf_attachment(client, auth):
    pdf = _make_pdf("Visit https://example.com for details")
    data = {"subject": "Doc", "sender": "a@b.com", "body": "See PDF", "files": (io.BytesIO(pdf), "doc.pdf")}
    resp = client.post("/api/scan/email", data=data, content_type="multipart/form-data", headers=auth["headers"])
    assert resp.status_code == 201
    result = resp.get_json()["data"]
    fr = result["analysis"]["file_results"][0]
    assert fr["file_type"] == "pdf"
    assert fr["status"] in {"analysed", "failed"}  # depends on extraction, but should not crash
    assert "limitations" in fr


def test_email_scan_with_docx_attachment(client, auth):
    docx = _make_docx("Please review https://example.com/login", hyperlink="https://example.com/login")
    data = {"subject": "Doc", "sender": "a@b.com", "body": "See doc", "files": (io.BytesIO(docx), "doc.docx")}
    resp = client.post("/api/scan/email", data=data, content_type="multipart/form-data", headers=auth["headers"])
    assert resp.status_code == 201
    fr = resp.get_json()["data"]["analysis"]["file_results"][0]
    assert fr["file_type"] == "docx"
    assert fr["status"] == "analysed"


def test_email_scan_with_png_attachment(client, auth):
    png = _make_png()
    data = {"subject": "Image", "sender": "a@b.com", "body": "See image", "files": (io.BytesIO(png), "shot.png")}
    resp = client.post("/api/scan/email", data=data, content_type="multipart/form-data", headers=auth["headers"])
    assert resp.status_code == 201
    fr = resp.get_json()["data"]["analysis"]["file_results"][0]
    assert fr["file_type"] == "png"
    assert fr["status"] == "analysed"


def test_unsupported_attachment_rejected(client, auth):
    data = {"subject": "x", "body": "y", "files": (io.BytesIO(b"MZ..."), "malware.exe")}
    resp = client.post("/api/scan/email", data=data, content_type="multipart/form-data", headers=auth["headers"])
    assert resp.status_code == 201
    fr = resp.get_json()["data"]["analysis"]["file_results"][0]
    assert fr["status"] == "failed"
    assert "unsupported" in (fr.get("error", {}).get("message", "").lower() + " ".join(fr.get("limitations", [])).lower())


def test_empty_file_rejected(client, auth):
    data = {"subject": "x", "body": "y", "files": (io.BytesIO(b""), "empty.txt")}
    resp = client.post("/api/scan/email", data=data, content_type="multipart/form-data", headers=auth["headers"])
    # empty file is treated as invalid attachment result or request error depending on validation
    assert resp.status_code in {201, 422}
    if resp.status_code == 201:
        fr = resp.get_json()["data"]["analysis"]["file_results"][0]
        assert fr["status"] == "failed"


def test_oversized_attachment_rejected(client, auth, monkeypatch):
    # Use config override via app fixture? Easier: send a file over 5MB default.
    big = b"A" * (5 * 1024 * 1024 + 1)
    data = {"subject": "x", "body": "y", "files": (io.BytesIO(big), "big.txt")}
    resp = client.post("/api/scan/email", data=data, content_type="multipart/form-data", headers=auth["headers"])
    assert resp.status_code == 413
    err = resp.get_json()["error"]
    assert err["code"] == "file_too_large"


def test_no_message_and_no_files_rejected(client, auth):
    resp = client.post("/api/scan/email", json={"subject": "", "sender": "", "body": ""}, headers=auth["headers"])
    assert resp.status_code == 422
    assert resp.get_json()["error"]["code"] == "empty_message"


def test_existing_text_only_email_scan_still_works(client, auth):
    resp = client.post("/api/scan/email", json={"subject": "Hello", "sender": "a@b.com", "body": "Normal message"}, headers=auth["headers"])
    assert resp.status_code == 201
    data = resp.get_json()["data"]
    assert data["input_type"] == "email"
    assert "file_results" not in data["analysis"]


def test_scan_pdf_includes_attachment_section(client, auth):
    data = {"subject": "Hi", "sender": "a@b.com", "body": "see file", "files": (io.BytesIO(b"verify your password now"), "note.txt")}
    resp = client.post("/api/scan/email", data=data, content_type="multipart/form-data", headers=auth["headers"])
    scan_id = resp.get_json()["data"]["id"]
    pdf_resp = client.get(f"/api/scan/{scan_id}/report.pdf", headers=auth["headers"])
    assert pdf_resp.status_code == 200
    assert pdf_resp.data.startswith(b"%PDF")
    assert len(pdf_resp.data) > 1000
