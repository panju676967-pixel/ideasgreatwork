"""Unit tests for app/services/extraction.py (file-type checks and text extraction).

These tests need no Tesseract program: OCR is replaced with a stand-in where needed.
"""

import builtins
import sys
import types

import pytest
from fastapi import HTTPException

from app.services import extraction
from app.services.extraction import (
    OcrUnavailableError,
    detect_magic_type,
    extract_image_text,
    extract_text_from_file,
    validate_file_magic_bytes,
)

PDF_HEAD = b"%PDF-1.4\n"
PNG_HEAD = b"\x89PNG\r\n\x1a\n" + b"\x00" * 8
JPG_HEAD = b"\xff\xd8\xff\xe0" + b"\x00" * 8


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        (PDF_HEAD, "application/pdf"),
        (PNG_HEAD, "image/png"),
        (JPG_HEAD, "image/jpeg"),
        (b"Company: Acme", "text/plain"),
        (b"caf\xe9 offer", "text/plain"),  # latin-1 text
        (b"\x00\x01\x02binary", None),
    ],
)
def test_detect_magic_type(header, expected):
    assert detect_magic_type(header) == expected


@pytest.mark.parametrize(
    ("header", "filename", "expected"),
    [
        (PDF_HEAD, "offer.pdf", "application/pdf"),
        (PNG_HEAD, "offer.png", "image/png"),
        (JPG_HEAD, "offer.jpg", "image/jpeg"),
        (JPG_HEAD, "offer.jpeg", "image/jpeg"),
        (b"plain words", "offer.txt", "text/plain"),
    ],
)
def test_validate_magic_bytes_accepts_matching(header, filename, expected):
    assert validate_file_magic_bytes(header, filename) == expected


@pytest.mark.parametrize(
    ("header", "filename", "message"),
    [
        (b"plain words", "offer.pdf", "PDF"),
        (b"plain words", "offer.png", "PNG"),
        (b"plain words", "offer.jpg", "JPEG"),
        (PDF_HEAD, "offer.txt", "plain text"),
        (b"\x00\x01\x02binary", "offer.pdf", "unrecognizable"),
    ],
)
def test_validate_magic_bytes_rejects_mismatch(header, filename, message):
    with pytest.raises(HTTPException) as exc:
        validate_file_magic_bytes(header, filename)
    assert exc.value.status_code == 415
    assert message.lower() in exc.value.detail.lower()


def test_extract_text_plain_utf8(tmp_path):
    f = tmp_path / "a.txt"
    f.write_text("  Company: Acme  \n", encoding="utf-8")
    assert extract_text_from_file(f, "text/plain") == "Company: Acme"


def test_extract_text_plain_latin1_fallback(tmp_path):
    f = tmp_path / "a.txt"
    f.write_bytes("Café Corp".encode("latin-1"))
    assert extract_text_from_file(f, "text/plain") == "Café Corp"


def test_extract_text_unknown_mime_returns_empty(tmp_path):
    f = tmp_path / "a.bin"
    f.write_bytes(b"abc")
    assert extract_text_from_file(f, "application/zip") == ""


def test_extract_text_broken_pdf_returns_empty(tmp_path):
    f = tmp_path / "bad.pdf"
    f.write_bytes(b"%PDF-1.4 this is not a real pdf")
    assert extract_text_from_file(f, "application/pdf") == ""


def test_extract_text_pdf_collects_page_text(tmp_path, monkeypatch):
    class FakePage:
        def __init__(self, text):
            self._text = text

        def extract_text(self):
            return self._text

    class FakeReader:
        def __init__(self, _path):
            self.pages = [FakePage("Page one"), FakePage(""), FakePage("Page three")]

    monkeypatch.setattr(extraction.pypdf, "PdfReader", FakeReader)
    f = tmp_path / "ok.pdf"
    f.write_bytes(PDF_HEAD)
    assert extract_text_from_file(f, "application/pdf") == "Page one\nPage three"


def test_extract_text_image_uses_ocr(tmp_path, monkeypatch):
    monkeypatch.setattr(extraction, "extract_image_text", lambda _p: "OCR TEXT")
    f = tmp_path / "a.png"
    f.write_bytes(PNG_HEAD)
    assert extract_text_from_file(f, "image/png") == "OCR TEXT"


def test_extract_text_image_without_ocr_returns_empty(tmp_path, monkeypatch):
    def boom(_path):
        raise OcrUnavailableError("no tesseract")

    monkeypatch.setattr(extraction, "extract_image_text", boom)
    f = tmp_path / "a.png"
    f.write_bytes(PNG_HEAD)
    assert extract_text_from_file(f, "image/png") == ""


def test_extract_image_text_missing_libraries(tmp_path, monkeypatch):
    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name in ("pytesseract", "PIL"):
            raise ImportError(name)
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    with pytest.raises(OcrUnavailableError):
        extract_image_text(tmp_path / "x.png")


def _fake_pytesseract(monkeypatch, image_to_string):
    class TesseractNotFoundError(Exception):
        pass

    module = types.ModuleType("pytesseract")
    module.TesseractNotFoundError = TesseractNotFoundError
    module.image_to_string = image_to_string
    monkeypatch.setitem(sys.modules, "pytesseract", module)
    return TesseractNotFoundError


def _tiny_png(tmp_path):
    from PIL import Image

    path = tmp_path / "t.png"
    Image.new("RGB", (4, 4), "white").save(path)
    return path


def test_extract_image_text_program_missing(tmp_path, monkeypatch):
    holder = {}

    def raiser(_img):
        raise holder["exc"]("tesseract is not installed")

    holder["exc"] = _fake_pytesseract(monkeypatch, raiser)
    with pytest.raises(OcrUnavailableError):
        extract_image_text(_tiny_png(tmp_path))


def test_extract_image_text_other_errors_give_empty(tmp_path, monkeypatch):
    def raiser(_img):
        raise RuntimeError("corrupt")

    _fake_pytesseract(monkeypatch, raiser)
    assert extract_image_text(_tiny_png(tmp_path)) == ""


def test_extract_image_text_strips_result(tmp_path, monkeypatch):
    _fake_pytesseract(monkeypatch, lambda _img: "  hello \n")
    assert extract_image_text(_tiny_png(tmp_path)) == "hello"


def test_company_label_prefix_is_removed():
    from app.services.rule_extractor import extract_with_rules

    data, _confidence = extract_with_rules("Company: Acme Technologies Inc.\nRole: Software Engineer\nCTC: 120000")
    assert data.company_name == "Acme Technologies Inc."


def test_libmagic_available_and_rejects_html_payload(monkeypatch):
    fake_magic = types.ModuleType("magic")
    fake_magic.from_buffer = lambda _buf, mime=True: "text/html"
    monkeypatch.setitem(sys.modules, "magic", fake_magic)
    assert detect_magic_type(b"<html><script>alert(1)</script></html>") is None
    with pytest.raises(HTTPException) as exc:
        validate_file_magic_bytes(b"<html><script>alert(1)</script></html>", "offer.txt")
    assert exc.value.status_code == 415


def test_libmagic_unavailable_falls_back_to_builtin_with_warning(monkeypatch, caplog):
    real_import = builtins.__import__

    def no_magic(name, *args, **kwargs):
        if name == "magic":
            raise ImportError("libmagic not installed")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(extraction, "_LIBMAGIC_WARNED", False)
    monkeypatch.setattr(builtins, "__import__", no_magic)
    with caplog.at_level("WARNING"):
        assert detect_magic_type(PDF_HEAD) == "application/pdf"
        assert detect_magic_type(b"not a pdf") == "text/plain"
    assert "falling back" in caplog.text.lower() or "built-in" in caplog.text.lower()
    # Disguised PDF still rejected when libmagic is absent
    with pytest.raises(HTTPException) as exc:
        validate_file_magic_bytes(b"not a pdf", "evil.pdf")
    assert exc.value.status_code == 415


def test_validate_magic_bytes_rejects_disallowed_extension():
    with pytest.raises(HTTPException) as exc:
        validate_file_magic_bytes(b"plain text", "script.sh")
    assert exc.value.status_code == 415
