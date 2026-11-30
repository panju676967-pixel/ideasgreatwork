"""Image offers (PNG/JPG): real OCR, and clear 422 errors when text cannot be read."""

import io
import logging
import shutil
from pathlib import Path

import pytesseract
import pytest
from PIL import Image, ImageDraw, ImageFont

from app.core.config import settings
from app.core.constants import AuditAction, UserRole
from app.core.limiter import upload_rate_limiter
from app.core.security import create_access_token
from app.models.models import AuditLog, Offer, User
from app.services.extraction import extract_image_text

OCR_UNAVAILABLE_MESSAGE = (
    "Reading text from images is not available on this server right now. "
    "Please upload a PDF or a text file instead."
)
OCR_NO_TEXT_MESSAGE = (
    "We could not read any text from this image. "
    "Please upload a clearer, larger image, or a PDF or text file."
)
OFFER_LINES = [
    "Company: Acme Technologies Inc.",
    "Role: Software Engineer",
    "CTC: 120000",
]
OFFER_TEXT = "\n".join(OFFER_LINES)

requires_tesseract = pytest.mark.skipif(
    shutil.which("tesseract") is None, reason="Tesseract program is not installed on this machine"
)

MINIMAL_PDF = (
    b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n"
    b"3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF"
)


def render_png(lines=OFFER_LINES, fmt="PNG") -> bytes:
    """Render clear black-on-white text into an image with Pillow."""
    font = ImageFont.load_default(size=40)
    img = Image.new("RGB", (1100, 90 * len(lines) + 40), "white")
    draw = ImageDraw.Draw(img)
    for i, line in enumerate(lines):
        draw.text((30, 30 + i * 90), line, fill="black", font=font)
    buf = io.BytesIO()
    img.save(buf, format=fmt)
    return buf.getvalue()


def blank_png() -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (600, 300), "white").save(buf, format="PNG")
    return buf.getvalue()


@pytest.fixture(autouse=True)
def fresh_upload_rate_limit():
    upload_rate_limiter.reset()
    yield
    upload_rate_limiter.reset()


@pytest.fixture
def upload_dir(tmp_path, monkeypatch):
    directory = tmp_path / "uploads"
    monkeypatch.setattr(settings, "UPLOAD_DIR", str(directory))
    return directory


@pytest.fixture
def candidate_client(client, db_session, upload_dir):
    user = User(
        email="ocr_candidate@test.example",
        full_name="Alex Mercer",
        hashed_password="hash",
        role=UserRole.CANDIDATE.value,
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    token = create_access_token({"sub": user.email, "role": user.role, "uid": user.id})
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, token)
    client.cookies.set(settings.CSRF_COOKIE_NAME, "valid-csrf-token")
    return client


def upload(client, name: str, content: bytes, mime: str):
    return client.post(
        "/api/offers",
        files={"file": (name, content, mime)},
        headers={"X-CSRF-Token": "valid-csrf-token"},
    )


def saved_files(directory: Path) -> list[Path]:
    return list(directory.glob("*")) if directory.exists() else []


def upload_audit_count(db_session) -> int:
    return db_session.query(AuditLog).filter(AuditLog.action == AuditAction.OFFER_UPLOAD.value).count()


def stub_ocr(monkeypatch, result=None, error=None):
    def fake(image):
        if error:
            raise error
        return result

    monkeypatch.setattr(pytesseract, "image_to_string", fake)


# ------------------------------------------------------------------ real OCR


@requires_tesseract
def test_real_ocr_reads_rendered_text_from_png(tmp_path):
    path = tmp_path / "offer.png"
    path.write_bytes(render_png())
    text = extract_image_text(path)
    for word in ("Acme", "Technologies", "Software", "Engineer", "120000"):
        assert word in text


@requires_tesseract
def test_real_ocr_png_upload_reads_company_and_role(candidate_client, db_session, upload_dir):
    res = upload(candidate_client, "offer.png", render_png(), "image/png")
    assert res.status_code == 201, res.text
    body = res.json()
    assert "Acme" in body["company_name"]
    assert "Engineer" in body["job_title"]
    assert body["company_name"] != "Unknown Company"
    assert len(saved_files(upload_dir)) == 1  # accepted uploads keep their file


@requires_tesseract
def test_real_ocr_jpeg_upload_works(candidate_client, upload_dir):
    res = upload(candidate_client, "offer.jpg", render_png(fmt="JPEG"), "image/jpeg")
    assert res.status_code == 201, res.text
    assert "Acme" in res.json()["company_name"]


@requires_tesseract
def test_real_blank_png_is_rejected(candidate_client, db_session, upload_dir):
    res = upload(candidate_client, "blank.png", blank_png(), "image/png")
    assert res.status_code == 422
    assert res.json()["detail"] == OCR_NO_TEXT_MESSAGE
    assert db_session.query(Offer).count() == 0
    assert saved_files(upload_dir) == []


# ------------------------------------------------------------------ OCR program missing


def test_ocr_missing_returns_422_no_offer_and_file_removed(candidate_client, db_session, upload_dir, monkeypatch):
    stub_ocr(monkeypatch, error=pytesseract.TesseractNotFoundError())
    res = upload(candidate_client, "offer.png", render_png(), "image/png")
    assert res.status_code == 422
    assert res.json() == {"detail": OCR_UNAVAILABLE_MESSAGE}
    assert db_session.query(Offer).count() == 0
    assert saved_files(upload_dir) == []


def test_ocr_missing_also_rejects_jpeg(candidate_client, db_session, upload_dir, monkeypatch):
    stub_ocr(monkeypatch, error=pytesseract.TesseractNotFoundError())
    res = upload(candidate_client, "offer.jpg", render_png(fmt="JPEG"), "image/jpeg")
    assert res.status_code == 422
    assert res.json()["detail"] == OCR_UNAVAILABLE_MESSAGE
    assert db_session.query(Offer).count() == 0
    assert saved_files(upload_dir) == []


# ------------------------------------------------------------------ no readable text


@pytest.mark.parametrize("ocr_output", ["", "   \n\t  \n"])
def test_blank_image_returns_422_no_offer_and_file_removed(
    candidate_client, db_session, upload_dir, monkeypatch, ocr_output
):
    stub_ocr(monkeypatch, result=ocr_output)
    res = upload(candidate_client, "blank.png", blank_png(), "image/png")
    assert res.status_code == 422
    assert res.json() == {"detail": OCR_NO_TEXT_MESSAGE}
    assert db_session.query(Offer).count() == 0
    assert saved_files(upload_dir) == []


def test_corrupt_image_with_png_signature_is_rejected_as_unreadable(
    candidate_client, db_session, upload_dir
):
    corrupt = b"\x89PNG\r\n\x1a\n" + b"not really image data " * 10
    res = upload(candidate_client, "broken.png", corrupt, "image/png")
    assert res.status_code == 422
    assert res.json()["detail"] in (OCR_NO_TEXT_MESSAGE, OCR_UNAVAILABLE_MESSAGE)
    assert db_session.query(Offer).count() == 0
    assert saved_files(upload_dir) == []


# ------------------------------------------------------------------ audit log / no leaks


@pytest.mark.parametrize(
    "stub",
    [
        {"error": pytesseract.TesseractNotFoundError()},
        {"result": "   "},
    ],
    ids=["ocr_missing", "no_text"],
)
def test_rejected_image_upload_writes_no_success_audit_log(
    candidate_client, db_session, upload_dir, monkeypatch, stub
):
    before = upload_audit_count(db_session)
    all_before = db_session.query(AuditLog).count()
    stub_ocr(monkeypatch, **stub)
    res = upload(candidate_client, "offer.png", render_png(), "image/png")
    assert res.status_code == 422
    assert upload_audit_count(db_session) == before
    assert db_session.query(AuditLog).count() == all_before


def test_rejection_response_and_logs_never_contain_file_contents(
    candidate_client, upload_dir, monkeypatch, caplog
):
    secret_text = "SECRET-OFFER-TEXT-4711"
    stub_ocr(monkeypatch, result="")
    content = render_png([secret_text])
    with caplog.at_level(logging.DEBUG):
        res = upload(candidate_client, "offer.png", content, "image/png")
    assert res.status_code == 422
    assert secret_text not in res.text
    assert secret_text not in caplog.text
    assert set(res.json()) == {"detail"}


def test_successful_image_upload_has_same_response_shape_as_text_upload(
    candidate_client, upload_dir, monkeypatch
):
    stub_ocr(monkeypatch, result=OFFER_TEXT)
    image_res = upload(candidate_client, "offer.png", render_png(), "image/png")
    text_res = upload(candidate_client, "offer.txt", OFFER_TEXT.encode(), "text/plain")
    assert image_res.status_code == 201 and text_res.status_code == 201
    assert set(image_res.json()) == set(text_res.json())
    assert image_res.json()["mime_type"] == "image/png"


# ------------------------------------------------------------------ PDF / text unchanged


def test_pdf_upload_still_succeeds_and_never_uses_ocr(candidate_client, upload_dir, monkeypatch):
    def boom(image):
        raise AssertionError("OCR must not run for PDF uploads")

    monkeypatch.setattr(pytesseract, "image_to_string", boom)
    res = upload(candidate_client, "offer.pdf", MINIMAL_PDF, "application/pdf")
    assert res.status_code == 201, res.text
    assert res.json()["mime_type"] == "application/pdf"
    assert len(saved_files(upload_dir)) == 1


def test_text_upload_still_succeeds_and_never_uses_ocr(candidate_client, db_session, upload_dir, monkeypatch):
    def boom(image):
        raise AssertionError("OCR must not run for text uploads")

    monkeypatch.setattr(pytesseract, "image_to_string", boom)
    before = upload_audit_count(db_session)
    res = upload(candidate_client, "offer.txt", OFFER_TEXT.encode(), "text/plain")
    assert res.status_code == 201, res.text
    body = res.json()
    assert body["mime_type"] == "text/plain"
    assert "Acme" in body["company_name"]
    assert upload_audit_count(db_session) == before + 1


def test_pdf_and_text_without_readable_text_are_still_accepted(candidate_client, upload_dir):
    """Only images get the new 'no readable text' rule; a text-less PDF behaves exactly as before."""
    res = upload(candidate_client, "empty.pdf", MINIMAL_PDF, "application/pdf")
    assert res.status_code == 201
