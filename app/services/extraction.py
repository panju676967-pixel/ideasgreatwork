from pathlib import Path

import pypdf
from fastapi import HTTPException, status

MAGIC_SIGNATURES = {
    "pdf": b"%PDF-",
    "png": b"\x89PNG\r\n\x1a\n",
    "jpg": b"\xff\xd8\xff",
    "jpeg": b"\xff\xd8\xff",
}

IMAGE_MIME_TYPES = ("image/png", "image/jpeg")


class OcrUnavailableError(Exception):
    """The OCR program (Tesseract) or its Python binding is not available on this machine."""


MIME_TO_EXT = {
    "application/pdf": "pdf",
    "image/png": "png",
    "image/jpeg": "jpg",
    "text/plain": "txt",
}


def detect_magic_type(header_bytes: bytes) -> str | None:
    """Inspect the first bytes of a file to detect its actual media type."""
    if header_bytes.startswith(MAGIC_SIGNATURES["pdf"]):
        return "application/pdf"
    if header_bytes.startswith(MAGIC_SIGNATURES["png"]):
        return "image/png"
    if header_bytes.startswith(MAGIC_SIGNATURES["jpg"]):
        return "image/jpeg"

    # Check for plain text: must not contain null bytes and should decode cleanly as utf-8 or ascii
    if b"\x00" not in header_bytes:
        try:
            header_bytes.decode("utf-8")
            return "text/plain"
        except UnicodeDecodeError:
            try:
                header_bytes.decode("latin-1")
                return "text/plain"
            except UnicodeDecodeError:
                pass
    return None


def validate_file_magic_bytes(header_bytes: bytes, filename: str) -> str:
    """
    Validate that the file's raw magic bytes match an allowed type
    and are consistent with its declared extension.
    Raises HTTPException(415) on mismatch or unknown binary type.
    """
    ext = Path(filename).suffix.lower().lstrip(".")
    detected_mime = detect_magic_type(header_bytes)

    if not detected_mime:
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="Unsupported file format: unrecognizable file signature or binary payload.",
        )

    # Validate declared extension aligns with magic bytes
    if ext == "pdf" and detected_mime != "application/pdf":
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="File signature does not match PDF format.",
        )
    if ext in ("png",) and detected_mime != "image/png":
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="File signature does not match PNG format.",
        )
    if ext in ("jpg", "jpeg") and detected_mime != "image/jpeg":
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="File signature does not match JPEG format.",
        )
    if ext == "txt" and detected_mime != "text/plain":
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="File signature does not match plain text format.",
        )

    return detected_mime


def extract_text_from_file(file_path: Path, mime_type: str) -> str:
    """
    Extract raw text from PDF, TXT, or Image files.
    - PDF: pypdf page text extraction
    - TXT: plain text decode
    - Images: pytesseract OCR if available, graceful fallback otherwise
    """
    if mime_type == "application/pdf":
        try:
            reader = pypdf.PdfReader(str(file_path))
            pages_text = []
            for page in reader.pages:
                text = page.extract_text()
                if text:
                    pages_text.append(text)
            return "\n".join(pages_text).strip()
        except Exception:
            return ""

    if mime_type == "text/plain":
        try:
            with open(file_path, encoding="utf-8") as f:
                return f.read().strip()
        except UnicodeDecodeError:
            with open(file_path, encoding="latin-1", errors="ignore") as f:
                return f.read().strip()

    if mime_type in IMAGE_MIME_TYPES:
        try:
            return extract_image_text(file_path)
        except OcrUnavailableError:
            # Graceful skip if OCR engine is unavailable (upload flow rejects this case explicitly)
            return ""

    return ""


def extract_image_text(file_path: Path) -> str:
    """
    OCR a PNG/JPEG and return the stripped text (empty string if nothing readable).
    Raises OcrUnavailableError if Tesseract (or pytesseract/Pillow) is not available.
    An unreadable or corrupt image yields "" rather than an error.
    """
    try:
        import pytesseract
        from PIL import Image
    except ImportError as exc:
        raise OcrUnavailableError("OCR libraries are not installed") from exc
    try:
        with Image.open(file_path) as img:
            return pytesseract.image_to_string(img).strip()
    except pytesseract.TesseractNotFoundError as exc:
        raise OcrUnavailableError("Tesseract program not found") from exc
    except Exception:
        return ""
