"""Text extraction that separates visible text from hidden (potentially hostile) text."""
import io
from typing import List, Tuple

import pymupdf
from docx import Document
from docx.shared import Pt, RGBColor

WHITE_INT = 0xFFFFFF
MIN_VISIBLE_PT = 2


class ExtractError(ValueError):
    """Raised for unsupported or malformed uploads; carries an HTTP status."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def extract_pdf(data: bytes) -> Tuple[str, List[str]]:
    visible, hidden = [], []
    try:
        doc = pymupdf.open(stream=data, filetype="pdf")
    except Exception as exc:
        raise ExtractError("Could not read PDF", 422) from exc
    for page in doc:
        for block in page.get_text("dict")["blocks"]:
            for line in block.get("lines", []):
                kept = []
                for span in line["spans"]:
                    if not span["text"].strip():
                        continue
                    off_page = not page.rect.intersects(pymupdf.Rect(span["bbox"]))
                    if span["color"] == WHITE_INT or span["size"] < MIN_VISIBLE_PT or off_page:
                        hidden.append(span["text"].strip())
                    else:
                        kept.append(span["text"])
                if kept:
                    visible.append("".join(kept))
    return "\n".join(visible), hidden


def _paragraphs(doc):
    yield from doc.paragraphs
    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                yield from cell.paragraphs


def extract_docx(data: bytes) -> Tuple[str, List[str]]:
    visible, hidden = [], []
    try:
        doc = Document(io.BytesIO(data))
    except Exception as exc:
        raise ExtractError("Could not read DOCX", 422) from exc
    for para in _paragraphs(doc):
        kept = []
        for run in para.runs:
            if not run.text.strip():
                continue
            white = run.font.color is not None and run.font.color.rgb == RGBColor(255, 255, 255)
            tiny = run.font.size is not None and run.font.size < Pt(MIN_VISIBLE_PT)
            if white or tiny or run.font.hidden:
                hidden.append(run.text.strip())
            else:
                kept.append(run.text)
        if kept:
            visible.append("".join(kept))
    return "\n".join(visible), hidden


def extract(filename: str, data: bytes) -> Tuple[str, List[str]]:
    """Return (visible_text, hidden_snippets); validates type by extension AND magic bytes."""
    name = filename.lower()
    if name.endswith(".pdf"):
        if not data.startswith(b"%PDF"):
            raise ExtractError("File content is not a PDF")
        return extract_pdf(data)
    if name.endswith(".docx"):
        if not data.startswith(b"PK"):
            raise ExtractError("File content is not a DOCX")
        return extract_docx(data)
    if name.endswith((".txt", ".md")):
        return data.decode("utf-8", "ignore"), []
    raise ExtractError("Unsupported file type. Upload .pdf, .docx or .txt")
