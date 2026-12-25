"""Turns a report (title, facts, sections) into a PDF. The JSON report has the same content."""
from io import BytesIO
from xml.sax.saxutils import escape

from pydantic import BaseModel
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

pdfmetrics.registerFont(TTFont("Body", "Vera.ttf"))  # both come with ReportLab
pdfmetrics.registerFont(TTFont("Strong", "VeraBd.ttf"))
_KNOWN = pdfmetrics.getFont("Body").face.charToGlyph
_TEXT = ParagraphStyle("text", fontName="Body", fontSize=8.5, leading=12, spaceAfter=4)
_CELL = ParagraphStyle("cell", parent=_TEXT, fontSize=7.5, leading=10, spaceAfter=0)
_HEAD = ParagraphStyle("head", parent=_CELL, fontName="Strong", textColor=colors.white)
_TITLE = ParagraphStyle("title", fontName="Strong", fontSize=16, leading=20, spaceAfter=6)
_SECTION = ParagraphStyle("section", fontName="Strong", fontSize=11, leading=15, spaceBefore=10,
                          spaceAfter=4, keepWithNext=1)
_LEAD = ParagraphStyle("lead", parent=_TEXT, keepWithNext=1)  # text above a table
_BLUE, _LINE = colors.HexColor("#164b73"), colors.HexColor("#c5ced6")


class Section(BaseModel):
    title: str
    text: list[str] = []
    columns: list[str] = []
    rows: list[list[str]] = []


class Report(BaseModel):
    title: str
    facts: dict[str, str]
    sections: list[Section]


def to_pdf(report: Report) -> bytes:
    lost = False

    def write(text: str, style: ParagraphStyle) -> Paragraph:
        nonlocal lost
        shown = "".join(c if c == "\n" or ord(c) in _KNOWN else "?" for c in text)
        lost = lost or shown != text
        return Paragraph(escape(shown).replace("\n", "<br/>"), style)

    width = A4[0] - 36 * mm
    story = [write(report.title, _TITLE)]
    story += [write(f"{name}: {value}", _TEXT) for name, value in report.facts.items()]
    for section in report.sections:
        story.append(write(section.title, _SECTION))
        story += [write(text, _LEAD if section.columns else _TEXT) for text in section.text]
        if section.columns:
            table = Table([[write(c, _HEAD) for c in section.columns],
                           *([write(c, _CELL) for c in row] for row in section.rows)],
                          colWidths=[width / len(section.columns)] * len(section.columns),
                          repeatRows=1, splitInRow=1)
            table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), _BLUE), ("GRID", (0, 0), (-1, -1), 0.4, _LINE),
                ("VALIGN", (0, 0), (-1, -1), "TOP")]))
            story.append(table)
    if lost:
        story += [Spacer(1, 8), write("Some characters cannot be printed with this font and are "
                                      "shown as ?. The JSON report has them.", _TEXT)]

    def footer(canvas, document):
        canvas.setFont("Body", 7)
        canvas.drawString(18 * mm, 10 * mm, f"GRC Risk. All data is synthetic. "
                                            f"Page {document.page}")

    out = BytesIO()
    SimpleDocTemplate(out, pagesize=A4, title=report.title, author="GRC Risk", invariant=1,
                      leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm,
                      bottomMargin=18 * mm).build(story, onFirstPage=footer, onLaterPages=footer)
    return out.getvalue()
