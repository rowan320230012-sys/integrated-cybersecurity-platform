"""M08-02: turn an unseen regulation PDF into cited clauses and obligations."""
import hashlib
import io
import re
import unicodedata

from pypdf import PdfReader

from grc.compliance import store
from grc.compliance.facets import detect

MAX_BYTES = 10 * 1024 * 1024
MAX_PAGES = 500
HEADING = re.compile(
    r"^\s*((?:Article|ARTICLE|Section|SECTION|Clause|Requirement|Control|المادة|مادة)\s*\(?\s*[\d٠-٩]+(?:\.[\d٠-٩]+)*\s*\)?"
    r"|(?:[A-Z]\.)?\d+(?:\.\d+){1,3}(?=\s+[A-Z]))\s*[:.\-–]?\s*(.*)$")
OBLIGATION = re.compile(
    r"\b(shall|must|required to|is required|are required|may not|prohibited)\b|يلتزم|يجب|لا يجوز|يحظر", re.IGNORECASE)


def scrambled_arabic(text: str) -> bool:
    """Some PDFs store Arabic in drawing order. Very common words then appear backwards."""
    words = re.findall(r"[\u0621-\u064A]+", text)
    right = sum(w in {"في", "من", "على", "أن", "أو", "عن", "إلى"} for w in words)
    wrong = sum(w in {"يف", "نم", "ىلع", "نأ", "وأ", "نع", "ىلإ"} for w in words)
    # words in reverse order: the full stop lands at the START of a line
    backwards = len(re.findall(r"(?m)^\s*[.؟!]\s*[\u0621-\u064A0-9]+.*[\u0621-\u064A]", text))
    return wrong > right or backwards > 0


def read_pages(data: bytes) -> list[str]:
    if len(data) > MAX_BYTES:
        raise ValueError("file is larger than 10 MB")
    if not data.startswith(b"%PDF"):
        raise ValueError("this is not a PDF file")
    try:
        reader = PdfReader(io.BytesIO(data))
        if len(reader.pages) > MAX_PAGES:
            raise ValueError("more than 500 pages")
        # NFKC turns ligatures and Arabic presentation shapes back into ordinary letters
        pages = [unicodedata.normalize("NFKC", page.extract_text() or "") for page in reader.pages]
    except ValueError:
        raise
    except Exception as error:  # pypdf raises many types on damaged files
        raise ValueError(f"the PDF could not be read ({type(error).__name__})") from error
    if not "".join(pages).strip():
        raise ValueError("no text found: the PDF looks scanned and needs OCR first")
    if scrambled_arabic(" ".join(pages)):
        raise ValueError("the Arabic text comes out of this PDF in reverse order, so it cannot be indexed reliably")
    return pages


def split_clauses(pages: list[str]) -> list[dict]:
    """Cut at headings. Text before the first heading of a page set is cited by page."""
    found, current = [], None
    for number, page in enumerate(pages, start=1):
        for line in page.splitlines():
            match = HEADING.match(line)
            if match:
                current = {"ref": " ".join(match.group(1).split()), "title": match.group(2).strip()[:120],
                           "page": number, "lines": []}
                found.append(current)
                rest = match.group(2).strip()
                if OBLIGATION.search(rest):      # the heading line already holds the rule
                    current["title"] = ""
                    current["lines"].append(rest)
                continue
            if current is None or (current["ref"].startswith("page ") and current["page"] != number):
                current = {"ref": f"page {number}", "title": "", "page": number, "lines": []}
                found.append(current)
            current["lines"].append(line.strip())
    return found


def sentences(text: str) -> list[str]:
    text = " ".join(text.split())
    return [s.strip() for s in re.split(r"(?<=[.;!?؟])\s+(?=\S)", text) if len(s.strip()) > 3]


def ingest(data: bytes, name: str, framework: str) -> dict:
    """Store every clause; only sentences with an obligation word get facets."""
    framework = re.sub(r"[^A-Za-z0-9 ._-]", "", framework).strip()[:40]
    if not framework:
        raise ValueError("give the document a short framework name")
    doc_id = hashlib.sha256(framework.encode() + data).hexdigest()[:10]
    if any(d["doc_id"] == doc_id for d in store.documents()):
        raise ValueError("this file was already uploaded under this name")
    pages = read_pages(data)
    clauses = []
    for index, part in enumerate(split_clauses(pages)):
        statements = [{"text": s, "facets": detect(s) if OBLIGATION.search(s) else [],
                       "obligation": bool(OBLIGATION.search(s))}
                      for s in sentences(" ".join(part["lines"]))]
        # text before any heading (cover page, title) is kept only if it states a duty
        if statements and (not part["ref"].startswith("page ") or any(x["obligation"] for x in statements)):
            clauses.append({"id": f"{doc_id}:{index}", "framework": framework,
                            "ref": f"{part['ref']}" if part["ref"].startswith("page ") else f"{part['ref']}, p. {part['page']}",
                            "title": part["title"], "scope": "as defined in the document",
                            "verification": "extracted automatically from the uploaded file",
                            "source_url": "", "statements": statements})
    obligations = sum(s["obligation"] for c in clauses for s in c["statements"])
    if not obligations:
        raise ValueError("no obligations found (no sentences with shall / must / يجب)")
    with store.connect() as con:
        con.execute("INSERT INTO documents VALUES(?,?,?,?)", (doc_id, name[:120], framework, store.now()))
        for item in clauses:
            store.put_clause(con, doc_id, item)
    return {"doc_id": doc_id, "clauses": len(clauses), "obligations": obligations,
            "unrecognised": sum(s["obligation"] and not s["facets"] for c in clauses for s in c["statements"])}
