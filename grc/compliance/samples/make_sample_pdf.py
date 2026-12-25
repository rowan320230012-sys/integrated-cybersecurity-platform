"""Writes a small text PDF without extra libraries. The content is FICTIONAL."""
from pathlib import Path

LINES = [
    "FICTIONAL SAMPLE CIRCULAR - NOT A REAL REGULATION",
    "Article 1 Encryption",
    "Payment firms shall encrypt customer data stored in databases.",
    "Article 2 Record keeping",
    "Firms must retain audit logs of payment systems for at least five years.",
    "Article 3 Breach reporting",
    "A firm shall report any data breach to the central bank within 24 hours.",
    "Article 4 Customer care",
    "Firms must answer every customer complaint within ten working days.",
    "Article 5 Strong authentication",
    "Staff access to payment systems must use multi-factor authentication.",
]


def make_pdf(pages: list[list[str]]) -> bytes:
    objects = ["<< /Type /Catalog /Pages 2 0 R >>", "",
               "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    kids = []
    for lines in pages:
        text = "".join(f"({l.replace(chr(92), '').replace('(', '[').replace(')', ']')}) Tj 0 -18 Td " for l in lines)
        stream = f"BT /F1 11 Tf 50 780 Td {text}ET"
        number = len(objects) + 1
        kids.append(f"{number} 0 R")
        objects.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents {number + 1} 0 R "
                       "/Resources << /Font << /F1 3 0 R >> >> >>")
        objects.append(f"<< /Length {len(stream)} >>\nstream\n{stream}\nendstream")
    objects[1] = f"<< /Type /Pages /Kids [{' '.join(kids)}] /Count {len(kids)} >>"
    out, offsets = b"%PDF-1.4\n", []
    for n, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += f"{n} 0 obj\n{body}\nendobj\n".encode("latin-1")
    start = len(out)
    out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode()
    out += "".join(f"{o:010d} 00000 n \n" for o in offsets).encode()
    out += f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{start}\n%%EOF\n".encode()
    return out


if __name__ == "__main__":
    Path(__file__).with_name("fictional_circular.pdf").write_bytes(make_pdf([LINES[:7], LINES[7:]]))
