"""Compare every cell of config/nist_sp800_30.json with the official NIST PDF.

Usage: python grc/risk/scripts/verify_nist_tables.py path/to/nistspecialpublication800-30r1.pdf
"""
import hashlib
import json
import re
import sys
from pathlib import Path

import pypdfium2

NAMES = ["Very High", "High", "Moderate", "Low", "Very Low"]  # row order in the document
WORD = re.compile(r"Very High|Very Low|High|Moderate|Low")


def key(name: str) -> str:
    return name.lower().replace(" ", "_")


def main(path: str) -> int:
    config = json.loads((Path(__file__).resolve().parents[1] / "config" / "nist_sp800_30.json")
                        .read_text(encoding="utf-8"))
    if hashlib.sha256(Path(path).read_bytes()).hexdigest() != config["source"]["sha256"]:
        print("This is not the PDF the tables were copied from")
        return 1
    document = pypdfium2.PdfDocument(path)
    pages = [page.get_textpage().get_text_range() for page in document]

    def after(title: str) -> list[str]:
        [text] = [page for page in pages if f"TABLE {title}:" in page]
        return text.split(f"TABLE {title}:", 1)[1].splitlines()

    checked = wrong = 0
    for name in ("overall_likelihood", "level_of_risk"):
        table = config[name]
        rows = [found for line in after(table["table"])
                if len(found := WORD.findall(line)) == 6 and not WORD.sub("", line).strip()]
        if [row[0] for row in rows] != NAMES:
            print(f"Table {table['table']}: could not read the rows")
            return 1
        for row in rows:
            for official, ours in zip(row[1:], table["cells"][key(row[0])], strict=True):
                checked += 1
                wrong += key(official) != ours
    scale = re.findall(r"^(Very High|Very Low|High|Moderate|Low) (\d+)-(\d+) (\d+)",
                       "\n".join(after("I-3")), re.MULTILINE)
    if [row[0] for row in scale] != NAMES:
        print("Table I-3: could not read the rows")
        return 1
    for name, low, high, value in scale:
        checked += 1
        wrong += config["scale"][key(name)] != {"range": [int(low), int(high)], "value": int(value)}
    print(f"{checked} entries checked, {wrong} different")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
