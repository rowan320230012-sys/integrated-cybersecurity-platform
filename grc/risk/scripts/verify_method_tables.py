"""Compare the tables of CRAMM, MEHARI, OCTAVE Allegro and EBIOS RM with their source PDFs.

Usage: python grc/risk/scripts/verify_method_tables.py folder/with/the/pdfs
NIST has its own script, verify_nist_tables.py. The PDFs are found by their SHA-256.
"""
import hashlib
import json
import re
import sys
from pathlib import Path

import pypdfium2

CONFIG = Path(__file__).resolve().parents[1] / "config"
# The example grid of EBIOS RM is only colours: red, orange, green.
COLOURS = {"high": (229, 62, 82), "moderate": (255, 171, 74), "low": (0, 175, 170)}


def load(name: str) -> dict:
    return json.loads((CONFIG / f"{name}.json").read_text(encoding="utf-8"))


def words(text: str) -> str:
    return " ".join(text.split())


def numbers(cells) -> str:
    return " ".join(map(str, cells))


def cramm(page) -> list[tuple[int, bool]]:
    text = words(page(6))
    return [(len(row), f" {value} {numbers(row)} " in f" {text} ")
            for value, row in enumerate(load("cramm")["matrix"], 1)]


def octave(page) -> list[tuple[int, bool]]:
    config, score, matrix = load("octave_allegro"), words(page(69)), words(page(73))
    names = {"reputation": "Reputation", "financial": "Financial", "productivity": "Productivity",
             "safety_and_health": "Safety and Health", "fines_and_legal": "Fines/Legal"}
    found = [(1, f"{names[area]} {rank} " in score)
             for area, rank in config["impact_area_ranks"].items()]
    found.append((3, "High – 3, Medium – 2, and Low – 1" in score))
    bands = " ".join(f"{low} TO {high}" for low, high in config["score_bands"])
    found.append((3, bands in matrix))
    for probability, pools in config["relative_risk_matrix"].items():
        row = " ".join(pool.upper().replace("_", " ") for pool in pools)
        found.append((3, f"{probability.upper()} {row}" in matrix))
    return found


def mehari_grids(page) -> list[tuple[int, bool]]:
    """Each printed line holds the same row of the four grids, with its own label."""
    config, found = load("mehari"), []
    likelihood, impact = page(25), page(26)
    parts = [re.split(r"\n[123]\. Scenarios", likelihood)[1:],
             re.split(r"\n[1234]\. (?:Scenarios|Type L)", impact)[1:]]
    for letters, grids, texts in (("SSID", config["status_p"], parts[0]),
                                  ("FNOC", config["status_i"], parts[1])):
        for grid, text in zip(grids.values(), texts, strict=True):
            for row in range(len(grid[0])):
                label = f"{letters[row]} {row + 1}" if row < 4 else "nc"
                line = " ".join(f"{label} {numbers(table[row])}" for table in grid)
                found.append((sum(len(table[row]) for table in grid), line in words(text)))
    return found


def mehari_seriousness(page) -> list[tuple[int, bool]]:
    text = words(page(28))
    return [(len(row), f"I = {impact} " + " ".join(f"G = {level}" for level in row) in text)
            for impact, row in enumerate(load("mehari")["seriousness"], 1)]


def ebios(page) -> list[tuple[int, bool]]:
    picture = page(75, picture=True)
    found = []
    for down, severity in enumerate(("G4", "G3", "G2", "G1")):
        for across, level in enumerate(load("ebios_rm")["grid"][severity]):
            # The lower left part of each cell, away from the labels R1 to R5.
            x, y = int(164 + 49.8 * across), int(209 + 33 * down)
            start = y * picture.stride + x * picture.n_channels
            pixel = tuple(picture.buffer[start:start + 3])
            nearest = min(COLOURS, key=lambda name: sum(
                (a - b) ** 2 for a, b in zip(COLOURS[name], pixel, strict=True)))
            found.append((1, nearest == level))
    return found


def main(folder: str) -> int:
    files = {hashlib.sha256(path.read_bytes()).hexdigest(): path
             for path in Path(folder).glob("*.pdf")}
    wrong = 0
    for title, source, check in (
            ("CRAMM", load("cramm")["source"], cramm),
            ("OCTAVE Allegro", load("octave_allegro")["source"], octave),
            ("MEHARI STATUS-P and STATUS-I", load("mehari")["source"], mehari_grids),
            ("MEHARI seriousness", load("mehari")["second_source"], mehari_seriousness),
            ("EBIOS RM grid colours", load("ebios_rm")["source"], ebios)):
        path = files.get(source["sha256"])
        if path is None:
            print(f"{title}: PDF not found, nothing checked")
            wrong += 1
            continue
        document = pypdfium2.PdfDocument(path)

        def page(number: int, picture: bool = False):
            if picture:
                return document[number - 1].render(scale=1.2, rev_byteorder=True)
            return document[number - 1].get_textpage().get_text_range().replace("\r", "")

        results = check(page)
        bad = sum(count for count, same in results if not same)
        wrong += bad
        print(f"{title}: {sum(count for count, _ in results)} entries checked, {bad} different")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
