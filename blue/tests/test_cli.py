import json
from pathlib import Path

import pytest

from blue.cli import main

SAMPLES = Path(__file__).resolve().parents[1] / "samples"


def test_parse_prints_json_events(capsys):
    code = main(["parse", str(SAMPLES / "auth.log"), "--source", "auth", "--provenance", "synthetic"])
    out, err = capsys.readouterr()
    assert code == 0 and len([json.loads(line) for line in out.splitlines()]) == 7
    assert "line 9: not a syslog line" in err and "7 events, 1 bad lines" in err


@pytest.mark.parametrize("arguments, message", [
    (["parse", "missing.log", "--source", "auth", "--provenance", "lab"], "error:"),
    (["parse", str(SAMPLES / "auth.log"), "--source", "auth", "--provenance", "lab"], "SYNTHETIC"),
])
def test_useful_errors(arguments, message, capsys):
    assert main(arguments) == 2
    assert message in capsys.readouterr().err


@pytest.mark.parametrize("arguments", [["--help"], ["parse", "--help"]])
def test_help(arguments, capsys):
    with pytest.raises(SystemExit) as stop:
        main(arguments)
    assert stop.value.code == 0 and "usage" in capsys.readouterr().out
