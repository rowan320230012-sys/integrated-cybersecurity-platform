"""Exercise tags never reach detection or ML (SRS DEP-02)."""
import pytest

from blue.collectors import collect
from blue.sanitize import Tags, sanitize
from blue.schema import LogSource, Provenance
from shared.tagging import extract_tags

RUN = "3f1c2a9e-1111-4222-8333-abcdefabcdef"
OTHER_RUN = "9b7d5c3a-2222-4333-9444-0123456789ab"

FORMS = [
    f"X-Exercise-Run-ID: {RUN}",
    f'x-exercise-run-id="{RUN}"',
    f"exercise_run_id={RUN}",
    f"http_x_exercise_run_id={RUN}",
    f'{{"X-Exercise-Run-ID": "{RUN}"}}',
    f'{{\\"X-Exercise-Run-ID\\": \\"{RUN}\\"}}',
    f"/?h=X-Exercise-Run-ID%3A%20{RUN}",
    f"/?h=X%252DExercise%252DRun%252DID%253D{RUN}",
    f"X-Exercise-Run-ID\\u003a {RUN}",
    f'{{"name":"X-Exercise-Run-ID","value":"{RUN}"}}',
    f"('X-Exercise-Run-ID', '{RUN}')",
    "proctitle=" + f"curl -H X-Exercise-Run-ID:{RUN}".encode().hex().upper(),
    f"X-Exercise-Run-ID: {{{RUN}}}",
    f"export EXERCISE_RUN_ID {RUN}",
    f'run.sh --exercise-run-id "{RUN}" --attack-stage recon',
    f'argc=3 a0="run.sh" a1="--exercise-run-id" a2="{RUN}"',
    {"headers": {"X-Exercise-Run-ID": RUN}},
    {"x_exercise_run_id": RUN},
    {"a": [{"exercise_run_id": RUN, "keep": 1}]},
    [{"name": "X-Exercise-Run-ID", "value": RUN}],
    [("X-Exercise-Run-ID", RUN)],
    ({"deep": [f"attack_stage=recon exercise_run_id={RUN}"]},),
]


@pytest.mark.parametrize("value", FORMS)
def test_every_form_is_removed_and_kept_as_metadata(value):
    clean, tags = sanitize(value)
    text = str(clean).lower()
    assert RUN not in text and "run-id" not in text and "run_id" not in text
    assert tags.run_ids == (RUN,)


def test_stage_is_removed():
    clean, tags = sanitize("GET / X-Attack-Stage: post_exploitation done")
    assert "post_exploitation" not in clean and tags.stages == ("post_exploitation",)


@pytest.mark.parametrize("text", ["X-Attack-Stage: {recon}", "run.sh --attack-stage recon", 'a1="--attack-stage" a2="recon"'])
def test_stage_is_removed_in_loose_forms(text):
    clean, tags = sanitize(text)
    assert "recon" not in clean and tags.stages == ("recon",)


@pytest.mark.parametrize("source, line", [
    (LogSource.AUTH, "2026-12-25T08:00:00Z h sudo: bob : TTY=pts/0 ; PWD=/ ; USER=root ; "
                     "COMMAND=/opt/run.sh --exercise-run-id {run} --attack-stage recon"),
    (LogSource.AUDITD, 'type=EXECVE msg=audit(1.0:1): argc=5 a0="run.sh" a1="--exercise-run-id" a2="{run}" '
                       'a3="--attack-stage" a4="recon"'),
    (LogSource.SURICATA, '{{"timestamp":"2026-12-25T08:00:00+0000","event_type":"http",'
                         '"http":{{"url":"/a","http_user_agent":"X-Exercise-Run-ID {{{run}}} X-Attack-Stage {{recon}}"}}}}'),
    (LogSource.FIREWALL, "2026-12-25T08:00:00Z h kernel: X-Exercise-Run-ID {{{run}}} X-Attack-Stage recon "
                         "IN=eth0 OUT= SRC=10.0.0.1 DST=10.0.0.2 PROTO=TCP DPT=22")])
def test_loose_forms_never_reach_an_event(source, line):
    first, second = (collect([line.format(run=run)], source, Provenance.SYNTHETIC) for run in (RUN, OTHER_RUN))
    assert not first.errors and first.events == second.events and len(first.events) == 1
    assert RUN not in str(first.events) and "recon" not in str(first.events)
    assert (first.tags[0].run_ids, first.tags[0].stages) == ((RUN,), ("recon",))


def test_agrees_with_the_shared_helper_on_the_standard_form():
    line = f"X-Exercise-Run-ID: {RUN} X-Attack-Stage: recon"
    tags = sanitize(line)[1]
    shared = extract_tags(line)
    assert (tags.run_ids[0], tags.stages[0]) == (shared["X-Exercise-Run-ID"], shared["X-Attack-Stage"])


def test_text_without_tags_is_not_changed():
    text = r'GET /a%20b?q=\"x\"  the attack stage was quiet'
    assert sanitize(text)[0] == text


def test_a_fake_tag_cannot_eat_the_words_after_it():
    line = ("2026-12-25T08:00:00Z h sshd[1]: Failed password for invalid user "
            "X-Attack-Stage: from 10.10.66.6 port 5 ssh2")
    event = collect([line], LogSource.AUTH, Provenance.SYNTHETIC).events[0]
    assert event.event_type == "auth_failure" and str(event.src_ip) == "10.10.66.6"


FAKES = ["cat /etc/shadow", "", None, 7, ["evil.exe", "x"], {"cmd": "evil.exe"}, "recon-tool.exe", RUN[:-1], "ab12" * 16]


@pytest.mark.parametrize("name", ["X-Exercise-Run-ID", "attack_stage"])
@pytest.mark.parametrize("fake", FAKES)
def test_a_fake_tag_cannot_delete_structured_data(name, fake):
    """Only a real UUID or stage makes a tag. The value of anything else is evidence."""
    for item in ({"name": name, "value": fake, "port": 22}, {"key": name, "value": fake, "port": 22}):
        clean, tags = sanitize([item])
        assert clean[0]["value"] == fake and clean[0]["port"] == 22 and not tags
    assert sanitize({name: fake, "port": 22}) == ({name: fake, "port": 22}, Tags())
    for pair in ((name, fake), [name, fake]):
        clean, tags = sanitize([pair, "next"])
        assert clean[0][1] == fake and type(clean[0]) is type(pair) and clean[1] == "next" and not tags


def test_a_tag_name_without_a_value_does_not_delete_the_dictionary():
    assert sanitize([{"name": "attack_stage", "port": 22}])[0][0]["port"] == 22


@pytest.mark.parametrize("name, real", [("X-Exercise-Run-ID", RUN), ("X-Attack-Stage", "recon")])
def test_real_structured_tags_are_still_removed(name, real):
    for value in (real, real.upper(), f" {real} ", f"{{{real}}}", [real], {"id": real}):
        for item in ({"name": name, "value": value}, {name: value}, (name, value), [name, value]):
            clean, tags = sanitize([item, "next"])
            assert clean in (["next"], [{}, "next"]), (item, clean)
            assert tags.run_ids + tags.stages == (real,)


def test_only_the_real_part_of_a_mixed_value_is_removed():
    for item in ({"name": "X-Exercise-Run-ID", "value": f"evil.exe {RUN}"}, {"exercise_run_id": ["evil.exe", RUN]},
                 ("X-Exercise-Run-ID", f"evil.exe {RUN}")):
        clean, tags = sanitize([item])
        assert "evil.exe" in str(clean) and RUN not in str(clean) and tags.run_ids == (RUN,)


@pytest.mark.parametrize("ending", ["ssh2: {tag}", "ssh2 {tag}", "ssh2: RSA {tag}", "ssh2: {tag} {tag}"])
@pytest.mark.parametrize("result, kind", [("Failed", "auth_failure"), ("Accepted", "auth_success")])
def test_a_tag_at_the_end_does_not_hide_an_ssh_login(ending, result, kind):
    line = (f"2026-12-25T08:00:00Z h sshd[1]: {result} password for invalid user a from 1.1.1.1 port 1 ssh2: "
            "from 10.10.66.6 port 5 " + ending.format(tag=f"X-Exercise-Run-ID={RUN}"))
    result = collect([line], LogSource.AUTH, Provenance.SYNTHETIC)
    event = result.events[0]
    assert (event.event_type, str(event.src_ip)) == (kind, "10.10.66.6")
    assert RUN not in str(event) and result.tags[0].run_ids == (RUN,)


def _events(run_id, stage):
    hexed = f"curl -H X-Exercise-Run-ID:{run_id} http://x/{run_id}".encode().hex().upper()
    auth = [f"2026-12-25T08:00:00Z h sshd[1]: Failed password for bob from 10.10.66.6 port 5 ssh2: "
            f"X-Exercise-Run-ID={run_id} X-Attack-Stage={stage}",
            f"2026-12-25T08:00:01Z h sudo: bob : TTY=pts/0 ; PWD=/ ; USER=root ; "
            f"COMMAND=/bin/cat /tmp/{run_id}"]
    audit = [f"type=EXECVE msg=audit(1.0:1): argc=1 a0={hexed}",
             f"type=PROCTITLE msg=audit(1.0:1): proctitle={hexed}"]
    a = collect(auth, LogSource.AUTH, Provenance.SYNTHETIC)
    b = collect(audit, LogSource.AUDITD, Provenance.SYNTHETIC)
    return [e.model_dump(mode="json") for e in a.events + b.events], a.tags + b.tags


def test_changing_the_run_id_does_not_change_the_events():
    first, first_tags = _events(RUN, "recon")
    second, second_tags = _events(OTHER_RUN, "exploitation")
    assert len(first) == 3 and first == second
    assert first_tags != second_tags and first_tags[0].run_ids == (RUN,)
    dumped = str(first).lower()
    assert RUN not in dumped and RUN.encode().hex() not in dumped and "recon" not in dumped
