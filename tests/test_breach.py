import json
from datetime import timedelta

import pytest

from breach_72 import (BreachCase, draft_board_initial, draft_board_report,
                       draft_principal_notice, missing_for_principal, parse_time)
from breach_72.__main__ import main

AWARE = "2026-12-10T09:00:00+05:30"


def case(**kw):
    return BreachCase("B1", AWARE, **kw)


def test_naive_time_is_rejected():
    with pytest.raises(ValueError):
        BreachCase("B1", "2026-12-10T09:00:00")


def test_deadline_is_72_hours_after_awareness():
    assert case().board_report_deadline() == parse_time(AWARE) + timedelta(hours=72)


def test_extension_replaces_the_deadline():
    c = case(extension_until="2026-12-15T09:00:00+05:30")
    assert c.board_report_deadline() == parse_time("2026-12-15T09:00:00+05:30")


def test_time_left_goes_negative_after_deadline():
    c = case()
    assert c.time_left("2026-12-13T10:00:00+05:30") < timedelta(0)
    assert "OVERDUE" in c.status_text("2026-12-13T10:00:00+05:30")


def test_checklist_states():
    c = case()
    rows = {r["key"]: r for r in c.checklist("2026-12-10T10:00:00+05:30")}
    assert rows["board_initial"]["state"] == "due soon"       # 3h left of the 4h internal target
    assert rows["board_report"]["state"] == "open"
    assert rows["cert_in"]["state"] == "n/a"
    later = {r["key"]: r for r in c.checklist("2026-12-10T14:00:00+05:30")}
    assert later["board_initial"]["state"] == "overdue"      # internal 4h target missed
    assert later["board_report"]["state"] == "open"


def test_due_soon_flag_near_the_legal_deadline():
    rows = {r["key"]: r for r in case().checklist("2026-12-13T05:00:00+05:30")}
    assert rows["board_report"]["state"] == "due soon"


def test_milestone_marks_step_done():
    c = case()
    c.log("Sent initial intimation", at="2026-12-10T10:30:00+05:30", milestone="board_initial")
    rows = {r["key"]: r for r in c.checklist("2026-12-10T20:00:00+05:30")}
    assert rows["board_initial"]["state"] == "done"


def test_cert_in_has_six_hour_deadline_when_applicable():
    c = case(cert_in_applicable=True)
    row = {r["key"]: r for r in c.checklist("2026-12-10T10:00:00+05:30")}["cert_in"]
    assert row["due"] == parse_time(AWARE) + timedelta(hours=6)


def test_unknown_milestone_rejected():
    with pytest.raises(ValueError):
        case().log("x", at=AWARE, milestone="nope")


def test_intimation_counts_each_person_once():
    c = case(affected_count=4)
    c.record_intimation("u1", "email", "2026-12-10T12:00:00+05:30", ok=False)
    c.record_intimation("u1", "sms", "2026-12-10T13:00:00+05:30")   # retry works
    c.record_intimation("u2", "email", "2026-12-10T12:00:00+05:30")
    s = c.intimation_summary()
    assert (s["affected"], s["notified"], s["failed"], s["pending"]) == (4, 2, 0, 2)


def test_drafts_flag_missing_facts():
    c = case()
    assert "[TO FILL" in draft_principal_notice(c)
    assert "contact" in missing_for_principal(c)


def test_drafts_use_filled_facts():
    c = case(nature="An exposed storage bucket", occurred_at="2026-12-09T22:00:00+05:30",
             extent="About 1,200 users: names and emails", location="Cloud storage bucket",
             likely_impact="Phishing risk", consequences_for_principals="You may get phishing emails",
             mitigation=["Bucket locked", "Passwords reset"], protective_steps=["Ignore unexpected links"],
             contact="privacy@example.com", cause_findings="Misconfiguration, no malicious actor found",
             remedial_measures=["Block public buckets by policy"])
    text = draft_principal_notice(c)
    assert "exposed storage bucket" in text and "privacy@example.com" in text
    assert "[TO FILL" not in text
    assert "by 2026-12-13 09:00" in draft_board_initial(c)
    c.log("Bucket locked", at="2026-12-10T09:20:00+05:30")
    report = draft_board_report(c)
    assert "Bucket locked" in report and "Notified: 0" in report and "[TO FILL" not in report


def test_json_round_trip(tmp_path):
    c = case(nature="x")
    c.log("event", at=AWARE)
    path = tmp_path / "case.json"
    c.save(str(path))
    assert BreachCase.load(str(path)).to_json() == c.to_json()
    json.loads(path.read_text())


def test_cli_flow(tmp_path, capsys):
    f = str(tmp_path / "c.json")
    assert main(["init", f, "--id", "B9", "--aware", AWARE]) == 0
    assert main(["log", f, "Locked it down", "--at", "2026-12-10T09:30:00+05:30", "--milestone", "contain"]) == 0
    assert main(["notify", f, "u1", "email", "--at", "2026-12-10T11:00:00+05:30"]) == 0
    capsys.readouterr()
    assert main(["status", f, "--now", "2026-12-10T12:00:00+05:30"]) == 0
    out = capsys.readouterr().out
    assert "left to file" in out and "done" in out
    assert main(["draft", f, "principal"]) == 0
    assert "Important notice" in capsys.readouterr().out


def test_deadline_across_month_and_year_end():
    c1 = BreachCase("B2", "2026-12-30T10:00:00+05:30")
    assert c1.board_report_deadline() == parse_time("2027-01-02T10:00:00+05:30")
    c2 = BreachCase("B3", "2027-02-27T18:00:00+05:30")
    assert c2.board_report_deadline() == parse_time("2027-03-02T18:00:00+05:30")


def test_mixed_timezones_in_now_and_intimations():
    c = BreachCase("B4", "2027-06-01T09:00:00+05:30", affected_count=1)
    # 03:30 UTC == 09:00 IST, so 04:30 UTC is 1h after awareness
    assert c.time_left("2027-06-01T04:30:00Z") == timedelta(hours=71)
    c.record_intimation("u1", "email", "2027-06-01T05:00:00Z", ok=False)  # 10:30 IST
    c.record_intimation("u1", "sms", "2027-06-01T11:00:00+05:30", ok=True)  # later
    assert c.intimation_summary()["notified"] == 1


def test_corrupted_save_file_gives_clear_error(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid breach case JSON"):
        BreachCase.load(str(bad))
    assert main(["status", str(bad)]) == 2
    err = capsys.readouterr().err
    assert "error:" in err and "Traceback" not in err

    missing = tmp_path / "missing.json"
    assert main(["status", str(missing)]) == 2
    assert "error:" in capsys.readouterr().err
