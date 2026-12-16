"""Parity, privacy, and copy checks for web/index.html against breach_72 Python engine."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from breach_72 import (
    BreachCase,
    draft_board_initial,
    draft_board_report,
    draft_principal_notice,
    missing_for_board_initial,
    missing_for_board_report,
    missing_for_principal,
)
from breach_72.case import _fmt

ROOT = Path(__file__).resolve().parent.parent
WEB_HTML = ROOT / "web" / "index.html"
README_MD = ROOT / "README.md"


def _extract_engine_js() -> str:
    html = WEB_HTML.read_text(encoding="utf-8")
    m = re.search(
        r"/\* BREACH72_ENGINE_START \*/(.*?)/\* BREACH72_ENGINE_END \*/",
        html,
        re.DOTALL,
    )
    assert m, "Could not locate BREACH72_ENGINE markers in web/index.html"
    return m.group(1)


def _run_node(payload):
    node = shutil.which("node")
    if not node:
        pytest.skip("node not available in PATH")
    engine_js = _extract_engine_js()
    runner = (
        engine_js
        + "\n"
        + "const cases = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n"
        + "const B = globalThis.Breach72;\n"
        + "const out = cases.map(({case_data, now}) => {\n"
        + "  const c = B.normalizeCase(case_data);\n"
        + "  return {\n"
        + "    deadline_fmt: B.fmt(B.boardReportDeadline(c)),\n"
        + "    checklist: B.checklist(c, now).map(r => ({key: r.key, state: r.state, due_fmt: r.due_fmt, kind: r.kind})),\n"
        + "    status_text: B.statusText(c, now),\n"
        + "    principal: B.draftPrincipalNotice(c),\n"
        + "    board_initial: B.draftBoardInitial(c),\n"
        + "    board_report: B.draftBoardReport(c),\n"
        + "    missing_principal: B.missingForPrincipal(c),\n"
        + "    missing_board_initial: B.missingForBoardInitial(c),\n"
        + "    missing_board_report: B.missingForBoardReport(c),\n"
        + "    exported_json: JSON.stringify(c)\n"
        + "  };\n"
        + "});\n"
        + "process.stdout.write(JSON.stringify(out));\n"
    )
    proc = subprocess.run(
        [node, "-e", runner],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        check=True,
    )
    return json.loads(proc.stdout)


def test_web_js_matches_python_across_timezones_and_month_ends():
    scenarios = [
        # Standard IST, due-soon internal target + done milestone
        (
            BreachCase(
                "INC-2027-001",
                "2027-06-01T09:00:00+05:30",
                nature="Exposed signup bucket",
                occurred_at="2027-05-31T22:00:00+05:30",
                extent="1,200 test users",
                affected_count=1200,
                location="Cloud bucket",
                likely_impact="Phishing risk",
                consequences_for_principals="Watch for phishing",
                mitigation=["Bucket locked"],
                protective_steps=["Ignore suspicious links"],
                contact="test@example.com",
                cause_findings="Misconfiguration",
                remedial_measures=["Policy guardrail"],
                events=[
                    {"at": "2027-06-01T09:20:00+05:30", "text": "Bucket locked", "by": "oncall", "milestone": "contain"}
                ],
                intimations=[
                    {"principal": "u1", "channel": "email", "at": "2027-06-01T11:00:00+05:30", "ok": True},
                    {"principal": "u2", "channel": "sms", "at": "2027-06-01T11:05:00+05:30", "ok": False},
                ],
            ),
            "2027-06-01T13:00:00+05:30",
        ),
        # Month-end rollover + CERT-In 6h + Board extension
        (
            BreachCase(
                "INC-2027-042",
                "2027-01-30T20:00:00+05:30",
                cert_in_applicable=True,
                extension_until="2027-02-04T20:00:00+05:30",
            ),
            "2027-01-31T01:00:00+05:30",
        ),
        # Leap-year February rollover in UTC (Z) + overdue status
        (
            BreachCase("INC-2028-009", "2028-02-27T18:30:00Z"),
            "2028-03-01T20:00:00Z",
        ),
        # Year-end rollover in negative timezone (-08:00) + near legal deadline (due soon)
        (
            BreachCase("INC-2026-999", "2026-12-30T15:00:00-08:00"),
            "2027-01-02T11:00:00-08:00",
        ),
    ]

    payload = [{"case_data": json.loads(c.to_json()), "now": now} for c, now in scenarios]
    js_results = _run_node(payload)

    for (c, now), js_res in zip(scenarios, js_results):
        assert js_res["deadline_fmt"] == _fmt(c.board_report_deadline())
        py_rows = [
            {
                "key": r["key"],
                "state": r["state"],
                "due_fmt": _fmt(r["due"]) if r["due"] else None,
                "kind": r["kind"],
            }
            for r in c.checklist(now)
        ]
        assert js_res["checklist"] == py_rows
        assert js_res["status_text"] == c.status_text(now)
        assert js_res["principal"] == draft_principal_notice(c)
        assert js_res["board_initial"] == draft_board_initial(c)
        assert js_res["board_report"] == draft_board_report(c)
        assert js_res["missing_principal"] == missing_for_principal(c)
        assert js_res["missing_board_initial"] == missing_for_board_initial(c)
        assert js_res["missing_board_report"] == missing_for_board_report(c)
        # Verify exported case.json loads cleanly in Python CLI BreachCase.from_json
        loaded = BreachCase.from_json(js_res["exported_json"])
        assert loaded.case_id == c.case_id
        assert loaded.board_report_deadline() == c.board_report_deadline()


def test_web_privacy_and_copy_rules():
    html = WEB_HTML.read_text(encoding="utf-8")
    readme = README_MD.read_text(encoding="utf-8")

    # Zero external scripts, stylesheets, or network calls
    assert not re.search(r"<script[^>]+src=", html, re.IGNORECASE)
    assert not re.search(r"<link[^>]+href=", html, re.IGNORECASE)
    assert "fetch(" not in html
    assert "XMLHttpRequest" not in html
    assert "sendBeacon" not in html

    privacy_line = "Runs locally in your browser; nothing is sent anywhere."
    legal_line = (
        "This is an engineering tool, not legal advice. "
        "Check the Act and Rules text and talk to a privacy or legal professional before relying on it."
    )
    assert privacy_line in html
    assert legal_line in html
    assert privacy_line in readme
    assert legal_line in readme
    assert "https://ashishdhillon.github.io/breach-72/" in readme

    forbidden = [
        r"\bexpert\b",
        r"\bspecialist\b",
        r"\bcertified\b",
        r"\bauthority\b",
        r"\bcompliant\b",
        r"DPDP-compliant",
        r"nightowlschool",
    ]
    for pat in forbidden:
        assert not re.search(pat, html, re.IGNORECASE), f"Forbidden term {pat!r} in web/index.html"
        assert not re.search(pat, readme, re.IGNORECASE), f"Forbidden term {pat!r} in README.md"

    assert "<fieldset>" in html and "<legend>" in html
    assert 'aria-live="polite"' in html
