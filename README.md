# breach-72

**[Try it online](https://ashishdhillon.github.io/breach-72/)** — interactive 72-hour Rule 7 clock, 7-milestone checklist, and draft notice builder. Runs locally in your browser; nothing is sent anywhere.

This is an engineering tool, not legal advice. Check the Act and Rules text and talk to a privacy or legal professional before relying on it.

`breach-72` is a zero-dependency Python library and CLI that turns a personal data breach into a 72-hour clock, a milestone checklist, and draft notices aligned with Rule 7 of India's DPDP Rules, 2025 (main obligations apply from 13 May 2027). It tracks when you became aware of an incident, records timeline events and notifications using internal user IDs, and prints plain-language drafts with `[TO FILL: ...]` placeholders for every missing fact.

## Rule 7 summary and separate CERT-In obligation

| Who | What | By when | Reference |
|---|---|---|---|
| Each affected Data Principal | Plain-language notice: nature, extent, timing and likely consequences, mitigation steps, safety steps they can take, and a business contact | Without delay | DPDP Rules 2025, Rule 7(1) |
| Data Protection Board of India | Initial intimation: nature, extent, timing, location and likely impact | Without delay | DPDP Rules 2025, Rule 7(2)(a) |
| Data Protection Board of India | Detailed report: updated description, facts and reasons, mitigation, findings on cause, remedial measures, and a report on intimations given | Within 72 hours of awareness (or longer if the Board allows on written request) | DPDP Rules 2025, Rule 7(2)(b) |
| CERT-In (separate obligation) | Report covered cyber security incidents (separate from DPDP; switch on with `cert_in_applicable=True`) | Within 6 hours of noticing or being brought to notice | CERT-In Directions, 28 Apr 2022 (IT Act 2000, Sec. 70B) |

"Without delay" has no fixed hour limit in the DPDP Rules. The 4-hour (`board_initial`) and 24-hour (`principals`) targets in `breach-72` are *internal* tool targets you can change in `internal_hours`, not legal limits.

## Install

Install from a local clone (not published on PyPI):

```bash
pip install .
```

Or run directly from source with `PYTHONPATH=src python3 -m breach_72 ...`. Requires Python 3.10 or newer.

## Quickstart

```python
from breach_72 import BreachCase, draft_board_initial

case = BreachCase("INC-2027-001", "2027-06-01T09:00:00+05:30", nature="Exposed signup bucket")
case.log("Bucket locked", at="2027-06-01T09:20:00+05:30", milestone="contain")
print(case.status_text("2027-06-01T13:00:00+05:30"))
print(draft_board_initial(case))
```

Run the included demo:

```bash
PYTHONPATH=src python3 examples/demo.py
```

## CLI examples

```bash
breach-72 init case.json --id INC-2027-001 --aware 2027-06-01T09:00:00+05:30
breach-72 log case.json "Bucket locked" --at 2027-06-01T09:20:00+05:30 --milestone contain
breach-72 notify case.json user-1 email --at 2027-06-01T12:00:00+05:30
breach-72 status case.json --now 2027-06-01T13:00:00+05:30
breach-72 draft case.json board-initial
```

Output from `breach-72 status`:

```text
Case INC-2027-001: aware at 2027-06-01 09:00 +0530
68h 0m left to file the detailed report with the Board
Deadline: 2027-06-04 09:00 +0530

[done    ] Contain the breach and preserve logs  (Rule 6 (safeguards, logs); as soon as possible: -)
[open    ] Establish nature, extent, timing, location and likely impact  (Rule 7(2); as soon as possible: -)
[due soon] Tell the Data Protection Board what happened, without delay  (Rule 7(2)(a); internal target (not a legal limit): 2027-06-01 13:00 +0530)
[open    ] Tell each affected person, without delay  (Rule 7(1); internal target (not a legal limit): 2027-06-02 09:00 +0530)
[n/a     ] Report to CERT-In if the incident type is covered (separate from DPDP)  (CERT-In Directions, 2022; n/a: -)
[open    ] File the detailed report with the Board within 72 hours  (Rule 7(2)(b); legal deadline: 2027-06-04 09:00 +0530)
[open    ] Record remedial measures to prevent recurrence  (Rule 7(2)(b); as soon as possible: -)
```

Output from `breach-72 draft case.json board-initial`:

```text
DRAFT: review with your privacy or legal contact before sending.

To: Data Protection Board of India
Subject: Intimation of personal data breach, case INC-2027-001
Became aware: 2027-06-01 09:00 +0530

Nature of the breach
[TO FILL: nature of the breach]

Extent
[TO FILL: extent of the breach]

Timing
[TO FILL: when the breach happened]

Location
[TO FILL: systems or places where the breach occurred]

Likely impact
[TO FILL: likely impact]

A detailed report will follow within 72 hours of awareness, by 2027-06-04 09:00 +0530.
```

## What it does NOT do

- It does not send emails, SMS messages, or filings to the Data Protection Board or CERT-In.
- It does not store personal data; record only opaque internal IDs such as `user-1`.
- It does not decide whether an incident is a reportable personal data breach or whether CERT-In directions apply.

## Limitations

- Every timestamp must include a timezone offset (for example `+05:30` or `Z`); naive timestamps are rejected.
- Case files are plain local JSON files with no locking for concurrent writers.
- Drafts are plain-text templates with `[TO FILL: ...]` markers and require human privacy and legal review before sending.

## Test

```bash
pip install pytest
pytest -q
```

## License

MIT
