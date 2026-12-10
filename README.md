# breach-72

A small Python tool that turns a personal data breach into a clock, a checklist and draft notices, based on Rule 7 of the DPDP Rules 2025 (India).

Zero dependencies. Python 3.10+. MIT licence.

> Engineering aid, not legal advice. Check the current Rules text and talk to your privacy or legal contact before you file anything. The main obligations apply from 13 May 2027.

## What Rule 7 asks for

- **Each affected person, without delay:** what happened, the consequences for them, what you are doing, what they can do, and a contact (Rule 7(1)).
- **The Board, without delay:** nature, extent, timing, location and likely impact (Rule 7(2)(a)).
- **The Board, within 72 hours** (or longer if the Board allows it on a written request): updated description, facts and reasons, mitigation, findings about the cause, remedial measures, and a report on the notices given to people (Rule 7(2)(b)).

"Without delay" has no hour limit in the Rules. The 4h and 24h targets in this tool are *internal* targets you can change, not legal limits. CERT-In has a separate 6-hour rule; switch it on with `cert_in_applicable`.

## Use

```bash
pip install -e .
breach-72 init case.json --id INC-1 --aware 2027-06-01T09:00:00+05:30
breach-72 log case.json "Bucket locked" --at 2027-06-01T09:20:00+05:30 --milestone contain
breach-72 notify case.json user-1 email --at 2027-06-01T12:00:00+05:30
breach-72 status case.json
breach-72 checklist case.json
breach-72 draft case.json board-report
```

Times must include a timezone. Drafts show `[TO FILL: ...]` for every fact you have not recorded, so nothing goes out with a silent blank.

## Test

```bash
pip install pytest && pytest -q
```
