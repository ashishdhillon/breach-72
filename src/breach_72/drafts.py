"""Plain-language drafts for the three messages Rule 7 asks for.

Every draft is a starting point for a human to review. Missing facts show up as
`[TO FILL: ...]` so nothing is sent with a silent blank. This is engineering help,
not legal advice.
"""
from __future__ import annotations

from .case import BreachCase, _fmt, parse_time

HEADER = "DRAFT: review with your privacy or legal contact before sending.\n"


def _val(value, label: str) -> str:
    if isinstance(value, (list, tuple)):
        value = "; ".join(str(v) for v in value if str(v).strip())
    value = (value or "").strip() if isinstance(value, str) else value
    return value if value else f"[TO FILL: {label}]"


def _bullets(items, label: str) -> str:
    items = [str(i).strip() for i in (items or []) if str(i).strip()]
    if not items:
        return f"- [TO FILL: {label}]"
    return "\n".join(f"- {i}" for i in items)


def _when(case: BreachCase) -> str:
    if case.occurred_at:
        return _fmt(parse_time(case.occurred_at))
    return "[TO FILL: when the breach happened]"


def missing_for_principal(case: BreachCase) -> list:
    pairs = [("nature", case.nature), ("occurred_at", case.occurred_at), ("extent", case.extent),
             ("consequences_for_principals", case.consequences_for_principals),
             ("mitigation", case.mitigation), ("protective_steps", case.protective_steps),
             ("contact", case.contact)]
    return [k for k, v in pairs if not v]


def missing_for_board_initial(case: BreachCase) -> list:
    pairs = [("nature", case.nature), ("occurred_at", case.occurred_at), ("extent", case.extent),
             ("location", case.location), ("likely_impact", case.likely_impact)]
    return [k for k, v in pairs if not v]


def missing_for_board_report(case: BreachCase) -> list:
    pairs = [("nature", case.nature), ("extent", case.extent), ("location", case.location),
             ("likely_impact", case.likely_impact), ("mitigation", case.mitigation),
             ("cause_findings", case.cause_findings), ("remedial_measures", case.remedial_measures)]
    return [k for k, v in pairs if not v]


def draft_principal_notice(case: BreachCase) -> str:
    """Rule 7(1): to each affected person, in clear and plain words."""
    return f"""{HEADER}
Subject: Important notice about your personal data

What happened
{_val(case.nature, "what happened, in plain words")}. This happened around {_when(case)}.
{_val(case.extent, "how much data and what kinds of data were involved")}.

What this could mean for you
{_val(case.consequences_for_principals, "the likely consequences for the person")}

What we are doing about it
{_bullets(case.mitigation, "steps taken or being taken to reduce the risk")}

What you can do now
{_bullets(case.protective_steps, "steps the person can take to protect themselves")}

If you have questions
{_val(case.contact, "business contact who can answer questions")}

Send this through the person's user account or the contact method they registered (Rule 7(1)).
"""


def draft_board_initial(case: BreachCase) -> str:
    """Rule 7(2)(a): to the Data Protection Board, without delay."""
    return f"""{HEADER}
To: Data Protection Board of India
Subject: Intimation of personal data breach, case {case.case_id}
Became aware: {_fmt(case.aware)}

Nature of the breach
{_val(case.nature, "nature of the breach")}

Extent
{_val(case.extent, "extent of the breach")}

Timing
{_when(case)}

Location
{_val(case.location, "systems or places where the breach occurred")}

Likely impact
{_val(case.likely_impact, "likely impact")}

A detailed report will follow within 72 hours of awareness, by {_fmt(case.board_report_deadline())}.
"""


def draft_board_report(case: BreachCase) -> str:
    """Rule 7(2)(b): the detailed report to the Board within 72 hours."""
    s = case.intimation_summary()
    channels = ", ".join(f"{k}: {v}" for k, v in sorted(s["channels"].items())) or "none recorded"
    timeline = "\n".join(
        f"- {_fmt(parse_time(e['at']))}: {e['text']}" for e in case.timeline()
    ) or "- [TO FILL: key events with times]"
    return f"""{HEADER}
To: Data Protection Board of India
Subject: Detailed report on personal data breach, case {case.case_id}
Became aware: {_fmt(case.aware)}   Report due: {_fmt(case.board_report_deadline())}

1. Updated description of the breach
{_val(case.nature, "nature of the breach")}
Extent: {_val(case.extent, "extent")}. Location: {_val(case.location, "location")}.
Likely impact: {_val(case.likely_impact, "likely impact")}

2. Broad facts of the events, circumstances and reasons
{timeline}

3. Measures taken or proposed to reduce the risk
{_bullets(case.mitigation, "mitigation measures")}

4. Findings about the person who caused the breach
{_val(case.cause_findings, "findings, or 'none identified yet'")}

5. Remedial measures to prevent it happening again
{_bullets(case.remedial_measures, "remedial measures")}

6. Report on the notices given to affected people
Affected: {s['affected']}. Notified: {s['notified']}. Failed: {s['failed']}. Not yet reached: {s['pending']}.
Channels: {channels}
"""
