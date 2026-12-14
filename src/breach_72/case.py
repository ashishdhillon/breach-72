"""A breach case: the 72-hour clock, a milestone checklist and an event timeline.

Rule 7 of the DPDP Rules, 2025 asks a data fiduciary that becomes aware of a
personal data breach to (1) tell each affected person without delay, (2) tell the
Data Protection Board without delay, and (3) send the Board a detailed report within
72 hours (or longer if the Board allows it on a written request).

The "without delay" steps have no fixed number of hours in the Rules. The targets in
this module are *internal* targets you can change; they are not legal limits.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta
from typing import Optional

BOARD_REPORT_HOURS = 72
CERT_IN_HOURS = 6

# milestone key -> (label, rule reference)
MILESTONES = {
    "contain": ("Contain the breach and preserve logs", "Rule 6 (safeguards, logs)"),
    "assess": ("Establish nature, extent, timing, location and likely impact", "Rule 7(2)"),
    "board_initial": ("Tell the Data Protection Board what happened, without delay", "Rule 7(2)(a)"),
    "principals": ("Tell each affected person, without delay", "Rule 7(1)"),
    "cert_in": ("Report to CERT-In if the incident type is covered (separate from DPDP)", "CERT-In Directions, 2022"),
    "board_report": ("File the detailed report with the Board within 72 hours", "Rule 7(2)(b)"),
    "review": ("Record remedial measures to prevent recurrence", "Rule 7(2)(b)"),
}
ORDER = ["contain", "assess", "board_initial", "principals", "cert_in", "board_report", "review"]


def parse_time(value) -> datetime:
    """Parse an ISO time that includes a timezone.

    >>> parse_time("2026-12-10T09:30:00+05:30").hour
    9
    >>> parse_time("2026-12-10T09:30:00")
    Traceback (most recent call last):
        ...
    ValueError: time must include a timezone, e.g. 2026-12-10T09:30:00+05:30
    """
    if isinstance(value, str):
        value = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if value.tzinfo is None:
        raise ValueError("time must include a timezone, e.g. 2026-12-10T09:30:00+05:30")
    return value


def _fmt(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%d %H:%M %z")


@dataclass
class BreachCase:
    case_id: str
    became_aware_at: str
    nature: str = ""
    occurred_at: str = ""
    location: str = ""
    extent: str = ""
    affected_count: Optional[int] = None
    likely_impact: str = ""
    data_categories: list = field(default_factory=list)
    consequences_for_principals: str = ""
    mitigation: list = field(default_factory=list)
    protective_steps: list = field(default_factory=list)
    contact: str = ""
    cause_findings: str = ""
    remedial_measures: list = field(default_factory=list)
    cert_in_applicable: bool = False
    extension_until: str = ""
    internal_hours: dict = field(default_factory=lambda: {"board_initial": 4, "principals": 24})
    events: list = field(default_factory=list)
    intimations: list = field(default_factory=list)

    def __post_init__(self):
        parse_time(self.became_aware_at)
        if self.occurred_at:
            parse_time(self.occurred_at)
        if self.extension_until:
            parse_time(self.extension_until)

    # ---- the clock -------------------------------------------------------
    @property
    def aware(self) -> datetime:
        return parse_time(self.became_aware_at)

    def board_report_deadline(self) -> datetime:
        """72 hours after awareness, or the extension the Board allowed.

        >>> c = BreachCase("B1", "2026-12-10T09:00:00+05:30")
        >>> _fmt(c.board_report_deadline())
        '2026-12-13 09:00 +0530'
        """
        if self.extension_until:
            return parse_time(self.extension_until)
        return self.aware + timedelta(hours=BOARD_REPORT_HOURS)

    def time_left(self, now) -> timedelta:
        return self.board_report_deadline() - parse_time(now)

    # ---- timeline --------------------------------------------------------
    def log(self, text: str, at=None, by: str = "", milestone: str = "") -> None:
        if milestone and milestone not in MILESTONES:
            raise ValueError(f"unknown milestone {milestone!r}; use one of {sorted(MILESTONES)}")
        when = parse_time(at) if at else None
        if when is None:
            raise ValueError("pass at=<time with timezone> so the timeline stays reproducible")
        self.events.append({"at": when.isoformat(), "text": text, "by": by, "milestone": milestone})

    def done_at(self, milestone: str) -> Optional[datetime]:
        times = [parse_time(e["at"]) for e in self.events if e.get("milestone") == milestone]
        return min(times) if times else None

    def timeline(self) -> list:
        return sorted(self.events, key=lambda e: parse_time(e["at"]))

    # ---- who has been told ----------------------------------------------
    def record_intimation(self, principal_id: str, channel: str, at, ok: bool = True) -> None:
        """Record that a person was told. Use your internal user ID, not a name or phone."""
        self.intimations.append(
            {"principal": principal_id, "channel": channel, "at": parse_time(at).isoformat(), "ok": ok}
        )

    def intimation_summary(self) -> dict:
        """Counts for the 72-hour report. Each person counts once, by their latest attempt.

        >>> c = BreachCase("B1", "2026-12-10T09:00:00+05:30", affected_count=3)
        >>> c.record_intimation("u1", "email", "2026-12-10T12:00:00+05:30")
        >>> c.record_intimation("u2", "sms", "2026-12-10T12:05:00+05:30", ok=False)
        >>> c.intimation_summary()
        {'affected': 3, 'notified': 1, 'failed': 1, 'pending': 1, 'channels': {'email': 1, 'sms': 1}}
        """
        latest: dict = {}
        for i in sorted(self.intimations, key=lambda x: parse_time(x["at"])):
            latest[i["principal"]] = i
        notified = sum(1 for i in latest.values() if i["ok"])
        failed = sum(1 for i in latest.values() if not i["ok"])
        channels: dict = {}
        for i in latest.values():
            channels[i["channel"]] = channels.get(i["channel"], 0) + 1
        affected = self.affected_count if self.affected_count is not None else len(latest)
        return {
            "affected": affected,
            "notified": notified,
            "failed": failed,
            "pending": max(affected - notified - failed, 0),
            "channels": channels,
        }

    # ---- checklist -------------------------------------------------------
    def checklist(self, now) -> list:
        """One row per step: what to do, the rule, the target time and its state.

        State is `done`, `overdue`, `due soon` (under 6 hours left), `open`, or `n/a`.
        """
        now = parse_time(now)
        rows = []
        for key in ORDER:
            label, rule = MILESTONES[key]
            if key == "cert_in" and not self.cert_in_applicable:
                rows.append({"key": key, "label": label, "rule": rule, "due": None,
                             "kind": "n/a", "state": "n/a", "done_at": None})
                continue
            due, kind = None, "as soon as possible"
            if key in self.internal_hours:
                due = self.aware + timedelta(hours=self.internal_hours[key])
                kind = "internal target (not a legal limit)"
            elif key == "board_report":
                due, kind = self.board_report_deadline(), "legal deadline"
            elif key == "cert_in":
                due, kind = self.aware + timedelta(hours=CERT_IN_HOURS), "CERT-In deadline"
            done = self.done_at(key)
            if done:
                state = "done"
            elif due and now > due:
                state = "overdue"
            elif due and due - now <= timedelta(hours=6):
                state = "due soon"
            else:
                state = "open"
            rows.append({"key": key, "label": label, "rule": rule, "due": due,
                         "kind": kind, "state": state, "done_at": done})
        return rows

    def status_text(self, now) -> str:
        now = parse_time(now)
        left = self.time_left(now)
        if left.total_seconds() >= 0:
            h, rem = divmod(int(left.total_seconds()), 3600)
            head = f"{h}h {rem // 60}m left to file the detailed report with the Board"
        else:
            over = -left
            h, rem = divmod(int(over.total_seconds()), 3600)
            head = f"OVERDUE by {h}h {rem // 60}m: ask the Board in writing about an extension"
        lines = [f"Case {self.case_id}: aware at {_fmt(self.aware)}", head,
                 f"Deadline: {_fmt(self.board_report_deadline())}", ""]
        for r in self.checklist(now):
            due = _fmt(r["due"]) if r["due"] else "-"
            lines.append(f"[{r['state']:<8}] {r['label']}  ({r['rule']}; {r['kind']}: {due})")
        return "\n".join(lines)

    # ---- save and load ---------------------------------------------------
    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2, ensure_ascii=False)

    @classmethod
    def from_json(cls, text: str) -> "BreachCase":
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid breach case JSON: {exc.msg}") from exc
        if not isinstance(data, dict):
            raise ValueError("invalid breach case JSON: expected an object")
        try:
            return cls(**data)
        except TypeError as exc:
            raise ValueError(f"invalid breach case fields: {exc}") from exc

    def save(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as f:
            f.write(self.to_json())

    @classmethod
    def load(cls, path: str) -> "BreachCase":
        try:
            with open(path, encoding="utf-8") as f:
                return cls.from_json(f.read())
        except OSError as exc:
            raise ValueError(f"could not read breach case file {path!r}: {exc.strerror or exc}") from exc
