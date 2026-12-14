"""Command line: breach-72 init|status|checklist|log|notify|draft|timeline."""
from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone

from . import BreachCase, parse_time
from . import drafts

DRAFTS = {
    "principal": drafts.draft_principal_notice,
    "board-initial": drafts.draft_board_initial,
    "board-report": drafts.draft_board_report,
}


def _now(value):
    return parse_time(value) if value else datetime.now(timezone.utc)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="breach-72", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("init", help="create a case file")
    a.add_argument("file")
    a.add_argument("--id", required=True)
    a.add_argument("--aware", required=True, help="when you became aware, with timezone")

    for name in ("status", "checklist", "timeline"):
        b = sub.add_parser(name)
        b.add_argument("file")
        b.add_argument("--now", help="override the current time (ISO, with timezone)")

    c = sub.add_parser("log", help="add a timeline event")
    c.add_argument("file")
    c.add_argument("text")
    c.add_argument("--at", required=True)
    c.add_argument("--milestone", default="")
    c.add_argument("--by", default="")

    d = sub.add_parser("notify", help="record that a person was told")
    d.add_argument("file")
    d.add_argument("principal")
    d.add_argument("channel")
    d.add_argument("--at", required=True)
    d.add_argument("--failed", action="store_true")

    e = sub.add_parser("draft", help="print a draft message")
    e.add_argument("file")
    e.add_argument("which", choices=sorted(DRAFTS))

    args = p.parse_args(argv)
    try:
        if args.cmd == "init":
            BreachCase(args.id, args.aware).save(args.file)
            print(f"created {args.file}; edit it, then run: breach-72 status {args.file}")
            return 0

        case = BreachCase.load(args.file)
        if args.cmd == "status":
            print(case.status_text(_now(args.now)))
        elif args.cmd == "checklist":
            for r in case.checklist(_now(args.now)):
                print(f"{r['state']:<8} {r['key']:<14} {r['label']}")
        elif args.cmd == "timeline":
            for ev in case.timeline():
                print(f"{ev['at']}  {ev['text']}")
        elif args.cmd == "log":
            case.log(args.text, at=args.at, by=args.by, milestone=args.milestone)
            case.save(args.file)
        elif args.cmd == "notify":
            case.record_intimation(args.principal, args.channel, args.at, ok=not args.failed)
            case.save(args.file)
        elif args.cmd == "draft":
            print(DRAFTS[args.which](case))
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
