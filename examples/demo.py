"""Run: python examples/demo.py  (from the repo root, with PYTHONPATH=src)"""
from breach_72 import BreachCase, draft_board_initial, draft_principal_notice

case = BreachCase("INC-2027-001", "2027-06-01T09:00:00+05:30",
                  nature="A storage bucket holding signup data was publicly readable",
                  occurred_at="2027-05-30T22:00:00+05:30",
                  extent="About 1,200 users: names and email addresses",
                  location="Cloud storage bucket (signup exports)",
                  likely_impact="Phishing risk for affected users",
                  affected_count=1200)
case.log("Bucket locked", at="2027-06-01T09:20:00+05:30", milestone="contain")
case.record_intimation("user-1", "email", "2027-06-01T12:00:00+05:30")

print(case.status_text("2027-06-01T13:00:00+05:30"))
print()
for row in case.checklist("2027-06-01T13:00:00+05:30"):
    print(f"{row['state']:<9} {row['label']}")
print()
print(draft_board_initial(case))
print(draft_principal_notice(case))
