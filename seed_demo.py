"""Deterministic demonstration history. Safe to re-run; never deletes data."""
import random
from datetime import timedelta
from app import *

app = create_app()
with app.app_context():
    if AuditEvent.query.filter_by(action="DEMO_SEED").first():
        raise SystemExit("Demo data already present.")
    r = random.Random(7)
    for i in range(6, 56):
        dept = ["HR", "Finance", "Sales", "Inventory"][i % 4]
        db.session.add(EmployeeRecord(employee_no=f"DEMO{i:03d}", name=f"Demo Employee {i}", department=dept,
            salary=r.randrange(30000, 90000, 500), bank_account="XXXX-DEMO", email=f"demo{i}@example.test"))
    own = {"rahul.hr": "employee_directory", "amit.finance": "payroll_summary",
           "priya.sales": "sales_orders", "neha.inventory": "inventory_stock"}
    for n in range(100):
        u = User.query.filter_by(username=r.choice(list(own))).first()
        if not u:
            continue
        key, p = own[u.username], None
        p = resolve_export_policy(key, u)
        if not p:
            continue
        blocked = n % 3 == 0
        count = p.max_records + r.randint(1, 20) if blocked else r.randint(1, p.max_records)
        at = utcnow() - timedelta(days=n % 30, hours=2 + r.randint(0, 8))
        why = f"[DEMO] Requested {count}; limit {p.max_records}" if blocked else "[DEMO] Within configured policy"
        db.session.add(ExportEvent(username=u.username, role=u.role, report_key=key, requested_records=count,
            outcome="BLOCKED" if blocked else "ALLOWED", reason=why, policy_id=p.id, created_at=at))
        db.session.add(AuditEvent(username=u.username, action="REPORT_EXPORT_BLOCKED" if blocked else "REPORT_EXPORT",
            details=f"{key}: {why}", outcome="BLOCKED" if blocked else "SUCCESS", created_at=at))
        if blocked:
            db.session.add(SecurityIncident(category="DLP", severity=r.choice(["Critical", "High", "High", "Medium", "Low"]),
                title="[DEMO] Over-limit export blocked", description=f"{u.username}: {why}",
                status=r.choice(["Open", "Open", "Resolved"]), created_at=at))
    db.session.add(AuditEvent(username="System", action="DEMO_SEED", details="Synthetic demonstration history added"))
    db.session.commit()
    print("Demo data added.")
