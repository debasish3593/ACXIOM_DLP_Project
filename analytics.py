from collections import Counter
from datetime import timedelta

def build(days, user, ExportEvent, Incident, utcnow):
    since = utcnow() - timedelta(days=days)
    q = ExportEvent.query.filter(ExportEvent.created_at >= since)
    if user.role != "Admin":
        q = q.filter(ExportEvent.username == user.username)
    ev = q.all()
    inc = Incident.query.filter(Incident.created_at >= since).all() if user.role == "Admin" else []
    labels = [(utcnow() - timedelta(days=i)).strftime("%d %b") for i in range(days - 1, -1, -1)]
    def daily(o):
        c = Counter(e.created_at.strftime("%d %b") for e in ev if e.outcome == o)
        return [c[d] for d in labels]
    def top(items):
        c = Counter(items).most_common(6)
        return {"labels": [k for k, _ in c], "values": [v for _, v in c]}
    sev = Counter(i.severity for i in inc)
    levels = ["Critical", "High", "Medium", "Low"]
    return {"labels": labels, "allowed": daily("ALLOWED"), "blocked": daily("BLOCKED"),
            "severity": {"labels": levels, "values": [sev[s] for s in levels]},
            "users": top(e.username for e in ev), "reports": top(e.report_key for e in ev),
            "totals": {"Export attempts": len(ev),
                       "Successful": sum(e.outcome == "ALLOWED" for e in ev),
                       "Blocked": sum(e.outcome == "BLOCKED" for e in ev),
                       "Incidents": len(inc), "Critical": sev["Critical"]}}
