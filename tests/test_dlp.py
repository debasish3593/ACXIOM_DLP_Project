import os, tempfile
os.environ["DATABASE_URL"] = "sqlite:///" + os.path.join(tempfile.mkdtemp(), "t.db")
from app import *
app = create_app()

def client(u, p):
    c = app.test_client(); c.post("/login", data={"username": u, "password": p}); return c

def export(c, n):
    return c.post("/reports/employee_directory/export", data={"row_count": n})

def test_limit_incident_audit_and_frequency():
    hr = client("rahul.hr", "Hr@12345")
    assert export(hr, 3).mimetype == "text/csv"
    assert export(hr, 4).status_code == 302
    with app.app_context():
        assert SecurityIncident.query.count() == 1
        assert AuditEvent.query.filter_by(action="REPORT_EXPORT_BLOCKED").count() == 1
    export(hr, 1); export(hr, 1)
    assert export(hr, 1).status_code == 302

def test_rbac_and_pages():
    hr, admin = client("rahul.hr", "Hr@12345"), client("admin", "Admin@123")
    assert hr.get("/audit").status_code == 403 and hr.get("/incidents").status_code == 403
    assert hr.post("/reports/vendor_payables/export", data={"row_count": 1}).status_code == 302
    for path in ["/dashboard", "/dashboard?days=7", "/reports", "/audit", "/incidents", "/policies", "/endpoints", "/settings", "/employees"]:
        assert admin.get(path).status_code == 200, path
    assert hr.get("/dashboard").status_code == 200

def test_user_policy_beats_role():
    with app.app_context():
        db.session.add(ExportPolicy(name="u", scope_type="USER", scope_value="rahul.hr", max_records=1)); db.session.commit()
        assert resolve_export_policy("employee_directory", User.query.filter_by(username="rahul.hr").first()).max_records == 1
