import os
from datetime import datetime, timezone
from flask import Flask, render_template, request, redirect, url_for, flash, jsonify, abort
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv

load_dotenv()
db = SQLAlchemy()
login_manager = LoginManager()
login_manager.login_view = "login"

def utcnow():
    return datetime.now(timezone.utc)

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(30), nullable=False, default="Employee")
    department = db.Column(db.String(50), default="General")
    theme = db.Column(db.String(20), nullable=False, default="corporate")
    def set_password(self, password):
        self.password_hash = generate_password_hash(password)
    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

class EmployeeRecord(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    employee_no = db.Column(db.String(30), unique=True, nullable=False)
    name = db.Column(db.String(100), nullable=False)
    department = db.Column(db.String(50), nullable=False)
    salary = db.Column(db.Integer, nullable=False)
    bank_account = db.Column(db.String(40), nullable=False)
    email = db.Column(db.String(120), nullable=False)

class DLPPolicy(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    data_type = db.Column(db.String(50), nullable=False)
    max_export = db.Column(db.Integer, nullable=False, default=3)
    enabled = db.Column(db.Boolean, default=True)

class ExportPolicy(db.Model):
    """Scoped export policy: user overrides role, role overrides global."""
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    report_key = db.Column(db.String(60), nullable=False, default="*")
    scope_type = db.Column(db.String(20), nullable=False, default="ROLE")  # USER, ROLE, GLOBAL
    scope_value = db.Column(db.String(80), nullable=False, default="*")
    max_records = db.Column(db.Integer, nullable=False, default=100)
    max_exports = db.Column(db.Integer, nullable=False, default=5)
    window_minutes = db.Column(db.Integer, nullable=False, default=60)
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    updated_at = db.Column(db.DateTime(timezone=True), default=utcnow, onupdate=utcnow)

class ExportEvent(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), nullable=False, index=True)
    role = db.Column(db.String(30), nullable=False)
    report_key = db.Column(db.String(60), nullable=False, index=True)
    requested_records = db.Column(db.Integer, nullable=False)
    outcome = db.Column(db.String(20), nullable=False, index=True)
    reason = db.Column(db.String(300), default="")
    policy_id = db.Column(db.Integer, nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, index=True)

class AuditEvent(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), nullable=False)
    action = db.Column(db.String(100), nullable=False)
    details = db.Column(db.Text, default="")
    outcome = db.Column(db.String(30), default="INFO")
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow)

class Endpoint(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    hostname = db.Column(db.String(150), unique=True, nullable=False)
    platform = db.Column(db.String(150), default="")
    last_seen = db.Column(db.DateTime(timezone=True), default=utcnow)
    health_status = db.Column(db.String(30), default="Unknown")
    defender_status = db.Column(db.String(100), default="Not checked")

class SecurityIncident(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    category = db.Column(db.String(50), nullable=False)
    severity = db.Column(db.String(20), nullable=False)
    title = db.Column(db.String(180), nullable=False)
    description = db.Column(db.Text, default="")
    source = db.Column(db.String(100), default="SmartDLP")
    status = db.Column(db.String(30), default="Open")
    assigned_to = db.Column(db.String(80), default="")
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow)
    resolved_at = db.Column(db.DateTime(timezone=True), nullable=True)

class ProcessFinding(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    hostname = db.Column(db.String(150), nullable=False)
    process_name = db.Column(db.String(180), nullable=False)
    process_id = db.Column(db.Integer, nullable=False)
    executable = db.Column(db.String(500), default="")
    indicator = db.Column(db.String(250), nullable=False)
    risk_score = db.Column(db.Integer, default=0)
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow)

@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))

def log_event(action, details="", outcome="INFO"):
    db.session.add(AuditEvent(username=current_user.username if current_user.is_authenticated else "System",
                              action=action, details=details, outcome=outcome))
    db.session.commit()

def create_app():
    app = Flask(__name__)
    app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", "dev-only-change-me")
    app.config["SQLALCHEMY_DATABASE_URI"] = os.getenv("DATABASE_URL", "sqlite:///smartdlp.db")
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
    app.config["DEBUG"] = os.getenv("FLASK_DEBUG", "0") == "1"
    os.makedirs(app.instance_path, exist_ok=True)
    db.init_app(app)
    login_manager.init_app(app)

    with app.app_context():
        db.create_all()
        # Lightweight migration for users upgrading an earlier SmartDLP 2.0 database.
        from sqlalchemy import inspect, text
        columns = [column["name"] for column in inspect(db.engine).get_columns("user")]
        if "theme" not in columns:
            with db.engine.begin() as connection:
                connection.execute(text(
                    "ALTER TABLE user ADD COLUMN theme VARCHAR(20) NOT NULL DEFAULT 'corporate'"
                ))
        seed_data()
        seed_export_policies()

    @app.route("/")
    def home():
        if current_user.is_authenticated:
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            user = User.query.filter_by(username=request.form.get("username", "").strip()).first()
            if user and user.check_password(request.form.get("password", "")):
                login_user(user)
                log_event("LOGIN", "Successful login", "SUCCESS")
                return redirect(url_for("dashboard"))
            flash("Invalid username or password.", "danger")
        return render_template("login.html")

    @app.route("/logout")
    @login_required
    def logout():
        log_event("LOGOUT", "User logged out")
        logout_user()
        return redirect(url_for("login"))

    @app.route("/dashboard")
    @login_required
    def dashboard():
        import analytics
        days = 7 if request.args.get("days") == "7" else 30
        extra = {"Users": User.query.count(), "Endpoints": Endpoint.query.count(),
                 "Active policies": ExportPolicy.query.filter_by(enabled=True).count()} if current_user.role == "Admin" else {}
        return render_template("dashboard.html", days=days, extra=extra,
            data=analytics.build(days, current_user, ExportEvent, SecurityIncident, utcnow))

    @app.route("/reports")
    @login_required
    def reports():
        catalog = report_catalog()
        visible = [r for r in catalog if current_user.role == "Admin" or current_user.role in r["roles"]]
        recent = (ExportEvent.query if current_user.role == "Admin" else ExportEvent.query.filter_by(username=current_user.username)).order_by(ExportEvent.created_at.desc()).limit(12).all()
        # Show each signed-in user's effective row limit beside every report.
        policy_limits = {}
        for report in visible:
            policy = resolve_export_policy(report["key"], current_user)
            policy_limits[report["key"]] = policy.max_records if policy else 0
        return render_template("reports.html", reports=visible, recent=recent,
                               policy_limits=policy_limits)

    @app.route("/reports/<report_key>/export", methods=["POST"])
    @login_required
    def export_report(report_key):
        import csv, io
        from flask import Response
        report = next((r for r in report_catalog() if r["key"] == report_key), None)
        if not report:
            abort(404)
        if current_user.role != "Admin" and current_user.role not in report["roles"]:
            record_export_event(report_key, 0, "BLOCKED", "Role is not authorised", None)
            create_incident("DLP", "High", "Unauthorised report export blocked",
                f"{current_user.username} ({current_user.role}) attempted to export {report['title']}.")
            flash("DLP blocked this export: your role is not authorised for this report.", "danger")
            return redirect(url_for("reports"))
        rows = report["data"]()
        policy = resolve_export_policy(report_key, current_user)
        if policy is None:
            record_export_event(report_key, 0, "BLOCKED", "No active export policy", None)
            create_incident("DLP", "High", "Export blocked: no active policy",
                f"No active export policy matched {current_user.username} for {report_key}.")
            flash("DLP blocked export because no active policy applies. Contact an administrator.", "danger")
            return redirect(url_for("reports"))

        # The user chooses a row count; the server independently enforces policy.
        raw_count = request.form.get("row_count", "").strip()
        try:
            requested_count = int(raw_count)
        except (TypeError, ValueError):
            requested_count = 0
        if requested_count < 1 or requested_count > len(rows):
            reason = f"Invalid row selection. Choose between 1 and {len(rows)} available rows."
            record_export_event(report_key, max(0, requested_count), "BLOCKED", reason, policy.id)
            create_incident("DLP", "Medium", "Invalid report export request",
                f"{current_user.username} submitted an invalid row count for {report['title']}: {raw_count!r}.")
            log_event("REPORT_EXPORT_BLOCKED", f"{report_key}: {reason}", "BLOCKED")
            flash(f"DLP BLOCKED: {reason} The attempt was recorded for security review.", "danger")
            return redirect(url_for("reports"))

        from datetime import timedelta
        cutoff = utcnow() - timedelta(minutes=policy.window_minutes)
        recent_count = ExportEvent.query.filter(
            ExportEvent.username == current_user.username,
            ExportEvent.outcome == "ALLOWED",
            ExportEvent.created_at >= cutoff).count()
        reason = ""
        if requested_count > policy.max_records:
            reason = f"Requested {requested_count} records; your {current_user.role} role is allowed up to {policy.max_records} rows per export."
        elif recent_count >= policy.max_exports:
            reason = f"Export frequency limit reached: {policy.max_exports} allowed per {policy.window_minutes} minutes."
        if reason:
            record_export_event(report_key, requested_count, "BLOCKED", reason, policy.id)
            create_incident("DLP", "High", "Suspicious bulk export blocked",
                f"User {current_user.username} attempted {report['title']}. {reason} Export was denied and logged.")
            log_event("REPORT_EXPORT_BLOCKED", f"{report_key}: {reason}", "BLOCKED")
            flash(f"DLP BLOCKED: {reason} A security incident has been created.", "danger")
            return redirect(url_for("reports"))
        selected_rows = rows[:requested_count]
        record_export_event(report_key, requested_count, "ALLOWED", "Within configured policy", policy.id)
        log_event("REPORT_EXPORT", f"{report_key}: {requested_count} rows; policy {policy.name}", "SUCCESS")
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(report["columns"])
        writer.writerows(selected_rows)
        return Response(output.getvalue(), mimetype="text/csv", headers={
            "Content-Disposition": f"attachment; filename={report_key}_report.csv"})

    @app.route("/employees")
    @login_required
    def employees():
        if current_user.role not in ("Admin", "HR", "Finance"):
            abort(403)
        rows = EmployeeRecord.query.order_by(EmployeeRecord.employee_no).all()
        return render_template("employees.html", employees=rows)

    @app.route("/export/employees")
    @login_required
    def export_employees():
        # Legacy bookmark now routes through the central report catalogue and policy engine.
        return redirect(url_for("reports"))

    @app.route("/policies", methods=["GET", "POST"])
    @login_required
    def policies():
        if current_user.role != "Admin":
            abort(403)
        if request.method == "POST":
            policy = DLPPolicy.query.get_or_404(int(request.form["policy_id"]))
            policy.max_export = max(1, min(10000, int(request.form["max_export"])))
            policy.enabled = request.form.get("enabled") == "on"
            db.session.commit()
            log_event("POLICY_UPDATED", f"{policy.name}: max export {policy.max_export}")
            flash("Policy updated.", "success")
        return render_template("policies.html", policies=DLPPolicy.query.all(), export_policies=ExportPolicy.query.order_by(ExportPolicy.scope_type, ExportPolicy.name).all(), report_keys=[r["key"] for r in report_catalog()])

    @app.route("/policies/export", methods=["POST"])
    @login_required
    def save_export_policy():
        if current_user.role != "Admin":
            abort(403)
        policy_id = request.form.get("policy_id", "").strip()
        if policy_id:
            policy = ExportPolicy.query.get_or_404(int(policy_id))
        else:
            policy = ExportPolicy(name="New export policy")
            db.session.add(policy)
        scope_type = request.form.get("scope_type", "ROLE").upper()
        if scope_type not in ("USER", "ROLE", "GLOBAL"):
            abort(400)
        policy.name = request.form.get("name", "Export policy").strip()[:120] or "Export policy"
        policy.report_key = request.form.get("report_key", "*")
        policy.scope_type = scope_type
        policy.scope_value = "*" if scope_type == "GLOBAL" else request.form.get("scope_value", "*").strip()
        policy.max_records = max(1, min(100000, int(request.form.get("max_records", 100))))
        policy.max_exports = max(1, min(10000, int(request.form.get("max_exports", 5))))
        policy.window_minutes = max(1, min(10080, int(request.form.get("window_minutes", 60))))
        policy.enabled = request.form.get("enabled") == "on"
        db.session.commit()
        log_event("EXPORT_POLICY_SAVED", f"{policy.name}: {policy.scope_type} {policy.scope_value}; {policy.max_records} records; {policy.max_exports}/{policy.window_minutes}m", "SUCCESS")
        flash("Export policy saved successfully.", "success")
        return redirect(url_for("policies"))

    @app.route("/incidents")
    @login_required
    def incidents():
        if current_user.role != "Admin":
            abort(403)
        return render_template("incidents.html", incidents=SecurityIncident.query.order_by(SecurityIncident.created_at.desc()).all())

    @app.route("/incidents/<int:incident_id>/resolve", methods=["POST"])
    @login_required
    def resolve_incident(incident_id):
        if current_user.role != "Admin":
            abort(403)
        incident = SecurityIncident.query.get_or_404(incident_id)
        incident.status = "Resolved"
        incident.assigned_to = current_user.username
        incident.resolved_at = utcnow()
        db.session.commit()
        log_event("INCIDENT_RESOLVED", f"Incident #{incident.id} resolved")
        flash("Incident marked as resolved.", "success")
        return redirect(url_for("incidents"))

    @app.route("/endpoints")
    @login_required
    def endpoints():
        return render_template("endpoints.html", endpoints=Endpoint.query.order_by(Endpoint.last_seen.desc()).all(),
                               findings=ProcessFinding.query.order_by(ProcessFinding.created_at.desc()).limit(30).all())

    @app.route("/endpoint/scan", methods=["POST"])
    @login_required
    def endpoint_scan():
        from security_scanner import scan_local_endpoint
        result = scan_local_endpoint()
        host = result["hostname"]
        endpoint = Endpoint.query.filter_by(hostname=host).first()
        if not endpoint:
            endpoint = Endpoint(hostname=host)
            db.session.add(endpoint)
        endpoint.platform = result["platform"]
        endpoint.last_seen = utcnow()
        endpoint.health_status = result["health"]
        endpoint.defender_status = result["defender"]
        for finding in result["findings"]:
            exists = ProcessFinding.query.filter_by(hostname=host, process_id=finding["pid"],
                    indicator=finding["indicator"]).first()
            if not exists:
                db.session.add(ProcessFinding(hostname=host, process_name=finding["name"],
                    process_id=finding["pid"], executable=finding["exe"],
                    indicator=finding["indicator"], risk_score=finding["risk"]))
                create_incident("Endpoint", "High" if finding["risk"] >= 70 else "Medium",
                    "Suspicious process indicator detected",
                    f'{finding["name"]} (PID {finding["pid"]}): {finding["indicator"]}. This is an indicator for review, not proof of malware.',
                    source=host)
        db.session.commit()
        log_event("ENDPOINT_SCAN", f"{host}: {len(result['findings'])} findings", "WARNING" if result["findings"] else "SUCCESS")
        flash(f"Endpoint scan completed. {len(result['findings'])} suspicious indicator(s) require review.", "warning" if result["findings"] else "success")
        return redirect(url_for("endpoints"))

    @app.route("/audit")
    @login_required
    def audit():
        if current_user.role != "Admin":
            abort(403)
        return render_template("audit.html", events=AuditEvent.query.order_by(AuditEvent.created_at.desc()).limit(200).all())

    @app.route("/settings", methods=["GET", "POST"])
    @login_required
    def settings():
        allowed_themes = {"corporate", "midnight", "forest", "light"}
        if request.method == "POST":
            selected = request.form.get("theme", "corporate")
            if selected not in allowed_themes:
                flash("Please select a valid appearance theme.", "danger")
            else:
                current_user.theme = selected
                db.session.commit()
                log_event("APPEARANCE_UPDATED", f"User selected {selected} theme", "SUCCESS")
                flash("Your appearance preference has been saved.", "success")
            return redirect(url_for("settings"))
        return render_template("settings.html", selected_theme=current_user.theme)

    @app.route("/api/health")
    def api_health():
        return jsonify({"status": "ok", "application": "SmartDLP 2.0"})

    @app.errorhandler(403)
    def forbidden(_):
        return render_template("error.html", code=403, message="You do not have permission to access this resource."), 403

    return app

def create_incident(category, severity, title, description, source="SmartDLP"):
    db.session.add(SecurityIncident(category=category, severity=severity, title=title,
                                    description=description, source=source))
    db.session.commit()

def record_export_event(report_key, count, outcome, reason, policy_id):
    db.session.add(ExportEvent(username=current_user.username, role=current_user.role,
        report_key=report_key, requested_records=count, outcome=outcome,
        reason=reason, policy_id=policy_id))
    db.session.commit()

def resolve_export_policy(report_key, user):
    # Specific user policy wins, then role, then global. Report-specific wins over wildcard.
    candidates = ExportPolicy.query.filter_by(enabled=True).filter(
        ExportPolicy.report_key.in_([report_key, "*"])).all()
    def rank(p):
        scope = 3 if p.scope_type == "USER" and p.scope_value == user.username else (2 if p.scope_type == "ROLE" and p.scope_value == user.role else (1 if p.scope_type == "GLOBAL" else 0))
        report = 1 if p.report_key == report_key else 0
        return (scope, report, p.id)
    applicable = [p for p in candidates if (p.scope_type == "USER" and p.scope_value == user.username) or (p.scope_type == "ROLE" and p.scope_value == user.role) or p.scope_type == "GLOBAL"]
    return max(applicable, key=rank) if applicable else None

def report_catalog():
    # Deterministic synthetic ERP data. No real customer or employee information is used.
    employees = [[r.employee_no, r.name, r.department, r.salary, r.email] for r in EmployeeRecord.query.order_by(EmployeeRecord.employee_no).all()]
    sales = [[f"SO-{i:04d}", f"Customer {i:02d}", ["North", "South", "East", "West"][i % 4], 12000 + i * 1735, ["Open", "Released", "Invoiced"][i % 3]] for i in range(1, 31)]
    inventory = [[f"ITM-{i:04d}", ["Laptop", "Monitor", "Keyboard", "Router", "Printer"][i % 5], ["Electronics", "IT Accessories"][i % 2], 8 + (i * 7) % 90, 900 + i * 115] for i in range(1, 26)]
    finance = [[f"INV-{i:04d}", f"Vendor {i:02d}", 5000 + i * 2190, ["Paid", "Pending", "Overdue"][i % 3], f"2026-{(i%12)+1:02d}-15"] for i in range(1, 26)]
    payroll = [[r.employee_no, r.name, r.department, r.salary, round(r.salary * .12, 2), round(r.salary * .08, 2), round(r.salary * 1.20, 2)] for r in EmployeeRecord.query.order_by(EmployeeRecord.employee_no).all()]
    audit = [[e.username, e.action, e.outcome, e.details, e.created_at.strftime("%Y-%m-%d %H:%M:%S") if e.created_at else ""] for e in AuditEvent.query.order_by(AuditEvent.created_at.desc()).limit(100).all()]
    incidents = [[i.id, i.category, i.severity, i.title, i.status, i.source] for i in SecurityIncident.query.order_by(SecurityIncident.created_at.desc()).limit(100).all()]
    return [
        {"key":"employee_directory","title":"Employee Directory","description":"Employee master, department and contact listing.","category":"HR","roles":["HR","Admin"],"columns":["Employee No","Name","Department","Salary","Email"],"data":lambda:employees},
        {"key":"payroll_summary","title":"Payroll Summary","description":"Gross pay and illustrative deduction summary.","category":"HR / Finance","roles":["HR","Finance","Admin"],"columns":["Employee No","Name","Department","Basic Pay","Illustrative Tax","Illustrative Deduction","Gross Estimate"],"data":lambda:payroll},
        {"key":"sales_orders","title":"Sales Order Register","description":"Synthetic order register by region, value and status.","category":"Sales","roles":["Sales","Admin"],"columns":["Order No","Customer","Region","Order Value","Status"],"data":lambda:sales},
        {"key":"inventory_stock","title":"Inventory Stock Report","description":"Synthetic item catalogue, stock quantities and unit values.","category":"Inventory","roles":["Inventory","Admin"],"columns":["Item No","Item Name","Category","Quantity","Unit Value"],"data":lambda:inventory},
        {"key":"vendor_payables","title":"Vendor Payables","description":"Synthetic vendor invoices and payment status.","category":"Finance","roles":["Finance","Admin"],"columns":["Invoice No","Vendor","Amount","Status","Due Date"],"data":lambda:finance},
        {"key":"security_audit","title":"Security Audit Report","description":"Recent application actions and policy outcomes.","category":"Security","roles":["Admin"],"columns":["User","Action","Outcome","Details","Timestamp"],"data":lambda:audit},
        {"key":"incident_register","title":"Incident Register","description":"Security incidents, severity and investigation status.","category":"Security","roles":["Admin"],"columns":["Incident ID","Category","Severity","Title","Status","Source"],"data":lambda:incidents},
    ]

def seed_export_policies():
    if ExportPolicy.query.count() == 0:
        defaults = [
            ExportPolicy(name="HR employee export limit", report_key="employee_directory", scope_type="ROLE", scope_value="HR", max_records=3, max_exports=3, window_minutes=60),
            ExportPolicy(name="Finance payroll export limit", report_key="payroll_summary", scope_type="ROLE", scope_value="Finance", max_records=10, max_exports=5, window_minutes=60),
            ExportPolicy(name="Sales report limit", report_key="sales_orders", scope_type="ROLE", scope_value="Sales", max_records=15, max_exports=5, window_minutes=60),
            ExportPolicy(name="Inventory report limit", report_key="inventory_stock", scope_type="ROLE", scope_value="Inventory", max_records=15, max_exports=5, window_minutes=60),
            ExportPolicy(name="Global default export limit", report_key="*", scope_type="GLOBAL", scope_value="*", max_records=10, max_exports=5, window_minutes=60),
            ExportPolicy(name="Admin security reporting", report_key="*", scope_type="ROLE", scope_value="Admin", max_records=1000, max_exports=100, window_minutes=60),
        ]
        db.session.add_all(defaults)
        db.session.commit()

def seed_data():
    if User.query.count() == 0:
        accounts = [
            ("admin", "Admin@123", "Admin", "IT"),
            ("rahul.hr", "Hr@12345", "HR", "HR"),
            ("amit.finance", "Fin@12345", "Finance", "Finance"),
            ("priya.sales", "Sales@12345", "Sales", "Sales"),
            ("neha.inventory", "Inv@12345", "Inventory", "Inventory"),
        ]
        for username, password, role, dept in accounts:
            u = User(username=username, role=role, department=dept)
            u.set_password(password)
            db.session.add(u)
    if EmployeeRecord.query.count() == 0:
        samples = [
            ("EMP001", "Rahul Sharma", "HR", 42000, "XXXX-XXXX-1001", "rahul@example.test"),
            ("EMP002", "Amit Das", "Finance", 51000, "XXXX-XXXX-1002", "amit@example.test"),
            ("EMP003", "Priya Bora", "Sales", 39000, "XXXX-XXXX-1003", "priya@example.test"),
            ("EMP004", "Neha Singh", "Inventory", 36000, "XXXX-XXXX-1004", "neha@example.test"),
            ("EMP005", "Arjun Roy", "HR", 47000, "XXXX-XXXX-1005", "arjun@example.test"),
        ]
        for row in samples:
            db.session.add(EmployeeRecord(employee_no=row[0], name=row[1], department=row[2],
                salary=row[3], bank_account=row[4], email=row[5]))
    if DLPPolicy.query.count() == 0:
        db.session.add(DLPPolicy(name="Employee and Payroll Protection",
            data_type="Employee/Payroll", max_export=3, enabled=True))
        db.session.add(DLPPolicy(name="Customer Data Protection",
            data_type="Customer/CRM", max_export=10, enabled=True))
    db.session.commit()
