# SmartDLP 2.0
## Intelligent ERP Data Loss Prevention and Endpoint Threat Detection
## Website Link:- https://smartdlp-demo.onrender.com

A local educational prototype demonstrating:
- Role-based access to synthetic ERP employee/payroll data.
- DLP policy enforcement on application-mediated CSV exports.
- Export audit events and incident management.
- Defensive endpoint checks: process metadata, common startup folder names,
  and Windows Defender health status.
- Illustrative Microsoft Dynamics 365 Business Central AL objects.

> Safety and scope: This project does not record keystrokes, capture passwords,
> install keyboard hooks, or covertly monitor users. Endpoint findings are heuristic
> indicators, not proof of malware. Use only on devices you own or are authorized to assess.

## Requirements
- Windows 10/11 recommended for the Defender health check.
- Python 3.10 or newer.
- VS Code.
- Internet access for initial Python package installation and Bootstrap CDN.

## Run in VS Code (Windows PowerShell)
1. Extract the ZIP.
2. Open the `SmartDLP_2_0` folder in VS Code.
3. Open Terminal > New Terminal.
4. Create and activate a virtual environment:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
```

If script activation is blocked for this terminal only:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

5. Install dependencies:
```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

6. Optional: copy `.env.example` to `.env` and set a strong SECRET_KEY.
7. Start:
```powershell
python run.py
```
8. Open http://127.0.0.1:5000

The database `instance/smartdlp.db` is created automatically on first run.

## Demo accounts
| Role | Username | Password |
|---|---|---|
| Administrator | admin | Admin@123 |
| HR | rahul.hr | Hr@12345 |
| Finance | amit.finance | Fin@12345 |
| Sales | priya.sales | Sales@12345 |
| Inventory | neha.inventory | Inv@12345 |

Change demo passwords and SECRET_KEY before any deployment. These credentials are for local demonstration only.

## Demonstration flow
1. Sign in as `rahul.hr`.
2. Open Employee & Payroll and try CSV export. The demo DLP threshold is 3 records.
3. Observe the block and incident.
4. Sign in as `admin`, inspect Security Incidents and Audit Logs.
5. Open Endpoint Protection and run a local endpoint scan.
6. Review endpoint health, Defender status and any heuristic findings.
7. Resolve an incident as the administrator.

## DLP implementation notes
- This prototype enforces DLP only for exports performed through its own Flask route.
- It does not intercept every export path in Windows, Business Central, email, USB,
  browsers, or other applications.
- Employee records are fictional; bank values are masked placeholders.
- Admin can update the demonstration export threshold under DLP Policies.

## Endpoint detection notes
- Uses `psutil` to enumerate process name, PID and executable path.
- Checks common per-user and all-users startup folders for suspicious name keywords.
- Queries Windows Defender status through a read-only PowerShell command.
- Does not inspect keyboard input, keystrokes, clipboard contents, passwords, or message content.
- A keyword match may be a false positive. Validate process signatures, file hashes,
  reputation and Defender/EDR telemetry before taking action.
- The local scan runs only when an authenticated user clicks the scan button.

## Business Central integration sample
See `business_central/AL/`. These are illustrative AL objects for an incident table,
enums and list page. They are not connected to the local Flask database and do not
enforce tenant-wide DLP. A real integration needs a Business Central sandbox,
OAuth app registration, API permissions, AL deployment, and a secured API bridge.

## Suggested future enhancements
- Device agent with authenticated HTTPS reporting and explicit enrollment.
- Microsoft Defender for Endpoint integration using approved APIs/licensing.
- Business Central API integration in a sandbox.
- MFA, CSRF protection, rate limiting, password reset, and production-grade authorization.
- Unit tests, migrations, centralized logging, and secret management.

## Troubleshooting
- `py` not recognized: install Python and enable "Add Python to PATH".
- `ModuleNotFoundError`: activate `.venv` and run `pip install -r requirements.txt`.
- Defender query unavailable: run PowerShell with appropriate permissions or use a managed endpoint.
- Port 5000 busy: change the port in `run.py`.


## Professional workspace UI (2.0.1)
- Collapsible desktop navigation rail expands on hover or keyboard focus.
- Active navigation state, role-aware menu visibility and responsive mobile layout.
- Per-user appearance preferences: Corporate Blue, Midnight, Forest and Slate Light.
- Theme selection is saved to the user's profile in SQLite.
- Existing SQLite databases are upgraded automatically with a `theme` column.
- Appearance settings do not grant or change security permissions.

## Suggested company operating procedure
1. **Access provisioning:** administrator creates or approves a user and assigns the least-privilege role.
2. **Policy ownership:** administrator reviews export thresholds with the data owner before enabling a policy.
3. **Monitoring:** authorized operator runs endpoint checks on an approved device.
4. **Triage:** security administrator reviews each indicator, validates evidence and records a disposition.
5. **Incident closure:** only an administrator resolves an incident after documenting the review.
6. **Audit review:** administrator periodically reviews blocked exports, policy changes and incident actions.
7. **Offboarding:** disable the account and rotate any shared demo credentials before handing over the environment.

This procedure is a project workflow recommendation, not a certified corporate compliance framework.

## Enterprise-style reporting and export governance (upgrade)

The Reports & Exports workspace now includes seven role-aware report types:

- Employee Directory (HR / Admin)
- Payroll Summary (HR / Finance / Admin)
- Sales Order Register (Sales / Admin)
- Inventory Stock Report (Inventory / Admin)
- Vendor Payables (Finance / Admin)
- Security Audit Report (Admin)
- Incident Register (Admin)

All business records in the additional report packs are deterministic synthetic demo data. They are not real customer, vendor or employee records. Payroll figures outside the employee master are illustrative calculations for demonstrating report controls, not statutory payroll calculations.

### Configurable export policies

Administrators can create policies in **DLP Policies** with these controls:

- Report scope: one report or all reports (`*`).
- Policy scope: individual user, role, or global.
- Maximum rows allowed in a single export.
- Maximum successful exports during a rolling time window.
- Time-window length in minutes.
- Enabled / disabled state.

Policy precedence is: matching individual-user policy, then matching role policy, then global policy. Within the same scope, a report-specific policy takes precedence over a wildcard policy. The export engine checks the row limit and the user's recent successful export count before returning a CSV. A blocked attempt is written to the export ledger, added to the audit trail, and creates a High-severity DLP incident. Failed attempts do not consume the successful-export quota.

### Demonstrating a blocked export

1. Sign in as `rahul.hr` (`Hr@12345`).
2. Open **Reports & Exports** and export **Employee Directory**. The seeded HR policy allows at most 3 rows; the demo directory has 5 rows, so the export is blocked.
3. Open **Incident Centre** to review the generated suspicious bulk-export incident.
4. Sign in as `admin` (`Admin@123`). Open **DLP Policies** and change the HR policy's row threshold to 5 (or create a user-specific policy for `rahul.hr`).
5. Sign in as HR again and retry. The export should now pass the row threshold, subject to the frequency limit.
6. Repeatedly export until the configured rolling-window limit is reached; the next attempt is blocked and logged.

### Important implementation boundary

Enforcement applies to CSV exports initiated through SmartDLP's authenticated application routes. It does not intercept direct database access, operating-system file copies, browser downloads from unrelated systems, or native exports inside an unintegrated Business Central tenant. The AL files remain illustrative integration examples; a real Business Central deployment would require a published extension, permission design, and server-side integration. For production use, replace demo credentials, set a strong `SECRET_KEY`, add CSRF protection, use a managed database, and deploy behind HTTPS with appropriate monitoring and backup controls.


## User-selected row counts and DLP enforcement

On the Reports & Dashboards page, a user selects the exact number of rows to download.
The page displays the effective per-export allowance for that user (individual policy,
then role policy, then global policy). The browser's input maximum is only a convenience:
the Flask export route validates the submitted count again on the server.

If the requested row count exceeds the effective policy limit, SmartDLP denies the CSV,
records the requested count in the export ledger, creates a DLP security incident, and
shows a blocking warning. The export-frequency policy is also enforced. Users cannot
increase their own policy limit from the report page; an authorised administrator must
change the policy under DLP Policies.

Demo: sign in as `rahul.hr`, open Reports & Dashboards, choose Employee Directory,
and request 4 rows. The default HR policy allows 3 rows, so the request is blocked and
logged. Request 3 rows to receive a CSV containing exactly 3 data rows.

## Demo data and tests
`python seed_demo.py` adds synthetic history. `pip install pytest` then `python -m pytest`.
Audit and Incidents are now Admin only.
