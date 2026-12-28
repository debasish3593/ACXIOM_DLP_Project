"""Defensive endpoint scanner.

This module does NOT capture keyboard input, inspect typed content, or install hooks.
It reviews process metadata, common startup locations, and Windows Defender health.
Findings are heuristic indicators and must be investigated by an administrator.
"""
import os, platform, subprocess, json
import psutil

SUSPICIOUS_TERMS = (
    "keylog", "keystroke", "logger", "hookkey", "spyagent", "inputcapture"
)

def defender_health():
    if platform.system() != "Windows":
        return "Windows Defender check is Windows-only"
    command = [
        "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
        "Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,AntispywareEnabled | ConvertTo-Json -Compress"
    ]
    try:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=15, check=False)
        if completed.returncode != 0 or not completed.stdout.strip():
            return "Unable to query Defender (permissions or policy may restrict access)"
        data = json.loads(completed.stdout)
        if data.get("AntivirusEnabled") and data.get("RealTimeProtectionEnabled"):
            return "Enabled: Antivirus and real-time protection"
        return "Review required: one or more Defender protections are disabled"
    except Exception as exc:
        return f"Check unavailable: {type(exc).__name__}"

def scan_processes():
    findings = []
    for proc in psutil.process_iter(["pid", "name", "exe"]):
        try:
            info = proc.info
            name = (info.get("name") or "").lower()
            exe = info.get("exe") or ""
            haystack = name + " " + exe.lower()
            matches = [term for term in SUSPICIOUS_TERMS if term in haystack]
            if matches:
                findings.append({
                    "pid": int(info.get("pid") or 0),
                    "name": info.get("name") or "Unknown",
                    "exe": exe[:490],
                    "indicator": "Suspicious process name/path keyword: " + ", ".join(matches),
                    "risk": 65
                })
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return findings

def scan_startup_locations():
    paths = []
    if platform.system() == "Windows":
        for key in ("APPDATA", "PROGRAMDATA"):
            root = os.environ.get(key)
            if root:
                paths.append(os.path.join(root, r"Microsoft\Windows\Start Menu\Programs\Startup"))
    else:
        paths.extend([os.path.expanduser("~/.config/autostart"), "/etc/xdg/autostart"])
    hits = []
    for folder in paths:
        if os.path.isdir(folder):
            try:
                for filename in os.listdir(folder):
                    lower = filename.lower()
                    if any(term in lower for term in SUSPICIOUS_TERMS):
                        hits.append({"folder": folder, "filename": filename})
            except OSError:
                pass
    return hits

def scan_local_endpoint():
    process_findings = scan_processes()
    startup_hits = scan_startup_locations()
    for hit in startup_hits:
        process_findings.append({
            "pid": 0, "name": hit["filename"], "exe": hit["folder"],
            "indicator": "Suspicious keyword in startup item name; verify manually",
            "risk": 70
        })
    defender = defender_health()
    health = "Review" if process_findings or "Review required" in defender else "Healthy"
    return {
        "hostname": platform.node() or "Unknown endpoint",
        "platform": platform.platform(),
        "health": health,
        "defender": defender,
        "findings": process_findings
    }
