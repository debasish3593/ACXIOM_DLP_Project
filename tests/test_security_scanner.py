from security_scanner import scan_processes, scan_startup_locations

def test_scanner_returns_list():
    assert isinstance(scan_processes(), list)

def test_startup_scan_returns_list():
    assert isinstance(scan_startup_locations(), list)
