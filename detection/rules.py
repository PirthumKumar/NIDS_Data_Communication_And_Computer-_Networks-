from database.db_handler import insert_alert
from datetime import datetime, timedelta
from config import WHITELIST, PORT_SCAN_THRESHOLD, BRUTE_FORCE_THRESHOLD, BRUTE_FORCE_PORTS, COOLDOWN_SECONDS, PORT_SCAN_WINDOW
from alerts.alert_manager import trigger_alert

port_scan_tracker = {} # {src_ip: {"ports": set(), "first_seen": datetime}}
brute_force_tracker = {} # {src_ip: [timestamps]}
alert_cooldown = {} # {(src_ip, attack_type): last_alert_datetime}

def should_alert(src_ip, attack_type):
    # Prevent duplicate alerts for same IP and attack type within cooldown period
    key = (src_ip, attack_type)
    now = datetime.now()
    if key in alert_cooldown:
        if now - alert_cooldown[key] < timedelta(seconds=COOLDOWN_SECONDS):
            return False
    alert_cooldown[key] = now
    return True

def analyze_packet(src_ip, dst_port):
    # print(f"[DEBUG] Analyzing: {protocol} {src_ip} --> {dst_ip}:{dst_port}")
    detect_port_scan(src_ip, dst_port)
    detect_brute_force(src_ip, dst_port)
    detect_unknown_ip(src_ip)

def detect_port_scan(src_ip, dst_port):
    if dst_port is None:
        return

    now = datetime.now()

    if src_ip not in port_scan_tracker:
        port_scan_tracker[src_ip] = {"ports": set(), "first_seen": now}

    tracker = port_scan_tracker[src_ip]

    # Reset window if PORT_SCAN_WINDOW seconds have passed
    if now - tracker["first_seen"] > timedelta(seconds=PORT_SCAN_WINDOW):
        port_scan_tracker[src_ip] = {"ports": set(), "first_seen": now}

    tracker["ports"].add(dst_port)

    # print(f"[DEBUG PORT SCAN] {src_ip} → unique ports so far: {len(tracker['ports'])}")

    # Fire alert if unique port count exceeds threshold
    if len(tracker["ports"]) >= PORT_SCAN_THRESHOLD:
        if should_alert(src_ip, "Port Scan"):
            details = f"Scanned {len(tracker['ports'])} unique ports in 60s: {tracker['ports']}"
            print(f"[ALERT] Port Scan detected from {src_ip}")
            insert_alert(src_ip, "Port Scan", "HIGH", details)
            trigger_alert(src_ip, "Port Scan", "HIGH", details)
        port_scan_tracker[src_ip] = {"ports": set(), "first_seen": now}

def detect_brute_force(src_ip, dst_port):
    # print(f"[DEBUG BRUTE FORCE ENTRY] {src_ip} port {dst_port}")
    if dst_port not in BRUTE_FORCE_PORTS:
        return

    now = datetime.now()

    if src_ip not in brute_force_tracker:
        brute_force_tracker[src_ip] = []

    brute_force_tracker[src_ip].append(now)

    # Keep only attempts within the last 2 minutes
    brute_force_tracker[src_ip] = [
        t for t in brute_force_tracker[src_ip]
        if now - t <= timedelta(minutes=2)
    ]

    # print(f"[DEBUG BRUTE FORCE] {src_ip} → attempts on port {dst_port}: {len(brute_force_tracker[src_ip])}")

    # Fire alert if attempts exceed threshold within the time window
    if len(brute_force_tracker[src_ip]) >= BRUTE_FORCE_THRESHOLD:
        if should_alert(src_ip, "Brute Force"):
            details = f"{len(brute_force_tracker[src_ip])} attempts on port {dst_port} in 2 minutes"
            print(f"[ALERT] Brute Force detected from {src_ip} on port {dst_port}")
            insert_alert(src_ip, "Brute Force", "CRITICAL", details)
            trigger_alert(src_ip, "Brute Force", "CRITICAL", details)
        brute_force_tracker[src_ip] = []

def detect_unknown_ip(src_ip):
    if src_ip not in WHITELIST:
        if should_alert(src_ip, "Unknown IP"):
            details = f"Traffic from unknown IP: {src_ip}"
            print(f"[ALERT] Unknown IP detected: {src_ip}")
            insert_alert(src_ip, "Unknown IP", "LOW", details)
            trigger_alert(src_ip, "Unknown IP", "LOW", details)