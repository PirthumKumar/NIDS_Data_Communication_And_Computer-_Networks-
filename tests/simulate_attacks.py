import socket
import time
from config import WHITELIST

TARGET = WHITELIST[1]
DELAY = 0.1

def simulate_port_scan():
    print("\n[TEST] Starting Port Scan simulation...")
    ports = range(1, 200)
    for port in ports:
        s = socket.socket()
        s.settimeout(0.3)
        s.connect_ex((TARGET, port))
        s.close()
        time.sleep(0.01)
    print("[TEST] Port Scan simulation complete")

def simulate_brute_force():
    print("\n[TEST] Starting Brute Force simulation...")
    target_ports = [22, 23, 3389, 21, 80, 443]
    for port in target_ports:
        for attempt in range(10):
            s = socket.socket()
            s.settimeout(0.3)
            s.connect_ex((TARGET, port))
            s.close()
            print(f"  Attempt {attempt + 1} on port {port}")
            time.sleep(DELAY)
    print("[TEST] Brute Force simulation complete.")

if __name__ == "__main__":
    print("=" * 50)
    print("NIDS Attack Simulation Test")
    print("Make sure main.py is running before proceeding!")
    print("=" * 50)

    input("\nPress Enter to start Port Scan simulation")
    simulate_port_scan()

    input("\nPress Enter to start Brute Force simulation")
    simulate_brute_force()

    print("\n[TEST] All simulations complete. Check your dashboard and alerts!")
