from scapy.all import sniff, IP, TCP, UDP
from database.db_handler import insert_packet
from datetime import datetime
import threading

from detection.rules import analyze_packet

stop_event = threading.Event()

def packet_handler(packet):
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        packet_size = len(packet)

        if TCP in packet:
            protocol = "TCP"
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
        elif UDP in packet:
            protocol = "UDP"
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
        else:
            protocol = "Other"
            src_port = None
            dst_port = None

        print(f"[{datetime.now().strftime('%H:%M:%S')}] [{protocol}] " 
              f"{src_ip}:{src_port} --> {dst_ip}:{dst_port} | {packet_size} bytes")

        insert_packet(src_ip, dst_ip, src_port, dst_port, protocol, packet_size)
        analyze_packet(src_ip, dst_port)

def start_capture(interface="Wi-Fi", packet_count=0):
    global stop_event
    stop_event.clear()

    print(f"Starting capture on interface: {interface}")

    sniff_thread = threading.Thread(
        target=lambda: sniff(
            iface=interface,
            prn=packet_handler,
            store=False,
            count=packet_count,
            stop_filter=lambda p: stop_event.is_set()
        )
    )
    sniff_thread.start()

    if packet_count > 0:
        sniff_thread.join()
        print("Capture complete.")
    else:
        print("Type 'stop' and press Enter to stop...\n")
        while True:
            cmd = input()
            if cmd.strip().lower() == 'stop':
                print("Stopping capture...")
                stop_event.set()
                sniff_thread.join()
                print("Capture stopped.")
                break


if __name__ == "__main__":
    start_capture()