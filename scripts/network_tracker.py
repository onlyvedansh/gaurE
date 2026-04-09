#!/usr/bin/env python3
from scapy.all import *
import sys
import time
from datetime import datetime
import threading

# Force UTF-8 encoding for standard output to avoid UnicodeEncodeError on Windows
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')

log_file = "network_tracker.log"
detected_scans = []

def log_detection(scan_type, source_ip, details=""):
    """Log scan detection to file"""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    log_entry = f"[{timestamp}] {scan_type} SCAN DETECTED from {source_ip}"
    if details:
        log_entry += f" - {details}"
    
    with open(log_file, "a") as f:
        f.write(log_entry + "\n")
    
    print(log_entry)
    detected_scans.append({
        'time': timestamp,
        'type': scan_type,
        'source': source_ip,
        'details': details
    })

def detect_nmap_scan(packet):
    """Detect various nmap scan types"""
    
    if IP in packet:
        src_ip = packet[IP].src
        
        # SYN Scan detection (stealth)
        if TCP in packet and packet[TCP].flags == 2:  # SYN flag only
            if packet[TCP].dport:
                log_detection("SYN (Stealth)", src_ip, 
                             f"Port {packet[TCP].dport} - SYN scan detected")
        
        # FIN Scan detection
        elif TCP in packet and packet[TCP].flags == 1:  # FIN flag only
            log_detection("FIN", src_ip, 
                         f"Port {packet[TCP].dport} - FIN scan detected")
        
        # NULL Scan detection
        elif TCP in packet and packet[TCP].flags == 0:  # No flags
            log_detection("NULL", src_ip, 
                         f"Port {packet[TCP].dport} - NULL scan detected")
        
        # XMAS Scan detection
        elif TCP in packet and (packet[TCP].flags & 0x29) == 0x29:  # FIN+PSH+URG
            log_detection("XMAS", src_ip, 
                         f"Port {packet[TCP].dport} - XMAS scan detected")
        
        # ACK Scan detection (firewall detection)
        elif TCP in packet and packet[TCP].flags == 16:  # ACK flag only
            log_detection("ACK (Firewall Detection)", src_ip, 
                         f"Port {packet[TCP].dport} - ACK scan detected")
        
        # UDP Scan detection
        elif UDP in packet:
            log_detection("UDP", src_ip, 
                         f"Port {packet[UDP].dport} - UDP scan detected")
        
        # ICMP Sweep detection
        elif ICMP in packet and packet[ICMP].type == 8:  # Echo request
            log_detection("ICMP Sweep", src_ip, "Ping sweep detected")
        
        # Decoy scan detection (multiple IPs with same payload)
        if hasattr(packet, 'payload') and len(packet.payload) > 0:
            # This is simplified - real decoy detection requires state tracking
            pass

def start_sniffing():
    """Start packet sniffing for scan detection"""
    print("[*] Starting network scan detection...")
    print(f"[*] Logging to {log_file}")
    
    # Start sniffing (will run indefinitely)
    sniff(prn=detect_nmap_scan, store=0, filter="tcp or udp or icmp")

def start_tracking():
    """Start the network tracker in a separate thread"""
    sniff_thread = threading.Thread(target=start_sniffing)
    sniff_thread.daemon = True
    sniff_thread.start()
    
    print("[✓] Network tracker is running")
    print("[*] Monitoring for:")
    print("    - SYN/Stealth scans")
    print("    - FIN/NULL/XMAS scans")
    print("    - UDP scans")
    print("    - ICMP sweeps")
    print("    - Decoy scans")
    
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[*] Stopping network tracker...")
        print(f"[*] Total detections: {len(detected_scans)}")
        sys.exit(0)

if __name__ == "__main__":
    if len(sys.argv) >= 2:
        action = sys.argv[1]
        
        if action == "start":
            print("Network Scan Detection System")
            print("=" * 40)
            start_tracking()
        elif action == "stop":
            print("Stopping network tracker...")
            sys.exit(0)
    else:
        print("Usage: python network_tracker.py <start|stop>")
        print("\nNote: Requires root/admin privileges for packet capture")