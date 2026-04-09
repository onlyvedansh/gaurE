#!/usr/bin/env python3
import socket
import threading
import sys
import time
from datetime import datetime

# Force UTF-8 encoding for standard output to avoid UnicodeEncodeError on Windows
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')

log_file = "honeypot_log.txt"

def log_attack(ip, port, data):
    """Log attack attempt to file"""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    log_entry = f"[{timestamp}] ATTACK DETECTED from {ip}:{port}\n"
    if data:
        log_entry += f"    Data: {data[:200]}\n"
    
    with open(log_file, "a") as f:
        f.write(log_entry)
    
    print(log_entry.strip())

def handle_connection(client_socket, address):
    """Handle incoming connection to honeypot"""
    ip, port = address
    print(f"[!] Connection attempt from {ip}:{port}")
    
    try:
        # Receive data
        data = client_socket.recv(1024).decode('utf-8', errors='ignore')
        log_attack(ip, port, data)
        
        # Send fake response
        banner = "220 Fake FTP Server Ready\r\n"
        client_socket.send(banner.encode())
        
        # Log more if they send additional data
        while True:
            client_socket.settimeout(5)
            try:
                more_data = client_socket.recv(1024).decode('utf-8', errors='ignore')
                if more_data:
                    log_attack(ip, port, more_data)
                else:
                    break
            except socket.timeout:
                break
                
    except Exception as e:
        print(f"Error handling connection: {e}")
    finally:
        client_socket.close()

def start_honeypot(port):
    """Start honeypot listener on specified port"""
    print(f"[*] Starting honeypot on port {port}")
    print(f"[*] Logging to {log_file}")
    
    with open(log_file, "w") as f:
        f.write(f"Honeypot started at {datetime.now()}\n")
        f.write(f"Listening on port {port}\n")
        f.write("-" * 50 + "\n")
    
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    
    try:
        server.bind(("0.0.0.0", port))
        server.listen(100)
        print(f"[✓] Honeypot listening on port {port}")
        
        while True:
            client, address = server.accept()
            thread = threading.Thread(target=handle_connection, args=(client, address))
            thread.daemon = True
            thread.start()
            
    except KeyboardInterrupt:
        print("\n[*] Shutting down honeypot...")
    except Exception as e:
        print(f"[✗] Error: {e}")
    finally:
        server.close()

if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "start":
        port = int(sys.argv[2])
        start_honeypot(port)
    else:
        print("Usage: python honeypot.py start <port>")