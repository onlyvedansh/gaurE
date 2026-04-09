#!/usr/bin/env python3
import subprocess
import sys
import json
import os

# Force UTF-8 encoding for standard output to avoid UnicodeEncodeError on Windows
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')

def run_nmap_scan(target, scan_type, options, os_type):
    """Execute nmap scan with given parameters"""
    
    # Build nmap command
    cmd = ["nmap"]
    
    # Add scan type options
    if scan_type == "Quick Scan":
        cmd.extend(["-T4", "-F"])
    elif scan_type == "Full Port Scan":
        cmd.extend(["-p-"])
    elif scan_type == "OS Detection":
        cmd.extend(["-O"])
    elif scan_type == "Service Version":
        cmd.extend(["-sV"])
    elif scan_type == "Stealth Scan":
        cmd.extend(["-sS"])
    elif scan_type == "UDP Scan":
        cmd.extend(["-sU"])
    elif scan_type == "Aggressive Scan":
        cmd.extend(["-A"])
    elif scan_type == "Script Scan":
        cmd.extend(["-sC"])
    elif scan_type == "Firewall Detection":
        cmd.extend(["-sA", "-Pn"])
    elif scan_type == "Vulnerability Scan":
        cmd.extend(["--script", "vuln"])
    
    # Add custom options
    if options:
        cmd.extend(options.split())
    
    # Add target
    cmd.append(target)
    
    print(f"[*] Running: {' '.join(cmd)}")
    print(f"[*] Scanning {target}...")
    print("-" * 60)
    
    try:
        # Execute nmap
        process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        
        # Stream output
        for line in process.stdout:
            print(line.strip())
        
        process.wait()
        
        if process.returncode == 0:
            print("\n[✓] Scan completed successfully!")
        else:
            print(f"\n[✗] Scan failed with error code: {process.returncode}")
            
    except FileNotFoundError:
        print("[✗] Nmap not found! Please install nmap first.")
        print("    - Windows: https://nmap.org/download.html")
        print("    - macOS: brew install nmap")
        print("    - Linux: sudo apt-get install nmap")
    except Exception as e:
        print(f"[✗] Error: {str(e)}")

if __name__ == "__main__":
    if len(sys.argv) >= 4:
        target = sys.argv[1]
        scan_type = sys.argv[2]
        options = sys.argv[3]
        os_type = sys.argv[4] if len(sys.argv) > 4 else "Unknown"
        
        run_nmap_scan(target, scan_type, options, os_type)
    else:
        print("Usage: python network_scanner.py <target> <scan_type> <options> <os_type>")