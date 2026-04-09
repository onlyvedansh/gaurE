#!/usr/bin/env python3
import psutil
import sys
import os
import hashlib
import requests

# Force UTF-8 encoding for standard output to avoid UnicodeEncodeError on Windows
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')

def list_processes():
    """List all running processes"""
    processes = []
    for proc in psutil.process_iter(['pid', 'name', 'cpu_percent', 'memory_info', 'status']):
        try:
            pinfo = proc.info
            mem_mb = pinfo['memory_info'].rss / 1024 / 1024 if pinfo['memory_info'] else 0
            processes.append({
                'pid': pinfo['pid'],
                'name': pinfo['name'],
                'cpu': pinfo['cpu_percent'],
                'memory': f"{mem_mb:.1f}",
                'status': pinfo['status']
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    
    return processes

def get_process_hash(process_name):
    """Get hash of process executable"""
    try:
        for proc in psutil.process_iter(['pid', 'name', 'exe']):
            if proc.info['name'] == process_name and proc.info['exe']:
                with open(proc.info['exe'], 'rb') as f:
                    return hashlib.sha256(f.read()).hexdigest()
    except:
        pass
    return None

def scan_process_with_virustotal(process_name, api_key):
    """Scan process executable with VirusTotal"""
    print(f"[*] Scanning process: {process_name}")
    
    process_hash = get_process_hash(process_name)
    if not process_hash:
        print(f"[!] Could not get hash for {process_name}")
        return
    
    url = f"https://www.virustotal.com/api/v3/files/{process_hash}"
    headers = {"x-apikey": api_key}
    
    try:
        response = requests.get(url, headers=headers)
        if response.status_code == 200:
            result = response.json()
            stats = result.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            malicious = stats.get("malicious", 0)
            
            if malicious > 0:
                print(f"[!] ALERT: {process_name} is MALICIOUS! ({malicious} detections)")
                return "MALICIOUS"
            else:
                print(f"[✓] {process_name} appears legitimate")
                return "SAFE"
        else:
            print(f"[?] {process_name} not found in VirusTotal database")
            return "UNKNOWN"
    except Exception as e:
        print(f"[✗] Error scanning {process_name}: {str(e)}")
        return "ERROR"

def kill_process(pid):
    """Terminate a process by PID"""
    try:
        process = psutil.Process(int(pid))
        process.terminate()
        print(f"[✓] Process {pid} terminated successfully")
        return True
    except Exception as e:
        print(f"[✗] Failed to terminate process {pid}: {str(e)}")
        return False

if __name__ == "__main__":
    if len(sys.argv) >= 2:
        action = sys.argv[1]
        
        if action == "list":
            processes = list_processes()
            for proc in processes:
                # Output format for Java parser: PROC:PID|NAME|CPU|MEM|STATUS
                print(f"PROC:{proc['pid']}|{proc['name']}|{proc['cpu']}|{proc['memory']}|{proc['status']}")
                
        elif action == "scan_all" and len(sys.argv) >= 3:
            api_key = sys.argv[2]
            processes = list_processes()
            print(f"[*] Scanning {len(processes)} processes...")
            
            suspicious = []
            for proc in processes[:20]:  # Limit to first 20 for API rate limits
                result = scan_process_with_virustotal(proc['name'], api_key)
                if result == "MALICIOUS":
                    suspicious.append(proc['name'])
            
            if suspicious:
                print(f"\n[!] Found {len(suspicious)} suspicious processes:")
                for proc in suspicious:
                    print(f"    - {proc}")
            else:
                print("\n[✓] No malicious processes detected")
                
        elif action == "kill" and len(sys.argv) >= 3:
            pid = sys.argv[2]
            kill_process(pid)
    else:
        print("Usage: python process_monitor.py <list|scan_all|kill> [api_key] [pid]")