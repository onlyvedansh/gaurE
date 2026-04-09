#!/usr/bin/env python3
import requests
import hashlib
import os
import sys
import time
from pathlib import Path
import base64

# Force UTF-8 encoding for standard output to avoid UnicodeEncodeError on Windows
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')

def get_file_hash(filepath, algorithm="sha256"):
    """Calculate file hash"""
    hash_obj = hashlib.new(algorithm)
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            hash_obj.update(chunk)
    return hash_obj.hexdigest()

def scan_file_with_virustotal(filepath, api_key):
    """Scan file using VirusTotal API"""
    print(f"[*] Scanning file: {filepath}")
    
    # Calculate file hash
    file_hash = get_file_hash(filepath)
    print(f"[*] File hash: {file_hash}")
    
    # Check if file has been scanned before
    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    headers = {"x-apikey": api_key}
    
    try:
        response = requests.get(url, headers=headers)
        
        if response.status_code == 200:
            # File exists in VirusTotal database
            result = response.json()
            attributes = result.get("data", {}).get("attributes", {})
            stats = attributes.get("last_analysis_stats", {})
            
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            undetected = stats.get("undetected", 0)
            harmless = stats.get("harmless", 0)
            
            print(f"\n[✓] Scan Results:")
            print(f"    Malicious: {malicious}")
            print(f"    Suspicious: {suspicious}")
            print(f"    Undetected: {undetected}")
            print(f"    Harmless: {harmless}")
            
            if malicious > 0:
                print(f"\n[!] WARNING: File detected as MALICIOUS by {malicious} antivirus engines!")
                # Get detailed results
                results = attributes.get("last_analysis_results", {})
                for engine, result in results.items():
                    if result.get("category") == "malicious":
                        print(f"    - {engine}: {result.get('result', 'Malicious')}")
            else:
                print(f"\n[✓] File appears to be SAFE")
                
        elif response.status_code == 404:
            # File not in database, upload it
            print("[*] File not found in VirusTotal database. Uploading for analysis...")
            upload_url = "https://www.virustotal.com/api/v3/files"
            
            with open(filepath, "rb") as f:
                files = {"file": (os.path.basename(filepath), f)}
                upload_response = requests.post(upload_url, headers=headers, files=files)
                
            if upload_response.status_code == 200:
                print("[✓] File uploaded successfully! Waiting for analysis...")
                time.sleep(15)  # Wait for analysis
                
                # Get analysis results
                analysis_id = upload_response.json().get("data", {}).get("id")
                analysis_url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
                
                for i in range(6):  # Try for 30 seconds
                    analysis_response = requests.get(analysis_url, headers=headers)
                    if analysis_response.status_code == 200:
                        attributes = analysis_response.json().get("data", {}).get("attributes", {})
                        stats = attributes.get("stats", {})
                        
                        if stats.get("completed", False):
                            # Analysis complete
                            malicious = stats.get("malicious", 0)
                            print(f"\n[✓] Analysis complete!")
                            print(f"    Malicious: {malicious}")
                            if malicious > 0:
                                print(f"[!] WARNING: File is MALICIOUS!")
                            else:
                                print(f"[✓] File appears to be SAFE")
                            break
                    
                    time.sleep(5)
            else:
                print(f"[✗] Upload failed: {upload_response.status_code}")
                
        else:
            print(f"[✗] API Error: {response.status_code}")
            print(response.text)
            
    except Exception as e:
        print(f"[✗] Error: {str(e)}")

def scan_url_with_virustotal(url, api_key):
    """Scan URL using VirusTotal API"""
    print(f"[*] Scanning URL: {url}")
    
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    vt_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    headers = {"x-apikey": api_key}
    
    try:
        response = requests.get(vt_url, headers=headers)
        
        if response.status_code == 200:
            result = response.json()
            attributes = result.get("data", {}).get("attributes", {})
            stats = attributes.get("last_analysis_stats", {})
            
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            
            print(f"\n[✓] URL Scan Results:")
            print(f"    Malicious: {malicious}")
            print(f"    Suspicious: {suspicious}")
            print(f"    Harmless: {stats.get('harmless', 0)}")
            
            if malicious > 0:
                print(f"\n[!] WARNING: URL is MALICIOUS!")
                # Get categories
                categories = attributes.get("categories", {})
                if categories:
                    print(f"    Categories: {categories}")
            else:
                print(f"\n[✓] URL appears to be SAFE")
                
        elif response.status_code == 404:
            # Submit URL for scanning
            print("[*] URL not found in database. Submitting for analysis...")
            submit_url = "https://www.virustotal.com/api/v3/urls"
            data = {"url": url}
            
            submit_response = requests.post(submit_url, headers=headers, data=data)
            
            if submit_response.status_code == 200:
                print("[✓] URL submitted successfully! Check results in a few minutes.")
            else:
                print(f"[✗] Submission failed: {submit_response.status_code}")
                
    except Exception as e:
        print(f"[✗] Error: {str(e)}")

def scan_directory(directory, api_key):
    """Scan all files in directory"""
    print(f"[*] Scanning directory: {directory}")
    
    malicious_files = []
    scanned = 0
    
    for filepath in Path(directory).rglob("*"):
        if filepath.is_file():
            scanned += 1
            print(f"[*] Scanning ({scanned}): {filepath}")
            
            file_hash = get_file_hash(str(filepath))
            url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
            headers = {"x-apikey": api_key}
            
            try:
                response = requests.get(url, headers=headers)
                if response.status_code == 200:
                    result = response.json()
                    stats = result.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                    malicious = stats.get("malicious", 0)
                    
                    if malicious > 0:
                        malicious_files.append((str(filepath), malicious))
                        print(f"    [!] MALICIOUS detected!")
                        
            except Exception as e:
                print(f"    Error: {str(e)}")
    
    print(f"\n[✓] Scan complete! Scanned {scanned} files.")
    if malicious_files:
        print(f"\n[!] Found {len(malicious_files)} malicious files:")
        for file, count in malicious_files:
            print(f"    - {file} ({count} detections)")
    else:
        print("[✓] No malicious files found!")

if __name__ == "__main__":
    if len(sys.argv) >= 3:
        mode = sys.argv[1]
        target = sys.argv[2]
        api_key = sys.argv[3] if len(sys.argv) > 3 else ""
        
        if mode == "file":
            scan_file_with_virustotal(target, api_key)
        elif mode == "url":
            scan_url_with_virustotal(target, api_key)
        elif mode == "dir":
            scan_directory(target, api_key)
        elif mode == "bulk_urls":
            urls = target.split("\n")
            for url in urls:
                if url.strip():
                    scan_url_with_virustotal(url.strip(), api_key)
                    print("-" * 50)
    else:
        print("Usage: python virus_scanner.py <file|url|dir> <target> <api_key>")