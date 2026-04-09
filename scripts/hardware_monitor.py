#!/usr/bin/env python3
import sys
import subprocess
import platform

def get_camera_processes():
    """Get processes using camera on different OS"""
    os_name = platform.system()
    processes = []
    
    if os_name == "Windows":
        try:
            # Check for camera access on Windows
            result = subprocess.run(['powershell', '-Command', 
                'Get-Process | Where-Object {$_.MainWindowTitle -ne ""} | Select-Object Name, Id'],
                capture_output=True, text=True)
            # This is simplified - real camera detection requires Windows API
            processes.append("Camera access monitoring requires additional permissions")
        except:
            processes.append("Unable to detect camera processes")
            
    elif os_name == "Darwin":  # macOS
        try:
            # Check for processes that might use camera
            result = subprocess.run(['lsof', '/dev/video0'], 
                                   capture_output=True, text=True)
            if result.stdout:
                for line in result.stdout.split('\n')[1:]:
                    if line.strip():
                        parts = line.split()
                        if len(parts) >= 2:
                            processes.append(f"{parts[0]} (PID: {parts[1]})")
        except:
            processes.append("No camera access detected")
            
    else:  # Linux
        try:
            result = subprocess.run(['lsof', '/dev/video*'], 
                                   capture_output=True, text=True)
            if result.stdout:
                for line in result.stdout.split('\n')[1:]:
                    if line.strip():
                        parts = line.split()
                        if len(parts) >= 2:
                            processes.append(f"{parts[0]} (PID: {parts[1]})")
        except:
            processes.append("No camera access detected")
    
    return processes if processes else ["No applications currently using camera"]

def get_microphone_processes():
    """Get processes using microphone on different OS"""
    os_name = platform.system()
    processes = []
    
    if os_name == "Windows":
        try:
            processes.append("Microphone monitoring requires additional permissions")
        except:
            processes.append("Unable to detect microphone processes")
            
    elif os_name == "Darwin":  # macOS
        try:
            # Check for audio input processes
            result = subprocess.run(['lsof', '/dev/audio*'], 
                                   capture_output=True, text=True)
            if result.stdout:
                for line in result.stdout.split('\n')[1:]:
                    if line.strip():
                        parts = line.split()
                        if len(parts) >= 2:
                            processes.append(f"{parts[0]} (PID: {parts[1]})")
        except:
            processes.append("No microphone access detected")
            
    else:  # Linux
        try:
            result = subprocess.run(['lsof', '/dev/snd/*'], 
                                   capture_output=True, text=True)
            if result.stdout:
                for line in result.stdout.split('\n')[1:]:
                    if 'pcm' in line:
                        parts = line.split()
                        if len(parts) >= 2:
                            processes.append(f"{parts[0]} (PID: {parts[1]})")
        except:
            processes.append("No microphone access detected")
    
    return processes if processes else ["No applications currently using microphone"]

if __name__ == "__main__":
    if len(sys.argv) >= 2:
        device = sys.argv[1]
        
        if device == "camera":
            processes = get_camera_processes()
            print("=== Camera Access Monitor ===")
            for proc in processes:
                print(f"  • {proc}")
                
        elif device == "microphone":
            processes = get_microphone_processes()
            print("=== Microphone Access Monitor ===")
            for proc in processes:
                print(f"  • {proc}")