import json
import re
import os
from collections import defaultdict

class LogIDS:
    def __init__(self, signatures_file="signatures.json", threshold=5):
        self.signatures = self.load_signatures(signatures_file)
        self.ip_tracker = defaultdict(int)
        self.threshold = threshold
        
    def load_signatures(self, file_path):
        """Loads attack signatures from a JSON file."""
        if not os.path.exists(file_path):
            print(f"[!] Signature file not found: {file_path}")
            return []
            
        try:
            with open(file_path, 'r') as f:
                data = json.load(f)
                return data.get("signatures", [])
        except Exception as e:
            print(f"[!] Error loading signatures: {e}")
            return []

    def analyze_line(self, line):
        """Checks a single log line against signatures and thresholds."""
        alerts = []
        ip = self.extract_ip(line)
        
        # 1. Signature-based Detection
        for sig in self.signatures:
            try:
                pattern = sig['pattern']
                if re.search(pattern, line):
                    alerts.append({
                        "signature_id": sig['id'],
                        "name": sig['name'],
                        "severity": sig['severity'],
                        "description": sig['description'],
                        "raw_log": line.strip()
                    })
            except re.error as e:
                print(f"[!] Invalid Regex in signature {sig['id']}: {e}")
        
        # 2. Stateful Analysis (Brute Force / Scan Detection)
        # Track 404 (Scan) and 401/403 (Auth Fail)
        if " 404 " in line or " 401 " in line or " 403 " in line:
            self.ip_tracker[ip] += 1
            if self.ip_tracker[ip] == self.threshold:
                alerts.append({
                    "signature_id": "2001",
                    "name": "Potential Brute Force / Scan",
                    "severity": "HIGH",
                    "description": f"IP {ip} exceeded error threshold ({self.threshold} errors).",
                    "raw_log": line.strip()
                })
                
        return alerts

    def extract_ip(self, line):
        """Extracts IP address from a log line (common format)."""
        # Simple regex for IPv4
        ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
        match = re.search(ip_pattern, line)
        return match.group(0) if match else "Unknown IP"

    def export_alerts(self, all_alerts, filename="ids_report.json"):
        """Exports gathered alerts to a JSON file."""
        try:
            with open(filename, 'w') as f:
                json.dump(all_alerts, f, indent=4)
            return True
        except Exception as e:
            print(f"[!] Export failed: {e}")
            return False

