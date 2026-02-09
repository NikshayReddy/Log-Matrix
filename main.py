import argparse
import time
import sys
import os
from colorama import init, Fore, Style
from ids_core import LogIDS

init(autoreset=True)

def print_alert(alert, ip):
    severity_color = Fore.WHITE
    if alert['severity'] == "CRITICAL":
        severity_color = Fore.RED + Style.BRIGHT
    elif alert['severity'] == "HIGH":
        severity_color = Fore.RED
    elif alert['severity'] == "MEDIUM":
        severity_color = Fore.YELLOW
    elif alert['severity'] == "LOW":
        severity_color = Fore.BLUE
        
    print(f"{severity_color}[!] ALERT: {alert['name']} [{alert['severity']}]")
    print(f"{Fore.CYAN}    Source IP: {ip}")
    print(f"{Fore.WHITE}    Details: {alert['description']}")
    print(f"{Fore.LIGHTBLACK_EX}    Payload: {alert['raw_log']}")
    print("-" * 60)

def main():
    print(Fore.GREEN + r"""
    __                 __  ___      __       _     
   / /   ____  ____ _ /  |/  /___ _/ /______(_)  __
  / /   / __ \/ __ `// /|_/ / __ `/ __/ ___/ / |/_/
 / /___/ /_/ / /_/ // /  / / /_/ / /_/ /  / />  <  
/_____/\____/\__, //_/  /_/\__,_/\__/_/  /_/_/|_|  
            /____/                                 
    """ + Fore.WHITE + "    >> Log-Matrix: Advanced Log IDS <<\n")

    parser = argparse.ArgumentParser(description="Log-Matrix - Log-Based Intrusion Detection System")
    parser.add_argument("logfile", help="Path to the log file to analyze")
    parser.add_argument("--signatures", default="signatures.json", help="Path to signatures JSON file")
    parser.add_argument("--monitor", action="store_true", help="Real-time monitoring mode (tail -f)")
    parser.add_argument("--threshold", type=int, default=5, help="Alert threshold for Brute Force/Scan detection (default: 5)")
    parser.add_argument("--export", help="Export alerts to JSON file (e.g., report.json)")
    
    args = parser.parse_args()
    
    # Initialize Engine
    # Ensure we look for signatures in the script's directory if not absolute
    script_dir = os.path.dirname(os.path.abspath(__file__))
    sig_path = args.signatures
    if not os.path.isabs(sig_path):
        sig_path = os.path.join(script_dir, sig_path)
        
    ids = LogIDS(sig_path, threshold=args.threshold)
    
    if not ids.signatures:
        print(Fore.RED + "[!] No signatures loaded. Exiting.")
        sys.exit(1)

    print(Fore.YELLOW + f"[*] Loaded {len(ids.signatures)} detection rules.")
    
    if not os.path.exists(args.logfile):
        print(Fore.RED + f"[!] Log file not found: {args.logfile}")
        sys.exit(1)

    all_alerts = []

    # Mode 1: Real-time Monitoring
    if args.monitor:
        print(Fore.MAGENTA + f"[*] Monitoring {args.logfile} for suspicious activity... (Threshold: {args.threshold})")
        try:
            with open(args.logfile, 'r') as f:
                # Go to the end of the file
                f.seek(0, 2)
                
                while True:
                    line = f.readline()
                    if not line:
                        time.sleep(0.5)
                        continue
                        
                    alerts = ids.analyze_line(line)
                    ip = ids.extract_ip(line)
                    for alert in alerts:
                        print_alert(alert, ip)
                        all_alerts.append(alert)
                        
        except KeyboardInterrupt:
            print(Fore.YELLOW + "\n[*] Stopping Monitor.")
            
    # Mode 2: Static Analysis
    else:
        print(Fore.CYAN + f"[*] Analyzing {args.logfile}...")
        count = 0
        detected = 0
        
        try:
            with open(args.logfile, 'r') as f:
                for line in f:
                    count += 1
                    alerts = ids.analyze_line(line)
                    if alerts:
                        detected += 1
                        ip = ids.extract_ip(line)
                        for alert in alerts:
                            print_alert(alert, ip)
                            all_alerts.append(alert)
                            
        except Exception as e:
            print(Fore.RED + f"[!] Error reading file: {e}")

        print(Fore.WHITE + "=" * 60)
        print(Fore.GREEN + f"[*] Analysis Complete.")
        print(f"    Total Lines Scanned: {count}")
        print(f"    Threats Detected: {detected}")

    # Export Logic
    if args.export and all_alerts:
        if ids.export_alerts(all_alerts, args.export):
            print(Fore.CYAN + f"[+] Alerts exported to {args.export}")
        else:
            print(Fore.RED + "[!] Failed to export alerts.")

if __name__ == "__main__":
    main()

