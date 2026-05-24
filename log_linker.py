import os
import re
import time
import mysql.connector

# Absolute target path on your Ubuntu VirtualBox
APACHE_LOG = "/var/log/apache2/access.log"

# Zero-Trust Database Configuration
DB_CONFIG = {
    'user': 'log_auditor_user',
    'password': 'Hardened_Password_2026!',
    'host': '127.0.0.1',
    'database': 'enterprise_audit'
}

# Optimized Regex Signatures targeting obfuscated attack vectors
SQLI_SIGNATURES = re.compile(r"(UNION\s+SELECT|SELECT.*FROM|'20OR|'0x|'\s*OR\s*|\bOR\b\s+['\d]+\s*=\s*['\d]+|%27%20OR%20)", re.IGNORECASE)
XSS_SIGNATURES = re.compile(r"(<script>|%3Cscript%3E|javascript:|onerror=|onload=)", re.IGNORECASE)
LFI_SIGNATURES = re.compile(r"(\.\./\.\./|\.\.\\\.\.\\|/etc/passwd)", re.IGNORECASE)

def dispatch_alert(ip, attack_type, payload, severity):
    """Establishes connection to MySQL and inserts structured telemetry."""
    try:
        conn = mysql.connector.connect(**DB_CONFIG)
        cursor = conn.cursor()
        
        query = """INSERT INTO security_alerts (source_ip, log_source, attack_type, raw_payload, severity) 
                   VALUES (%s, %s, %s, %s, %s)"""
        
        cursor.execute(query, (ip, 'Apache_Webserver', attack_type, payload, severity))
        conn.commit()
        print(f"[!] THREAT DETECTED & LOGGED: {attack_type} from {ip} [{severity}]")
        
    except mysql.connector.Error as err:
        print(f"[-] Database Error: {err}")
    finally:
        if 'conn' in locals() and conn.is_connected():
            cursor.close()
            conn.close()

def evaluate_line(line):
    """Parses standard Apache lines and extracts data cleanly."""
    # Matches Common Log Format: IP - - [Date] "METHOD /PATH HTTP/X.X" STATUS
    match = re.match(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}).*?\"[A-Z]+\s+(.*?)\s+HTTP", line)
    
    if match:
        ip_address, URI_path = match.groups()
        
        # Test against threat signatures
        if SQLI_SIGNATURES.search(URI_path):
            dispatch_alert(ip_address, 'SQL Injection', URI_path, 'HIGH')
        elif LFI_SIGNATURES.search(URI_path):
            dispatch_alert(ip_address, 'Local File Inclusion (LFI)', URI_path, 'CRITICAL')
        elif XSS_SIGNATURES.search(URI_path):
            dispatch_alert(ip_address, 'Cross-Site Scripting (XSS)', URI_path, 'HIGH')

def engine_loop():
    """Asynchronously tails the log file, mimicking SIEM ingestion."""
    print(f"[+] SIEM Pipeline Engine Active. Monitoring: {APACHE_LOG}")
    
    if not os.path.exists(APACHE_LOG):
        print(f"[-] Operational Failure: {APACHE_LOG} does not exist. Ensure Apache is running.")
        return

    with open(APACHE_LOG, "r") as f:
        # Jump directly to the current end of the file to ignore historic data
        f.seek(0, os.SEEK_END)
        
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.2)  # Low CPU overhead polling loop
                continue
            evaluate_line(line)

if __name__ == "__main__":
    engine_loop()
