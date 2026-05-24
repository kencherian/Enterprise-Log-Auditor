# Enterprise Log Auditor & Vulnerability Linker

An automated, real-time SIEM ingestion engine written in Python for native LAMP stack deployments. The engine processes system-level application logs asynchronously, identifies obfuscated attack vectors using customized token signatures, and commits structured security alerts to a hardened MySQL data layer.

## Architecture & Data Flow
1. **Ingestion:** Asynchronous log-tailing pipeline tracks `/var/log/apache2/access.log` using zero-blocking I/O pointers.
2. **Analysis:** Custom token-matching regular expressions evaluate inbound URIs for SQLi, LFI, and XSS anomalies, neutralizing basic encoding bypass attempts.
3. **Persistence:** Zero-Trust database access controls enforce privilege isolation. The application module communicates exclusively via local loopback (`127.0.0.1`) using an identity restricted solely to `INSERT` and `SELECT` actions.

## Live Telemetry Verification
```sql
mysql> SELECT * FROM enterprise_audit.security_alerts;
+----+---------------------+-----------+------------------+---------------+------------------------------------+----------+
| id | timestamp           | source_ip | log_source       | attack_type   | raw_payload                        | severity |
+----+---------------------+-----------+------------------+---------------+------------------------------------+----------+
|  1 | 2026-05-24 16:15:04 | 127.0.0.1 | Apache_Webserver | SQL Injection | /dashboard.php?user='20OR%20'1'='1 | HIGH     |
+----+---------------------+-----------+------------------+---------------+------------------------------------+----------+
