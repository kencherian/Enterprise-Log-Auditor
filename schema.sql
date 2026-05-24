-- Enterprise Log Auditor Schema
-- Target Environment: Native Linux / MySQL 8.0+
-- Security Blueprint: Zero-Trust Least Privilege Data Ingestion

CREATE DATABASE IF NOT EXISTS enterprise_audit;
USE enterprise_audit;

CREATE TABLE IF NOT EXISTS security_alerts (
    id INT AUTO_INCREMENT PRIMARY KEY,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    source_ip VARCHAR(45) NOT NULL,
    log_source VARCHAR(50) NOT NULL,
    attack_type VARCHAR(100) NOT NULL,
    raw_payload TEXT NOT NULL,
    severity ENUM('LOW', 'MEDIUM', 'HIGH', 'CRITICAL') NOT NULL,
    INDEX (source_ip),
    INDEX (attack_type)
);

-- Access Control Separation
CREATE USER IF NOT EXISTS 'log_auditor_user'@'127.0.0.1' IDENTIFIED BY 'Hardened_Password_2026!';
GRANT INSERT, SELECT ON enterprise_audit.* TO 'log_auditor_user'@'127.0.0.1';
FLUSH PRIVILEGES;
