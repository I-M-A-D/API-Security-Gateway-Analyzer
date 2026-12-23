# Automated OWASP API Security Top 10 Compliance Report
**Generated (UTC):** 2026-12-23T11:39:14.186467+00:00  
**Target Gateway:** `http://127.0.0.1:8000`

## Executive Summary
Automated red-team sandbox simulations were executed to validate authentication controls, rate-limiting thresholds, and cryptographic password storage standards.

| OWASP API Category | Control Status | Validation Telemetry |
| :--- | :--- | :--- |
| API2:2023 Broken Authentication (Brute Force) | **MITIGATED** | Sliding-window IP throttling blocked attacker after 5 failed attempts. |
| API5:2023 Broken Function Level Authorization | **MITIGATED** | JWT role claims strictly enforced via RBAC dependency guard. |

## Cryptographic Remediation Guidelines (OWASP A02:2021)
* **Deprecated Algorithms (`MD5`, `SHA-256`):** Execute in `<0.01ms` per hash, leaving credentials vulnerable to offline GPU brute-force attacks.
* **Enforced Standard (`Argon2id` / `bcrypt`):** Configured with adaptive work factors (`cost=12`) and memory-hardening to increase attacker cracking cost by >10,000x.