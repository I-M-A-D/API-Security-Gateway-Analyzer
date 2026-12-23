# API Security Gateway & Automated Log Anomaly Analyzer #



A full-stack API (Application Programming Interface) security gateway and auditing dashboard built with Python and JavaScript. It protects backend endpoints against unauthorized access and credential attacks while giving security analysts real-time visibility into suspicious traffic, password storage strength and generates actionable compliance reports mapping broken
authentication and API vulnerabilities directly to (Open Worldwide Application Security Project) OWASP Top 10 remediation guidelines for compilance.



# How it works :

```text
[Incoming API Request]
         │
         ▼
[Security Gateway Middleware] ──(IP in blocklist?)──> [429 IP Throttled + Log Event]
         │ (Allowed)
         ▼
[JWT & RBAC Inspector] ──(Valid token & role?)──> [401 / 403 Blocked + Log Event]
         │ (Authorized)
         ▼
[Protected API Endpoints] ──> [MySQL / SQLite Security Audit Log]
                                       │
                                       ▼
                        [Live Web Dashboard & OWASP Report]
```

# How to run locally :

1. *Clone the repository:*
   ```bash
   git clone https://github.com
   cd api-security-gateway-analyzer
   ```

2. *Create a virtual environment & install dependencies:*
   ```bash
   python -m venv .venv
   # Windows:
   .venv\Scripts\activate
   # Mac/Linux:
   source .venv/bin/activate

   pip install -r requirements.txt
   ```

3. *Start the Security Gateway & Dashboard:*
   ```bash
   uvicorn app:app --reload
   ```
   
Open **`http://127.0.0.1:8000`** in your browser to view the dashboard.

5. *Run the Attack Simulator & Generate OWASP Report:*
   Open a second terminal window (with `.venv` activated) and run:
   ```bash
   python attack_simulator.py
   ```
   
Refresh the browser dashboard to see the live brute-force alerts appear and inspect the newly generated "OWASP_Compliance_Report.md" in your project directory.



<img width="1920" height="1080" alt="Screenshot (1388)" src="https://github.com/user-attachments/assets/61380601-7536-4d5e-9a71-7b917208042d" />
<img width="1920" height="1080" alt="Screenshot (1386)" src="https://github.com/user-attachments/assets/d14bf907-c8bc-433a-a210-ddb30ab2470c" />
<img width="1920" height="1080" alt="Screenshot (1389)" src="https://github.com/user-attachments/assets/5f05749d-1aad-4536-a4be-b07f5824e4bb" />
<img width="1920" height="1080" alt="Screenshot (1387)" src="https://github.com/user-attachments/assets/bf264359-1e41-4435-b24c-5bd91339ccab" />

