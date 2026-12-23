import os
import time
import hashlib
import sqlite3
from datetime import datetime, timedelta, timezone
from collections import defaultdict
from typing import Optional

import jwt
import bcrypt
from argon2 import PasswordHasher
import mysql.connector
from fastapi import FastAPI, Request, HTTPException, Depends, Header
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

app = FastAPI(title="API Security Gateway & Automated Log Anomaly Analyzer", version="1.0.0")

SECRET_KEY = os.getenv("JWT_SECRET", "super-secret-mnc-interview-key-2026")
ALGORITHM = "HS256"
ph = PasswordHasher()

# Rate Limiting & IP Throttling State (5 failed attempts in 60s -> 60s block)
FAILED_ATTEMPTS = defaultdict(list)
BLOCKED_IPS = {}
RATE_LIMIT_WINDOW = 60
MAX_ATTEMPTS = 5
BLOCK_DURATION = 60

# Database Layer: MySQL with Automatic SQLite Fallback
def get_db_connection():
    mysql_host = os.getenv("MYSQL_HOST", "").strip()
    if mysql_host:
        try:
            conn = mysql.connector.connect(
                host=mysql_host,
                user=os.getenv("MYSQL_USER", "root"),
                password=os.getenv("MYSQL_PASSWORD", ""),
                database=os.getenv("MYSQL_DB", "api_security_db")
            )
            return conn, "mysql"
        except Exception:
            pass
    conn = sqlite3.connect("security_audit.db", check_same_thread=False)
    return conn, "sqlite"

def init_db():
    conn, db_type = get_db_connection()
    cursor = conn.cursor()
    if db_type == "mysql":
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS security_logs (
                id INT AUTO_INCREMENT PRIMARY KEY,
                timestamp VARCHAR(64),
                ip_address VARCHAR(45),
                endpoint VARCHAR(128),
                status_code INT,
                anomaly_type VARCHAR(64),
                details TEXT
            )
        """)
    else:
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS security_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                ip_address TEXT,
                endpoint TEXT,
                status_code INTEGER,
                anomaly_type TEXT,
                details TEXT
            )
        """)
    conn.commit()
    conn.close()

init_db()

def log_security_event(ip: str, endpoint: str, status_code: int, anomaly_type: str, details: str):
    conn, db_type = get_db_connection()
    cursor = conn.cursor()
    ts = datetime.now(timezone.utc).isoformat()
    placeholder = "%s" if db_type == "mysql" else "?"
    query = f"INSERT INTO security_logs (timestamp, ip_address, endpoint, status_code, anomaly_type, details) VALUES ({placeholder}, {placeholder}, {placeholder}, {placeholder}, {placeholder}, {placeholder})"
    cursor.execute(query, (ts, ip, endpoint, status_code, anomaly_type, details))
    conn.commit()
    conn.close()

# Middleware for IP Throttling & Anomaly Detection
@app.middleware("http")
async def security_gateway_middleware(request: Request, call_next):
    client_ip = request.headers.get("X-Forwarded-For", request.client.host if request.client else "127.0.0.1")
    now = time.time()

    if client_ip in BLOCKED_IPS:
        if now < BLOCKED_IPS[client_ip]:
            log_security_event(client_ip, request.url.path, 429, "IP_THROTTLED", "Blocked active brute-force/credential-stuffing IP")
            return JSONResponse(status_code=429, content={"detail": "IP Temporarily Throttled due to suspicious burst activity."})
        else:
            del BLOCKED_IPS[client_ip]
            FAILED_ATTEMPTS[client_ip].clear()

    response = await call_next(request)
    return response

# Models
class LoginRequest(BaseModel):
    username: str
    password: str

class HashBenchmarkRequest(BaseModel):
    password: str

# Mock User Store (Pre-hashed with bcrypt)
USERS_DB = {
    "admin": {"password_hash": bcrypt.hashpw(b"Admin@1234", bcrypt.gensalt()).decode(), "role": "admin"},
    "analyst": {"password_hash": bcrypt.hashpw(b"User@1234", bcrypt.gensalt()).decode(), "role": "user"}
}

# JWT & RBAC Inspection Dependencies
def verify_jwt(authorization: Optional[str] = Header(None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing or malformed Authorization header")
    token = authorization.split(" ")[1]
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="JWT token has expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid JWT signature or structure")

def require_admin(user: dict = Depends(verify_jwt)):
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="RBAC Violation: Admin role required")
    return user

# Routes
@app.get("/", response_class=HTMLResponse)
def serve_dashboard():
    with open("index.html", "r", encoding="utf-8") as f:
        return f.read()

@app.post("/api/login")
def login(creds: LoginRequest, request: Request):
    client_ip = request.headers.get("X-Forwarded-For", request.client.host if request.client else "127.0.0.1")
    now = time.time()

    user = USERS_DB.get(creds.username)
    if not user or not bcrypt.checkpw(creds.password.encode(), user["password_hash"].encode()):
        FAILED_ATTEMPTS[client_ip] = [t for t in FAILED_ATTEMPTS[client_ip] if now - t < RATE_LIMIT_WINDOW]
        FAILED_ATTEMPTS[client_ip].append(now)

        if len(FAILED_ATTEMPTS[client_ip]) >= MAX_ATTEMPTS:
            BLOCKED_IPS[client_ip] = now + BLOCK_DURATION
            log_security_event(client_ip, "/api/login", 429, "BRUTE_FORCE_ALERT", f"Threshold exceeded ({MAX_ATTEMPTS} failures). IP throttled.")
            raise HTTPException(status_code=429, detail="Rate limit exceeded: IP blocked for 60 seconds.")

        log_security_event(client_ip, "/api/login", 401, "AUTH_FAILURE", f"Failed login attempt for user '{creds.username}'")
        raise HTTPException(status_code=401, detail="Invalid credentials")

    token = jwt.encode(
        {"sub": creds.username, "role": user["role"], "exp": datetime.now(timezone.utc) + timedelta(minutes=30)},
        SECRET_KEY,
        algorithm=ALGORITHM
    )
    log_security_event(client_ip, "/api/login", 200, "AUTH_SUCCESS", f"JWT issued for role '{user['role']}'")
    return {"access_token": token, "token_type": "bearer", "role": user["role"]}

@app.get("/api/admin/audit-vault")
def admin_only_endpoint(request: Request, admin_user: dict = Depends(require_admin)):
    return {"status": "Access Granted", "admin": admin_user["sub"], "message": "Sensitive RBAC-protected configuration retrieved."}

@app.post("/api/benchmark-hashes")
def benchmark_hashes(req: HashBenchmarkRequest):
    pwd = req.password.encode()
    results = []

    # 1. MD5 (Broken)
    t0 = time.perf_counter()
    md5_digest = hashlib.md5(pwd).hexdigest()
    md5_ms = round((time.perf_counter() - t0) * 1000, 4)
    results.append({"algorithm": "MD5", "time_ms": md5_ms, "security": "CRITICAL RISK (Unsalted, GPU crackable in <1ms)", "hash_preview": md5_digest[:24] + "..."})

    # 2. SHA-256 (Fast general hash, weak for passwords)
    t0 = time.perf_counter()
    sha_digest = hashlib.sha256(pwd).hexdigest()
    sha_ms = round((time.perf_counter() - t0) * 1000, 4)
    results.append({"algorithm": "SHA-256", "time_ms": sha_ms, "security": "HIGH RISK (Too fast for password storage)", "hash_preview": sha_digest[:24] + "..."})

    # 3. bcrypt (Adaptive work factor)
    t0 = time.perf_counter()
    bcrypt_digest = bcrypt.hashpw(pwd, bcrypt.gensalt(rounds=12)).decode()
    bcrypt_ms = round((time.perf_counter() - t0) * 1000, 2)
    results.append({"algorithm": "bcrypt (cost=12)", "time_ms": bcrypt_ms, "security": "STRONG (Salted & intentionally slow)", "hash_preview": bcrypt_digest[:24] + "..."})

    # 4. Argon2id (Memory-hard OWASP winner)
    t0 = time.perf_counter()
    argon_digest = ph.hash(req.password)
    argon_ms = round((time.perf_counter() - t0) * 1000, 2)
    results.append({"algorithm": "Argon2id", "time_ms": argon_ms, "security": "RECOMMENDED (Memory-hard + GPU resistant)", "hash_preview": argon_digest[:24] + "..."})

    return {"benchmarks": results}

@app.get("/api/logs")
def get_security_logs():
    conn, _ = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT timestamp, ip_address, endpoint, status_code, anomaly_type, details FROM security_logs ORDER BY id DESC LIMIT 25")
    rows = cursor.fetchall()
    conn.close()
    return {
        "logs": [
            {"timestamp": r[0], "ip": r[1], "endpoint": r[2], "status": r[3], "type": r[4], "details": r[5]}
            for r in rows
        ]
    }
