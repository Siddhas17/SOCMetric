# AI-Powered Security Operations Center (SOC) Performance Assessment and Analytics Platform

## Overview
A high-throughput, enterprise-grade Security Operations Center (SOC) analytics platform with a Rust backend (Axum, Tokio, SQLx, PostgreSQL) and React TypeScript frontend. The system evaluates operational effectiveness across 12+ security metrics (MTTD, MTTA, MTTR, SLA compliance, confusion matrix indicators, detection coverage, analyst workload) with AI/statistical anomaly detection, automated risk forecasting, role-based operational dashboards, and immutable audit logs.

---

## Architecture & Technology Stack

- **Backend Core**: Rust (Stable)
- **Web & Async Framework**: Axum 0.7 + Tokio 1.38
- **Database & Persistence**: PostgreSQL 16.6 + SQLx 0.7.4 (Least-privilege separation: `soc_migrator` for DDL schema migrations, `soc_app` for restricted DML operations, connection pooling, and auto-reconnection)
- **Security & Authorization**:
  - Argon2id password hashing with salt generation
  - JWT HS256 tokens with explicit algorithm enforcement and cryptographic signature validation
  - Database-backed token revocation (`revoked_tokens`) for instantaneous logout invalidation
  - User session versioning (`token_version`) invalidating all concurrent sessions upon password change, role modification, or account deactivation
  - Password reuse prevention via `user_password_history`
  - Append-only immutable audit trail with database trigger and privilege protection on `audit_logs`
- **Role-Based Access Control (RBAC)**: 4 distinct operational tiers (`ADMIN`, `SOC_MANAGER`, `SECURITY_ANALYST`, `VIEWER`)
- **Frontend Architecture**: React 18 + TypeScript + Vite 5 + Tailwind CSS + Lucide Icons (SOC cyber-defense dark theme)
- **Middleware**: Tower HTTP (CORS, TraceLayer, Request ID, Rate Limiting)
- **Real-Time Communication**: Tokio Broadcast Channels + Axum WebSockets (`/api/v1/ws`)
- **Analytics & AI Engine**: Pure Rust statistical anomaly detection (Z-Score, rolling metrics) + Time-series forecasting

---

## Role-Based Access Control (RBAC) Specification

| Role | Access Scope | Operational Responsibilities |
|---|---|---|
| **ADMIN** | Full system | User & role management, platform configuration, system health oversight, access all modules |
| **SOC_MANAGER** | SOC-wide analytics | Operational metrics (MTTD/MTTA/MTTR), SLA compliance monitoring, analyst assignment, executive reporting |
| **SECURITY_ANALYST** | Alert & Incident Operations | Alert investigation, incident status updates, response triage, personal efficiency metrics |
| **VIEWER** | Read-only | Executive and compliance dashboards, read-only analytical views |

---

## Prerequisites for Windows PowerShell

1. **Rust & Cargo**: Version 1.84.0 or newer
   ```powershell
   rustc --version
   cargo --version
   ```
2. **Node.js & npm**: Node v20+ (Detected: v24.19.0)
   ```powershell
   node --version
   npm --version
   ```
3. **PostgreSQL**: PostgreSQL 16.6 (Self-contained cluster at `E:\Sem7\COE project\pgsql\data`)

---

## Database Architecture & Permission Hardening

PostgreSQL enforces least-privilege security and tamper-resistance:
- **`soc_migrator`**: DDL schema owner for all tables and sequences; used exclusively when applying schema migrations via the dedicated migration runner (`cargo run --bin migrate`).
- **`soc_app`**: Runtime application user with restricted DML privileges (`SELECT`, `INSERT`, `UPDATE`, `DELETE`). Direct `CREATE` on `SCHEMA public` is revoked.
- **Append-Only Audit Protection**: `UPDATE`, `DELETE`, and `TRUNCATE` are revoked from `soc_app` on `audit_logs`. A PostgreSQL trigger (`trg_audit_logs_immutable`) aborts any attempt to modify or delete historical audit entries.

### PostgreSQL Lifecycle Commands
```powershell
# Start PostgreSQL background service
& "E:\Sem7\COE project\pgsql\bin\pg_ctl.exe" -D "E:\Sem7\COE project\pgsql\data" -l "E:\Sem7\COE project\pgsql\logfile.log" start

# Check PostgreSQL status
& "E:\Sem7\COE project\pgsql\bin\pg_ctl.exe" -D "E:\Sem7\COE project\pgsql\data" status

# Stop PostgreSQL
& "E:\Sem7\COE project\pgsql\bin\pg_ctl.exe" -D "E:\Sem7\COE project\pgsql\data" stop
```

### Dedicated Migration Runner
```powershell
cd "E:\Sem7\COE project\backend"
cargo run --bin migrate
```

---

## Running the Platform

### 1. Start the Rust Backend
In a PowerShell terminal:
```powershell
cd "E:\Sem7\COE project\backend"
cargo run
```
The Axum server binds to `http://127.0.0.1:8080`.

### 2. Start the React Frontend
In a second PowerShell terminal:
```powershell
cd "E:\Sem7\COE project\frontend"
npm run dev
```
The Vite development server binds to `http://localhost:5173` with automatic `/api` proxying to `http://127.0.0.1:8080`.

---

## Secure Administrator Provisioning

The platform enforces a secure, zero-hardcoded-credential onboarding process:
1. When launched on an uninitialized deployment, the system flags that administrator setup is required (`GET /api/v1/auth/setup-status`).
2. The initial deployment operator navigates to `http://localhost:5173` or invokes `POST /api/v1/auth/setup-admin` to configure:
   - Administrator Username
   - Official Email Address
   - Master Passphrase (enforces 12+ characters, uppercase, lowercase, numbers, and symbols)
3. Once completed, the initialization endpoint is locked permanently (`403 Forbidden`). All subsequent accounts must be provisioned by authenticated administrators.
4. Passwords are validated against `user_password_history` to prevent reuse of prior credentials.

---

## Testing & Quality Assurance

### Run Full Backend Test Suite (30 Automated Tests)
```powershell
cd "E:\Sem7\COE project\backend"
cargo test
```
The test suite validates:
- Password hashing & verification (`Argon2id`)
- JWT claims issuance, expiration, signature tampering defense, and algorithm validation
- Token revocation on logout (`revoked_tokens`)
- Session invalidation on role demotion and role change (`token_version`)
- Session invalidation on account deactivation
- Session invalidation on password rotation
- Password complexity validation and password history reuse prevention
- Append-only immutability of `audit_logs` (rejection of `UPDATE` and `DELETE`)
- Database permission separation (`soc_app` cannot execute DDL)
- Exhaustive authorization and privilege denial matrix for all 4 RBAC roles
- Lockout after 5 consecutive failed attempts
- PostgreSQL connection pooling and background recovery

### Build Frontend
```powershell
cd "E:\Sem7\COE project\frontend"
npm run build
```
Validates strict TypeScript types and produces optimized production assets in `frontend/dist/`.
