# 🔑 YourVault
**Design and Development of a Secure Password Vault with Multi-Factor Authentication**  
Final Year Project – BSc (Hons) Computer Science
Author: Jake Andrews (2026)  

---

## Overview
Your-Vault is a secure password manager designed to protect user credentials with **end-to-end encryption** and **multi-factor authentication (MFA)**.  
It demonstrates how strong cryptography, careful system design, and modern authentication methods can mitigate common threats such as credential leaks, brute-force attacks, and session hijacking.  

---

## Aim
To design and implement a secure password vault application with encrypted password storage and MFA, and evaluate it against industry security standards (e.g., OWASP ASVS, NCSC guidelines).  

---

## Objectives
### Core
- Research and review existing password managers and known vulnerabilities.  
- Implement a vault with **AES-GCM encryption** and **Argon2** password hashing.  
- Add **TOTP-based MFA** (Google Authenticator / Authy).  
- Provide CRUD functionality (create, read, update, delete) for vault entries.  
- Test against common attacks (SQLi, brute force, session hijacking).  

### Optional
- Add a secure **password generator**.  
- Support encrypted import/export of vault data.  
- Implement audit logging and usability evaluation.  

---

##  Tech Stack
- **Backend**: Python 3.11+, [FastAPI](https://fastapi.tiangolo.com/)  
- **Database**: PostgreSQL (via SQLAlchemy + Alembic)  
- **Authentication**: Argon2 (hashing), TOTP (MFA via [pyotp](https://pyauth.github.io/pyotp/))  
- **Encryption**: AES-GCM (via [cryptography](https://cryptography.io/))  
- **Deployment**: Apache on University of Salford server (`poseidon.salford.ac.uk`)  
- **Testing Tools**: pytest, OWASP ZAP, Burp Suite  

---

## How to Run
1. **Set up a virtual environment**
   ```bash
   python -m venv venv
   source venv/bin/activate   # Linux/Mac
   venv\Scripts\activate
   ```
2. **Install dependencies**
   ```bash
    pip install -r requirements.txt
   ```
3. **Create an .env file (or use the one already included for demonstration)**
   ```bash
   DATABASE_URL=postgresql://user:password@localhost/yourvault
   SECRET_KEY=yoursupersecretkey
   ```
   
4. **For local development without PostgreSQL, this sets `DATABASE_URL` to SQLite and starts the app with a file-based local database.
**
    ```bash
    .\run-local-sqlite.ps1
     ```
   ```bash
   .\run-local-sqlite.bat 
   ```
5. **Open at http://127.0.0.1:8000/**

--- 

## Breach Detection (HaveIBeenPwned k-Anonymity)

YourVault checks passwords against the [HaveIBeenPwned Pwned Passwords](https://haveibeenpwned.com/Passwords) database using the **k-anonymity Range API**, which means:

1. The password is **SHA-1 hashed locally** on the server -- no plaintext password ever leaves YourVault.
2. Only the **first 5 hex characters** of the hash (the *prefix*) are sent to the HIBP API.
3. HIBP returns all known hash suffixes matching that prefix; the **suffix comparison happens locally**.
4. Results are cached in-memory (24-hour TTL) to minimise repeated outbound requests.

This approach guarantees that HIBP never receives enough information to reconstruct the original password or its full hash.

**Failure behaviour:**
- During **registration and password change**, if the HIBP API is unavailable the operation is blocked (fail-closed, HTTP 503) to prevent users from setting known-compromised passwords.
- In the **Password Health Dashboard**, an unavailable HIBP API triggers a fail-open warning: reuse and similarity analysis still run locally, and affected items show an "Unknown" compromise status with a warning banner.

---

## Password Generator and Strength Feedback

YourVault includes a built-in **password generator** that creates cryptographically random passwords using Python's `secrets` module. Users can generate passwords directly from the vault create/edit forms and the account password-change page.

**Password strength feedback** is provided in real-time via a scoring service that evaluates:
- Length and character diversity (uppercase, lowercase, digits, symbols)
- Known breach status via HIBP k-anonymity (vault context)
- Reuse and similarity against existing vault passwords (vault context)

Scores map to labels: **Weak** / **Fair** / **Strong** / **Very Strong**. The password health dashboard offers direct **"Fix password"** links that take users to the edit page for at risk vault items, where users can generate a strong replacement and see its score before saving.

---

## License

Copyright (C) 2026 Jake Andrews

This project is licensed under the GNU Affero General Public License v3.0 or later. See [LICENSE](LICENSE).
