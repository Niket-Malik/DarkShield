# DarkShield: Secure Enterprise Password Vault System

DarkShield is a comprehensive, enterprise-grade password management and vault system designed specifically for software companies and organizations. It provides robust security features, multi-tenant isolation, algorithmic password analysis, and role-based access control (RBAC).

The project is built with a highly optimized **C++17 backend engine** that handles all cryptography, data structures, and algorithmic logic, coupled with a **Python Tkinter UI** that acts as a secure, interactive terminal wrapper.

## 🚀 Key Enterprise Features

*   **Multi-Tenant Organization Isolation**: Logically separates data, policies, and users by organization. Each organization can define its own strict password policies (minimum length, character requirements, and expiry).
*   **Role-Based Access Control (RBAC)**: Strict hierarchical access:
    *   **SUPERADMIN**: System-wide control. Manages all organizations and users performs global rainbow table scans, views full system audits.
    *   **ADMIN**: Organization-wide control. Manages users within their org, views org audits, forces password changes.
    *   **MANAGER**: Organization-level auditing and user listing.
    *   **EMPLOYEE**: End-users who manage their site passwords and run personal security audits.
*   **Comprehensive Audit Logging**: Tracks every action (who, what, when, where) across the system, saving to an append-only log. Supports exporting audit reports to text files.
*   **Advanced Password Security Enforcement**:
    *   **Password History**: Remembers the last 5 password hashes to prevent password recycling.
    *   **Failed Login Lockout**: Locks out a user for 30 seconds after 5 consecutive failed login attempts.
    *   **Password Expiry**: Automatically flags passwords as expired based on org policies (e.g., 90 days), forcing a change.
    *   **Forced Changes**: Admins or the system (on weak password detection) can force users to change their master password upon their next login.

## 🔐 Security & Cryptography Engine

DarkShield implements its own cryptographic concepts and algorithms for educational and robust security demonstrations:

*   **XOR Vault Encryption with Key Stretching**: The entire data file (`ds_enterprise.dat`) is encrypted using a user-provided vault key upon application startup. The vault key is stretched using bit rotation, XOR mixing with precomputed primes, and chaining to generate a 256-byte keystream.
*   **Polynomial Rolling Hashing**: Passwords are never stored in plain text. Instead, they are hashed using custom double and triple polynomial rolling hashes (incorporating large prime modulos and base multipliers).
*   **Dynamic Prime Salting**: Uses the **Sieve of Eratosthenes** to precompute primes up to 200,000. These primes are randomly selected to salt password hashes, preventing identical passwords from producing identical hashes.
*   **Rainbow Table Attack Simulation**: Precomputes hashes for a list of common, weak passwords (with various salts). The system actively scans against this table to alert users/admins if a stored hash matches a known weak password.
*   **Entropy & Brute Force Analysis**: Calculates password entropy (in bits) based on character set usage and estimates the brute-force cracking time (from seconds to years).

## 🧠 Algorithmic Concepts Used (Competitive Programming Inspired)

DarkShield leverages advanced algorithms to analyze password security:

*   **Disjoint Set Union (DSU)**: Used for Password Cluster Detection. If a user reuses passwords or uses highly similar passwords across multiple sites, DSU groups them into "Risky Clusters" and alerts the user.
*   **Prefix Array + Longest Common Prefix (LCP)**: Calculates similarity scores between a user's previous passwords and newly entered passwords to prevent them from just appending a '1' to an old password.
*   **Frequency Arrays**: Used during password strength analysis to find and display the most heavily reused characters in a user's password.
*   **Binary Search**: Used for fast lookup of generated primes to verify if a number is prime during salting operations.

## 📂 File Structure

*   `darkshield.cpp`: The core C++ engine containing all the logic, algorithms, encryption, and CLI flows.
*   `UI.py`: A Python Tkinter graphical user interface. It auto-compiles the C++ code, launches the executable as a subprocess, captures standard I/O, parses ANSI color codes for rich terminal styling, and dynamically masks inputs when it detects password prompts.
*   `run.bat`: A Windows batch script for convenient one-click launching of the system.
*   `ds_enterprise.dat`: The encrypted database file storing all organizations, users, and vaulted passwords (generated at runtime).
*   `ds_audit.log`: The system audit log file (generated at runtime).

## 🛠️ Setup & Execution Instructions

### Prerequisites
1.  **Python 3.x**: Required to run the graphical UI (`UI.py`).
2.  **g++ (MinGW/GCC)**: A C++ compiler must be installed and added to your system's PATH. The Python UI automatically runs `g++ -std=c++17 -O2 -o darkshield.exe darkshield.cpp`.

### How to Run
1.  Double-click the `run.bat` file, **OR**
2.  Open a terminal in the project directory and execute:
    ```bash
    python UI.py
    ```

### First-Time Startup
1.  Upon startup, the UI will compile the C++ code and launch the engine.
2.  **Vault Key Prompt**: You will be asked to enter a **Vault Key**. This key is used to encrypt and decrypt the underlying `ds_enterprise.dat` file. If you press ENTER without typing a key, the data will be saved in plaintext. **Note:** You must use the exact same vault key on subsequent launches to access your data.
3.  **SuperAdmin Login**: You can log in using the built-in system superadmin account to start setting up organizations and users:
    *   **Username**: `superadmin`
    *   **Password**: `SuperAdmin@DarkShield#2024!`

## 📊 Detailed System Flows

### 1. SuperAdmin Workflow
*   Login with SuperAdmin credentials.
*   Create an Organization (e.g., `google`, Minimum Length: 12, Require Special: Yes).
*   Create an Admin user assigned to that Organization.
*   Perform global rainbow table scans or export global audit logs.

### 2. Admin Workflow
*   Login as an Admin.
*   Create Managers or Employees within your organization.
*   Enforce password policies and track failed logins for your employees.
*   Force weak users to change their master passwords.

### 3. Employee Workflow
*   Employees can self-register (assigned to the default or specified org) or be created by an Admin.
*   Add, view, and update passwords for various websites.
*   Run a **Password Audit** to instantly see which stored passwords are weak, expired, or reused.
*   Run **Password Cluster Detection (DSU)** to find hidden patterns in their password habits.
