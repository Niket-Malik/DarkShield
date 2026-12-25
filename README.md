# DarkShield

DarkShield is a Windows desktop password vault and password-analysis application developed as a Semester 4 academic project. It explores organization-level password policies, role-based workflows, and data structures and algorithms through a single C++ engine and a Python desktop interface.

## Features

- **Organization management** with configurable password length, character requirements, and site-password expiry periods.
- **Role-based menus** for SuperAdmins, Admins, Managers, and Employees.
- **Personal vault** for adding, listing, updating, and deleting site-password records.
- **Password analysis** with strength ratings, policy checks, common-password detection, security audit reports, and similarity clustering.
- **Account management** with active/inactive status, forced password changes, hash-history checks, and a 30-second lockout after five failed regular-user login attempts.
- **Audit logging** with timestamped events, in-session audit views, and text-file export.
- **Local persistence** with optional XOR-based file encryption.

## Technology stack

| Component | Technology |
| --- | --- |
| Core engine | C++17, Standard Template Library (STL) |
| Desktop interface | Python 3, Tkinter |
| Integration | Subprocess with standard input and output |
| Build and launch | GCC/MinGW g++, Windows batch script |
| Storage | Local data file and text audit log |

## User roles

| Role | Main responsibilities |
| --- | --- |
| SuperAdmin | Create organizations and users, manage accounts, review organization policies, run global scans, and view or export audit events. |
| Admin | Create Managers and Employees, list organization users, manage accounts, and run organization-level scans and audits. |
| Manager | List organization users and view organization audit events. |
| Employee | Manage personal site-password records, check password strength, and run personal security reports and clustering. |

Admins and Managers also have access to the personal vault menu.

## Architecture

The Tkinter interface in **`UI.py`** compiles and starts the C++ engine as a subprocess. It sends menu selections and input to the engine, displays its terminal output, and masks recognized password prompts. The engine in **`darkshield.cpp`** implements the menus, account and organization records, password analysis, and file operations.

Data is kept in memory during a session and saved locally in `ds_enterprise.dat`. The engine appends audit events to `ds_audit.log`. Audit views and exports use events collected in the current session.

### Data structures and algorithms

| Concept | Application |
| --- | --- |
| Maps and vectors | Store users, organizations, site records, and password history. |
| Sieve of Eratosthenes | Generate primes up to 200,000 for password salting. |
| Polynomial rolling hashes | Apply salted double hashing to regular-user master passwords and triple hashing to site passwords. |
| Hash table | Look up precomputed hashes of common passwords for rainbow-table simulation. |
| Longest common prefix (LCP) | Compare password prefixes to identify similarities. |
| Disjoint Set Union (DSU) | Group related site-password records using hash equality and prefix similarity. |
| Frequency arrays and entropy | Summarize character frequencies, estimate entropy, and report estimated brute-force time in administrative reports. |
| XOR and bit manipulation | Demonstrate vault-file encryption using a key-derived byte sequence. |

## Getting started

### Prerequisites

- Windows
- Python 3 with Tkinter installed ([Windows downloads](https://www.python.org/downloads/windows/))
- GCC/MinGW g++ supporting C++17 ([MSYS2](https://www.msys2.org/) provides a Windows toolchain)
- [Git for Windows](https://git-scm.com/install/windows), if cloning the repository

Install Python with Tkinter. If using MSYS2 on 64-bit Windows, open its UCRT64 terminal and install GCC with `pacman -S mingw-w64-ucrt-x86_64-gcc`. Add the Python and compiler directories (for a default MSYS2 install, `C:\msys64\ucrt64\bin`) to Windows PATH, then open a new terminal and check the tools. The application uses Python standard-library modules.

~~~powershell
python --version
python -c "import tkinter; print(tkinter.TkVersion)"
g++ --version
~~~

If Windows resolves `python` to a Store alias, use an installed interpreter through `py UI.py` or place its directory on PATH before using the batch launcher.

### First-time setup

1. Install the prerequisites and open a terminal.

2. Clone the repository and enter its directory.

   ~~~powershell
   git clone https://github.com/Niket-Malik/DarkShield.git
   cd DarkShield
   ~~~

   Alternatively, open the [GitHub repository](https://github.com/Niket-Malik/DarkShield), choose **Code > Download ZIP**, extract it, and open the extracted project folder.

3. Launch the desktop interface.

   ~~~powershell
   .\run.bat
   ~~~

   Alternatively, run `python UI.py` from the project directory. The interface automatically compiles the engine using the following command and starts it when compilation succeeds.

   ~~~powershell
   g++ -std=c++17 -O2 -o darkshield.exe darkshield.cpp
   ~~~

4. At the initial vault-key prompt, enter a demonstration key to enable optional file encryption, or leave the field empty to start without encryption. The application then displays its main menu and built-in SuperAdmin login details. Register an Employee or log in as SuperAdmin to create an organization and its users.

### Subsequent runs

Open the project folder and double-click `run.bat` or run `python UI.py`. The interface recompiles and launches the engine automatically. Enter the original vault key (or leave it blank if encryption was skipped), then choose **2. Login** to access existing accounts. Use **0. Logout** followed by **0. Exit** to end the session.

See the [user guide](docs/USER_GUIDE.md) for step-by-step workflows.

## Application screenshots

**SuperAdmin dashboard**

![SuperAdmin menu after creating a demonstration organization](docs/screenshots/superadmin-dashboard.png)

**Employee password vault**

![Employee vault with synthetic site records and expiry dates](docs/screenshots/employee-password-vault.png)

**Password cluster detection**

![DSU report identifying similar site-password records](docs/screenshots/password-cluster-detection.png)

Additional screenshots are included in the [user guide](docs/USER_GUIDE.md).

## Project structure

~~~text
DarkShield/
├── darkshield.cpp      # C++ engine, algorithms, and application menus
├── UI.py               # Tkinter frontend and compiler/subprocess launcher
├── run.bat             # Windows startup script
├── README.md
└── docs/
    ├── USER_GUIDE.md
    └── screenshots/
~~~

The executable, `ds_enterprise.dat`, and `ds_audit.log` are generated locally and ignored by Git.

## Educational use

DarkShield is an academic demonstration of password-management concepts and algorithm design. It uses custom hashing, stored password-prefix metadata, and optional XOR-based file encryption. Use synthetic accounts and passwords when exploring the application.
