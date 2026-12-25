# DarkShield User Guide

This guide covers the Windows desktop application. Install Python 3 with Tkinter and C++17-capable g++ before starting, as described in the [README](../README.md#getting-started).

## 1. First startup and navigation

1. Open the DarkShield project folder and double-click `run.bat`, or run `python UI.py` from a terminal in that folder.
2. Wait for **Compiled OK!** and the running status. The engine initializes its prime sieve and common-password hash table.
3. At **Vault Key**, enter a key and press Enter to enable optional XOR-based storage encryption. Pressing Enter with an empty field starts the application without file encryption.
4. When the main menu appears, enter a numbered option in the input field and press Enter or click **Send**. Follow each prompt before entering the next value.

Recognized password and vault-key prompts mask the input. The eye button can toggle the visibility of the current masked field. Scroll through the output area to review earlier reports.

The vault data file is created when a record is saved. Keep the same vault key for future sessions.

![Initial vault-key prompt after successful compilation](screenshots/vault-initialization.png)

## 2. Register and log in

From the main menu, choose one of the following.

- **1. Register** creates an Employee account. Enter a unique username, an organization ID (use `default` for the default organization), and a password that meets the organization policy. If an organization ID is unrecognized, registration uses the default organization.
- **2. Login** asks for a username and password. The built-in SuperAdmin username and demonstration password are displayed by the application on its main screen. The SuperAdmin can create organizations and additional accounts.
- **0. Exit** stops the engine.

A disabled account cannot log in. Regular-user accounts are locked for 30 seconds after five failed login attempts. If a change is required at login, enter and confirm a new password when prompted.

## 3. SuperAdmin and organization setup

After signing in as SuperAdmin, the SuperAdmin menu opens directly.

1. Choose **1. Create Organization**. Enter the organization ID (without spaces), display name, minimum password length, uppercase/digit/special character requirements (`1` for required, `0` for optional), and site-password expiry days.
2. Choose **2. List Organizations + Policies** to review the configured policies.
3. Choose **3. Create User**. Enter a username, organization ID, role (`ADMIN`, `MANAGER`, or `EMPLOYEE`), and an initial password that meets the policy.
4. Choose **4. List All Users** to confirm account creation.

Other menu options let you view user details, enable or disable accounts, flag a user for password change, delete users, run a global rainbow-table scan, view or export audit events, simulate bulk account creation, and demonstrate vault-file encryption.

Choose **0. Logout** to return to the main menu.

## 4. Admin and Manager workflows

### Admin

Log in with an Admin account. Open **8. Admin Panel** from the user menu.

| Option | Action |
| --- | --- |
| 1 | Create a user by entering an organization ID, a Manager or Employee role, and a policy-compliant initial password. |
| 2 | List users in the Admin's organization. |
| 3–5 | View user details, enable/disable an account, or flag a user for a forced password change. |
| 6 | Run a rainbow-table scan for the organization. |
| 7–8 | View or export the organization's audit events. |

Choose **0. Back to User Menu** to return to personal vault operations.

![Admin panel listing synthetic organization users](screenshots/admin-user-management.png)

### Manager

Log in with a Manager account and choose **8. Manager Panel**. Option **1** lists organization users and option **2** displays organization audit events. Choose **0** to return to the user menu.

## 5. Personal password vault

Employees, Admins, and Managers use the personal user menu.

| Option | Action |
| --- | --- |
| 1. Add Site Password | Enter a website identifier and a password that passes the displayed policy, common-password, and prefix-similarity checks. |
| 2. View My Sites | View the saved sites, strength ratings, and expiry dates. |
| 3. Update Site Password | Select a site by its displayed number and enter a new password. |
| 4. Delete Site Password | Select a site by its displayed number to remove the record. |

The application saves password hashes and associated metadata. The personal site list displays site details and ratings. A site's original password cannot be retrieved from that list.

## 6. Password analysis and audit

- **5. Check Password Strength** accepts a sample password and reports its strength, organization policy compliance, and whether it matches the built-in common-password list.
- **6. Password Audit Report** summarizes saved site records by strength, hash reuse, and expired dates.
- **7. Password Cluster Detection (DSU)** groups saved sites with matching hashes or similar stored prefixes. It requires at least two site records.

Use demonstration passwords for these checks. The Admin and SuperAdmin user-creation flows also show a detailed analysis with character classes, estimated entropy, brute-force time estimates, strength, and frequent characters.

![Detailed password strength report after synthetic account creation](screenshots/password-strength-analysis.png)

![Employee password security audit showing strength summaries](screenshots/password-security-audit.png)

A SuperAdmin can view system-wide audit events with option **10** and export them with option **11**. Admins and Managers can view organization events from their panels. The engine appends events to `ds_audit.log` as they occur. The in-app views and exported reports contain events collected since the current launch. Exports are text files saved in the project folder.

## 7. Exit and restart

1. Return from the Admin or Manager panel if open.
2. Choose **0. Logout** from the user or SuperAdmin menu.
3. At the main menu, choose **0. Exit** and close the desktop window.
4. The next time you open `run.bat` or run `python UI.py`, enter the same vault key as before (or leave it blank for a previously unencrypted file). The saved records are loaded from `ds_enterprise.dat`.

The SuperAdmin's **14. Change Vault Encryption Key** option rewrites the data file using a new key. For a demonstration of this option, use a separate copy of the project with synthetic data.

## 8. Troubleshooting

| Issue | Resolution |
| --- | --- |
| Python is missing or opens the Microsoft Store | Verify the installed interpreter with `py --version`. Use `py UI.py` or add the interpreter's directory to PATH so `run.bat` can find `python`. |
| `g++ not found` or compile failure | Confirm `g++ --version` works, the compiler supports C++17, and the project folder is writable. Run the launcher from the project directory. |
| `darkshield.cpp` not found | Start the launcher in the folder containing the original source files. |
| Wrong vault key / encrypted file error | Restart and enter the original vault key used when the file was saved. Keep existing vault data intact. |
| Locked account | Wait 30 seconds, then retry with the correct account password. |
| Process stopped | Close the desktop window and reopen the launcher. |

[Back to README](../README.md)
