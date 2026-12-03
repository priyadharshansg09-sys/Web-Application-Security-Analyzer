"""
WebGuard - Web Application Security Analyzer

An educational checklist and report tool made with Python and Tkinter.
It does NOT scan, attack or connect to any website. All assessment
results are typed in by the user.
"""

import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext
from datetime import datetime

# Colours for the dark theme
BG = "#0d1117"
PANEL = "#161b22"
TEXT = "#e6edf3"
GREEN = "#2ea043"

# ---------- Reference data ----------

# Each entry: (name, explanation, example, impact, prevention)
OWASP = [
    ("A01 Broken Access Control",
     "Users can do or see things they are not allowed to.",
     "Changing /account?id=5 to id=6 shows another user's data.",
     "Data theft, or changes made as another user.",
     "Check permissions on the server for every request. Deny by default."),
    ("A02 Security Misconfiguration",
     "The software is set up in an unsafe way.",
     "A default admin password is never changed.",
     "Attackers gain access or learn details about the system.",
     "Remove defaults, disable unused features, review settings."),
    ("A03 Software Supply Chain Failures",
     "Risk from third-party libraries, tools or build systems.",
     "A website uses an old library with a known flaw.",
     "One weak or tampered package can compromise the application.",
     "List dependencies, update them and use trusted sources."),
    ("A04 Cryptographic Failures",
     "Sensitive data is not protected properly with cryptography.",
     "Passwords are stored as plain text.",
     "Passwords and personal data can be exposed.",
     "Use HTTPS, strong password hashing and safe key storage."),
    ("A05 Injection",
     "User input is treated as part of a command or code.",
     "Input changes the meaning of a SQL query.",
     "Data can be read, changed or deleted.",
     "Use parameterized queries, validate input, encode output."),
    ("A06 Insecure Design",
     "A security control is missing from the design itself.",
     "A login page is planned with no limit on attempts.",
     "Weaknesses that are hard to fix by changing a few lines.",
     "Think about threats and security needs before coding."),
    ("A07 Authentication Failures",
     "The application does not properly confirm who the user is.",
     "Very weak passwords are accepted.",
     "Account takeover.",
     "Use multi-factor authentication and limit login attempts."),
    ("A08 Software or Data Integrity Failures",
     "Code or data is trusted without checking it was not changed.",
     "An update is installed without verifying its signature.",
     "Malicious code or altered data is accepted.",
     "Verify signatures and checksums. Do not trust client data."),
    ("A09 Security Logging & Alerting Failures",
     "Important events are not recorded or nobody is alerted.",
     "Hundreds of failed logins go unnoticed.",
     "Attacks are detected late or not at all.",
     "Log security events, protect logs and set up alerts."),
    ("A10 Mishandling of Exceptional Conditions",
     "Errors and unusual situations are handled badly.",
     "An error page shows a stack trace to visitors.",
     "Information leaks, crashes or skipped security checks.",
     "Handle errors, fail safely and show generic messages."),
]

# Each entry: (item name, what to look for)
CHECKLIST = [
    ("Authentication security", "Strong passwords, MFA, login limits"),
    ("Authorization checks", "Users reach only their own data and roles"),
    ("HTTPS usage", "All pages use HTTPS with a valid certificate"),
    ("Cookie security", "HttpOnly, Secure and SameSite are set"),
    ("Input validation", "Input is checked on the server"),
    ("Error handling", "No stack traces or internal details shown"),
    ("Security logging", "Logins and failures are recorded"),
    ("Dependency updates", "Libraries are supported and up to date"),
]

HTTP_TEXT = """HOW A WEB APPLICATION WORKS
The browser (client) sends an HTTP request. The server processes it,
may read a database, and sends back an HTTP response.

Example request:    GET /products HTTP/1.1
                    Host: example.com
Example response:   HTTP/1.1 200 OK
                    Content-Type: text/html

HTTP METHODS
GET     Read data.                Example: view a product list.
POST    Send data / create.       Example: submit a signup form.
PUT     Replace a resource.       Example: replace a whole profile.
PATCH   Change part of it.        Example: update only the email.
DELETE  Remove a resource.        Example: delete a comment.

STATUS CODES
200 OK                     Request succeeded (page loaded).
201 Created                Something new was made (account created).
301 Moved Permanently      Resource has a new address (http to https).
400 Bad Request            Server cannot process it (malformed data).
401 Unauthorized           Login is missing or invalid.
403 Forbidden              Server refuses access (normal user, admin page).
404 Not Found              Resource does not exist (wrong URL).
500 Internal Server Error  Server failed (unhandled error in code).

AUTHENTICATION vs AUTHORIZATION
Authentication: Who are you?          (logging in)
Authorization:  What may you do?      (admin or normal user)
"""

COOKIE_TEXT = """COOKIES
Small pieces of data that a website asks the browser to store. The
browser sends them back with later requests.

SESSIONS
HTTP does not remember earlier requests. After login the server creates
a session and gives the browser a random session ID, often in a cookie.

COOKIE ATTRIBUTES
HttpOnly   JavaScript cannot read the cookie.
Secure     The cookie is sent only over HTTPS.
SameSite   Limits sending the cookie with cross-site requests.
           Values: Strict, Lax, None (None also needs Secure).
           It helps reduce CSRF attacks.

Example:
Set-Cookie: session=<random value>; HttpOnly; Secure; SameSite=Lax

SESSION HIJACKING
An attacker obtains a valid session ID and acts as that user.
Prevention: HTTPS, HttpOnly and Secure cookies, session timeout,
logout that ends the session on the server, and fixing XSS.

SESSION FIXATION
An attacker makes the victim use a session ID the attacker already
knows, then waits for the victim to log in.
Prevention: create a new session ID after login.
"""

REMEDIATION_TEXT = """SQL INJECTION
- Use parameterized queries (prepared statements).
- Give the database account only the permissions it needs.
  Unsafe: "SELECT * FROM users WHERE name = '" + name + "'"
  Safer:  cursor.execute("SELECT * FROM users WHERE name = ?", (name,))

CROSS-SITE SCRIPTING (XSS)
- Encode output according to where it is shown.
- Sanitize any HTML that users are allowed to submit.
- Add a Content Security Policy as an extra layer.

BROKEN ACCESS CONTROL
- Check permissions on the server for every request.
- Deny access by default.
- Check that the logged-in user owns the requested record.

SECURITY MISCONFIGURATION
- Change default passwords and remove sample pages.
- Turn off debug mode in production.
- Disable unused services and review security headers.

AUTHENTICATION FAILURES
- Use multi-factor authentication.
- Limit repeated login attempts.
- Store passwords with a slow, salted hash (Argon2, bcrypt, scrypt).
- Block commonly used or breached passwords.

Note: the code line above is for Python's sqlite3. Other database
libraries may use a different placeholder.
"""


# ---------- Helper functions ----------

def set_status(message):
    status_label.config(text=message)


def make_button(parent, text, command):
    """Create a button with the same style every time."""
    return tk.Button(parent, text=text, command=command, bg=GREEN,
                     fg="white", activebackground="#238636",
                     activeforeground="white", relief="flat",
                     font=("Segoe UI", 10, "bold"), padx=10, pady=4)


def make_label(parent, text, size=10, color=TEXT, style="normal"):
    return tk.Label(parent, text=text, bg=BG, fg=color,
                    font=("Segoe UI", size, style))


def make_page(title):
    """Create one screen. All screens are stacked in the same place."""
    page = tk.Frame(content, bg=BG)
    page.grid(row=0, column=0, sticky="nsew")
    make_label(page, title, 16, GREEN, "bold").pack(anchor="w", pady=(0, 10))
    pages[title] = page
    return page


def show_page(title):
    pages[title].tkraise()      # bring the chosen screen to the front
    set_status("Viewing: " + title)


def add_text_page(title, text):
    """A screen that only displays reference text."""
    page = make_page(title)
    box = scrolledtext.ScrolledText(page, bg=PANEL, fg=TEXT, wrap="word",
                                    font=("Consolas", 10), relief="flat",
                                    padx=10, pady=10)
    box.pack(fill="both", expand=True)
    box.insert("1.0", text)
    box.config(state="disabled")    # read only


def build_owasp_text():
    text = ""
    for name, explanation, example, impact, prevention in OWASP:
        text += name + "\n" + "-" * 50 + "\n"
        text += "What it is: " + explanation + "\n"
        text += "Example:    " + example + "\n"
        text += "Impact:     " + impact + "\n"
        text += "Prevention: " + prevention + "\n\n"
    return text


def save_text_file(default_name, text):
    """Ask where to save, then write the text to a TXT file."""
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = filedialog.asksaveasfilename(
        initialfile=default_name + "_" + stamp,
        defaultextension=".txt",
        filetypes=[("Text files", "*.txt")])

    if not path:        # user pressed Cancel
        set_status("Save cancelled.")
        return

    try:
        with open(path, "w", encoding="utf-8") as file:
            file.write(text)
    except OSError as error:
        messagebox.showerror("Save failed", str(error))
        set_status("Could not save the file.")
        return

    set_status("File saved successfully.")


# ---------- Checklist ----------

def save_checklist():
    target = target_entry.get().strip() or "Not specified"
    counts = {"Pass": 0, "Fail": 0, "Not Tested": 0}

    text = "WebGuard - Security Assessment Checklist\n"
    text += "Application: " + target + "\n"
    text += "Date: " + datetime.now().strftime("%d-%m-%Y %H:%M") + "\n"
    text += "Results were entered manually by the assessor.\n\n"

    for name, result_var, notes_entry in checklist_rows:
        result = result_var.get()
        counts[result] += 1
        text += name + ": " + result + "\n"
        text += "  Notes: " + (notes_entry.get().strip() or "-") + "\n\n"

    text += "Summary: "
    text += "Pass " + str(counts["Pass"]) + ", "
    text += "Fail " + str(counts["Fail"]) + ", "
    text += "Not Tested " + str(counts["Not Tested"]) + "\n"

    save_text_file("webguard_checklist", text)


def reset_checklist():
    if not messagebox.askyesno("Reset", "Clear all checklist entries?"):
        return
    target_entry.delete(0, tk.END)
    for name, result_var, notes_entry in checklist_rows:
        result_var.set("Not Tested")
        notes_entry.delete(0, tk.END)
    set_status("Checklist reset.")


def build_checklist_page():
    global target_entry
    page = make_page("Security Checklist")

    top = tk.Frame(page, bg=BG)
    top.pack(fill="x", pady=(0, 6))
    make_label(top, "Application assessed:").pack(side="left")
    target_entry = tk.Entry(top, bg=PANEL, fg=TEXT, insertbackground=TEXT)
    target_entry.pack(side="left", fill="x", expand=True, padx=8)

    table = tk.Frame(page, bg=BG)
    table.pack(fill="x")
    table.columnconfigure(0, weight=1)
    row = 0

    for name, hint in CHECKLIST:
        make_label(table, name, style="bold").grid(row=row, column=0,
                                                   sticky="w")
        result_var = tk.StringVar(value="Not Tested")
        column = 1
        for choice in ("Pass", "Fail", "Not Tested"):
            tk.Radiobutton(table, text=choice, value=choice,
                           variable=result_var, bg=BG, fg=TEXT,
                           selectcolor=PANEL, activebackground=BG,
                           activeforeground=TEXT).grid(row=row, column=column)
            column += 1

        hint_label = make_label(table, "Check: " + hint, 8, "#8b949e")
        hint_label.grid(row=row + 1, column=0, sticky="w")
        # Box for the user's own notes about this item
        notes_entry = tk.Entry(table, bg=PANEL, fg=TEXT,
                               insertbackground=TEXT)
        notes_entry.grid(row=row + 1, column=1, columnspan=3, sticky="ew",
                         pady=(0, 6))
        checklist_rows.append((name, result_var, notes_entry))
        row += 2

    buttons = tk.Frame(page, bg=BG)
    buttons.pack(pady=8)
    make_button(buttons, "Save Checklist", save_checklist).pack(side="left",
                                                                padx=5)
    make_button(buttons, "Reset", reset_checklist).pack(side="left", padx=5)


# ---------- Vulnerability report ----------

def get_field(name):
    """Read the text typed in one report field."""
    return report_fields[name].get("1.0", tk.END).strip()


def generate_report():
    # Every field must be filled before a report is made
    for name in report_fields:
        if get_field(name) == "":
            messagebox.showwarning("Missing information",
                                   "Please fill in: " + name)
            return

    text = "=" * 60 + "\n"
    text += "WEBGUARD VULNERABILITY REPORT\n"
    text += "=" * 60 + "\n"
    text += "Date: " + datetime.now().strftime("%d-%m-%Y %H:%M") + "\n"
    text += "Severity (chosen by assessor): " + severity_var.get() + "\n\n"

    for name in report_fields:
        text += name.upper() + "\n" + get_field(name) + "\n\n"

    text += "-" * 60 + "\n"
    text += "This report is based on manually entered observations.\n"
    text += "WebGuard did not scan or verify the application.\n"

    save_text_file("webguard_report", text)


def clear_report():
    if not messagebox.askyesno("Clear", "Clear the report form?"):
        return
    for box in report_fields.values():
        box.delete("1.0", tk.END)
    severity_var.set("Low")
    set_status("Report form cleared.")


def build_report_page():
    global severity_var
    page = make_page("Report Generator")

    form = tk.Frame(page, bg=BG)
    form.pack(fill="both", expand=True)
    form.columnconfigure(1, weight=1)

    # (field label, height of the text box in lines)
    fields = [("Vulnerability title", 1), ("Description", 3),
              ("Affected component", 1), ("Evidence or observations", 3),
              ("Potential impact", 2), ("Recommended solution", 3)]

    row = 0
    for name, height in fields:
        make_label(form, name).grid(row=row, column=0, sticky="nw", pady=3)
        box = tk.Text(form, height=height, width=40, bg=PANEL, fg=TEXT,
                      insertbackground=TEXT, wrap="word",
                      font=("Segoe UI", 10))
        box.grid(row=row, column=1, sticky="ew", padx=(10, 0), pady=3)
        report_fields[name] = box
        row += 1

    make_label(form, "Severity").grid(row=row, column=0, sticky="w")
    severity_var = tk.StringVar(value="Low")
    menu = tk.OptionMenu(form, severity_var, "Informational", "Low",
                         "Medium", "High", "Critical")
    menu.config(bg=PANEL, fg=TEXT, highlightthickness=0, width=14)
    menu.grid(row=row, column=1, sticky="w", padx=(10, 0))

    buttons = tk.Frame(page, bg=BG)
    buttons.pack(pady=8)
    make_button(buttons, "Generate TXT Report", generate_report).pack(
        side="left", padx=5)
    make_button(buttons, "Clear Form", clear_report).pack(side="left", padx=5)


def build_dashboard():
    page = make_page("Dashboard")
    make_label(page, "WebGuard", 30, GREEN, "bold").pack(pady=(60, 0))
    make_label(page, "Web Application Security Analyzer", 14).pack()
    make_label(page, "An educational tool for learning web security, "
               "recording manual\nchecklist results and writing "
               "vulnerability reports.").pack(pady=20)
    make_label(page, "Choose a module from the menu on the left.").pack()
    make_label(page, "This tool does not scan websites. Assess only "
               "applications you\nhave permission to test.",
               9, "#d29922").pack(pady=30)


# ---------- Main window ----------

window = tk.Tk()
window.title("WebGuard - Web Application Security Analyzer")
window.geometry("950x650")
window.minsize(900, 620)
window.config(bg=BG)

pages = {}              # page title -> frame
checklist_rows = []     # (item name, result variable, notes box)
report_fields = {}      # field name -> text box

status_label = tk.Label(window, text="Ready.", anchor="w", bg=PANEL, fg=GREEN)
status_label.pack(side="bottom", fill="x")

sidebar = tk.Frame(window, bg=PANEL, padx=10, pady=15)
sidebar.pack(side="left", fill="y")

content = tk.Frame(window, bg=BG, padx=20, pady=15)
content.pack(side="right", fill="both", expand=True)
content.rowconfigure(0, weight=1)
content.columnconfigure(0, weight=1)

build_dashboard()
add_text_page("OWASP Top 10:2025", build_owasp_text())
build_checklist_page()
add_text_page("HTTP Reference", HTTP_TEXT)
add_text_page("Cookies & Sessions", COOKIE_TEXT)
build_report_page()
add_text_page("Remediation", REMEDIATION_TEXT)

# One navigation button for every page
for title in pages:
    make_button(sidebar, title,
                lambda name=title: show_page(name)).pack(fill="x", pady=4)

show_page("Dashboard")
window.mainloop()
