# SmartAttend — Smart Student Attendance Management System
### 5th-Semester Engineering Mini-Project

A full-stack, automated web application built with **Python 3**, **Flask**, **MySQL 8+**, **Bootstrap 5**, and **Chart.js** featuring ephemeral QR-code classroom check-ins, automated 75% attendance shortage warnings, role-based dashboards, and CSV export.

---

## Quick Start Guide

### 1. Requirements & Prerequisites
* **Python 3.10+** (Tested on Python 3.14)
* **MySQL 8.0+** (Optional / Zero-config: if MySQL is offline or not installed, the application automatically uses the local SQLite engine fallback with identical schema and data so it runs out-of-the-box!)

### 2. Install Dependencies
```bash
python -m pip install -r requirements.txt
```

### 3. Initialize / Seed Database
Initializes the database tables and populates realistic 5th-semester CS demo accounts, courses, and attendance records:
```bash
python db_init.py
```

### 4. Run the Application
You can start the server using any of the following:

**Option A (Python command):**
```bash
python app.py
```

**Option B (Windows batch script):**
Double-click `run.bat` or run:
```bash
run.bat
```

**Option C (NPM script):**
```bash
npm run dev
```

Open your browser and navigate to:
👉 **`http://127.0.0.1:5000`**

---

## Pre-Configured Demo Credentials

The database comes pre-seeded with 3 roles ready for demonstration:

| Role | Username | Password | Notes |
| :--- | :--- | :--- | :--- |
| **Administrator** | `admin` | `Admin@123` | Dean / Admin Dashboard, CRUD, Audit Trail |
| **Faculty Teacher** | `prof_sharma` | `Teacher@123` | Prof. Rajesh Sharma (CS501, CS503) |
| **Faculty Teacher** | `prof_patil` | `Teacher@123` | Prof. Meenakshi Patil (CS502, CS504) |
| **Student (Normal)** | `rahul_verma` | `Student@123` | USN: `1RV21CS001` (High Attendance ~90%) |
| **Student (At-Risk)**| `kartik_nair` | `Student@123` | USN: `1RV21CS003` (Shows **75% Shortage Alert**) |
| **Student** | `ananya_sen` | `Student@123` | USN: `1RV21CS002` (Exemplary 100%) |
| **Student** | `priya_patel` | `Student@123` | USN: `1RV21CS004` (Medium ~80%) |

*(Note: The login page also features 1-click "Quick Fill" buttons for instant evaluation!)*

---

## System Features & Capabilities

### 1. Role-Based Portals
* **Administrator Portal:**
  * System overview KPI counters: Total Students, Teachers, Subjects, Sessions, Average Attendance.
  * Interactive Chart.js charts: Subject-wise attendance rates and status ratios.
  * Student Management: Register student, assign USN, edit details, toggle active/inactive status.
  * Teacher Management: Register faculty, assign courses, toggle status.
  * Subject Management: Course code, title, instructor assignment.
  * Student Enrollment: Single student & bulk cohort enrollment into subjects.
  * Security Audit Logs: Full chronological history of logins, creations, overrides, and exports.

* **Instructor / Teacher Portal:**
  * Assigned course catalog with enrolled student count.
  * **Manual Attendance Register:** Select subject, date, time slot, lecture type; quick "Mark All Present" & "Mark All Absent"; individual Present/Late/Absent toggle pills.
  * **Ephemeral QR Attendance Session:** Specify expiry (5, 10, 15, 30 min); projects high-res QR code on classroom screen with real-time countdown timer; live polling feed of students checking in in real-time.
  * **Session History & Correction:** Review past lectures and edit attendance records with a **mandatory justification reason** saved to audit logs.

* **Student Portal:**
  * Personal dashboard with cumulative attendance percentage meter.
  * **75% Attendance Shortage Alert Banner:** Displayed prominently when attendance drops below 75% to prevent exam debarment.
  * Enrolled course cards with individual progress bars, attended/absent tallies, and exam eligibility status.
  * **Camera QR Scanner:** Built-in camera scanner widget with manual token entry alternative.
  * **Digital Verification Receipt:** Instant confirmation receipt showing USN, subject code, timestamp, and verification badge.
  * Personal attendance history with subject and status filters.

### 2. Reports & Analytics
* Multi-parameter filter: by Subject, Student, Status, and Date Range.
* One-click **CSV Report Download** streaming directly from MySQL.
* Visual Analytics dashboard with day-of-week attendance trends and shortage watchlist.

---

## Project Structure
```
attendence/
├── app.py                     # Main Flask Application & Routing
├── config.py                  # App & Database Configuration (.env reader)
├── database.py                # Database Abstraction (MySQL 8+ with auto SQLite fallback)
├── db_init.py                 # CLI Seeding Script with realistic demo data
├── schema.sql                 # Pure MySQL 8+ Relational Schema with Constraints
├── test_app.py                # Automated Unit Test Suite (8 test suites, 100% pass)
├── requirements.txt           # Python dependencies
├── run.bat                    # Windows launch script
├── package.json               # NPM script wrapper (npm run dev)
├── .env                       # Active environment configuration
├── .env.example               # Environment template
├── static/
│   ├── css/
│   │   └── style.css          # Custom SaaS design styling (lavender, navy, purple)
│   ├── js/
│   │   ├── main.js            # Bulk mark toggles, search filters, alert dismiss
│   │   └── qr_scanner.js      # Camera QR scanner & live countdown timer
│   └── images/
│       └── logo.svg           # SmartAttend SVG logo
├── templates/
│   ├── base.html              # Base layout with sidebar, topbar, and flash alerts
│   ├── landing.html           # Public landing page with live MySQL statistics
│   ├── login.html             # Role-based login with 1-click credential filler
│   ├── admin/                 # Admin Dashboard, Students, Teachers, Subjects, Enrollments, Audit Logs
│   ├── teacher/               # Teacher Dashboard, Manual Attendance, QR Creator, Live QR, Session History
│   ├── student/               # Student Dashboard, QR Check-in, Confirmation Receipt, History Log
│   ├── reports/               # Filtered Reports, Streaming CSV Export, Visual Analytics
│   └── errors/                # Custom 403, 404, 500 error pages
└── docs/
    ├── DATABASE_DESIGN.md     # ER Diagram in Mermaid, table specs, keys & constraints
    └── PROJECT_REPORT.md      # Mini-Project synopsis, architecture, and viva defense Q&A
```

---

## Technical Highlights
* **Security:** CSRF protection enabled across all forms via Flask-WTF, PBKDF2:SHA256 salted password hashing via Werkzeug, and parameterized SQL queries to eliminate SQL injection.
* **Database Relational Integrity:** Enforces composite unique constraint `uq_session_student (class_session_id, student_id)` preventing duplicate attendance per session.
* **Zero Orphan Records:** Foreign keys with `ON DELETE CASCADE` and `ON DELETE SET NULL`.
