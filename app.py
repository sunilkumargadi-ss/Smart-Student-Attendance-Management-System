import os
import io
import csv
import socket
import secrets
import datetime
import time
from functools import wraps
from flask import (
    Flask, render_template, request, redirect, url_for, 
    flash, session, jsonify, send_file, Response, g, abort
)
from flask_wtf.csrf import CSRFProtect, CSRFError
from werkzeug.security import generate_password_hash, check_password_hash
import qrcode

from config import Config
import database

def get_server_lan_ip():
    """
    Detect local machine's IPv4 address on the local network (Wi-Fi/LAN).
    Allows smartphones on the same Wi-Fi network to scan and reach the attendance app.
    Can also be overridden via SERVER_HOST_IP in .env.
    """
    custom_ip = os.environ.get('SERVER_HOST_IP')
    if custom_ip:
        return custom_ip.strip()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # Connect to a dummy public IP to trigger the default local routing interface
        s.connect(('8.8.8.8', 80))
        lan_ip = s.getsockname()[0]
        s.close()
        return lan_ip
    except Exception:
        try:
            return socket.gethostbyname(socket.gethostname())
        except Exception:
            return '127.0.0.1'

def get_server_base_url():
    """
    Returns the reachable base URL for QR codes and client check-in links.
    If accessing via localhost/127.0.0.1, automatically substitutes the machine's LAN IP
    so mobile devices scanning QR codes on the same Wi-Fi can reach the server.
    """
    custom_url = os.environ.get('SERVER_BASE_URL')
    if custom_url:
        return custom_url.rstrip('/')

    try:
        host = request.host.split(':')[0]
    except Exception:
        host = '127.0.0.1'

    # If already accessed via LAN IP or custom domain, keep request.host_url
    if host not in ('127.0.0.1', 'localhost', '::1', '0.0.0.0'):
        return request.host_url.rstrip('/')

    lan_ip = get_server_lan_ip()
    port = request.environ.get('SERVER_PORT', '5000')
    scheme = request.scheme or 'http'
    return f"{scheme}://{lan_ip}:{port}"

# In-memory Rate Limiting Tracker for Login Protection
# Maps IP/username -> {'attempts': count, 'lockout_until': timestamp}
LOGIN_ATTEMPTS = {}
MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_DURATION_SECONDS = 900 # 15 minutes

def sanitize_csv_cell(value):
    """
    Prevent CSV Formula Injection (CWE-1236).
    If a cell begins with '=', '+', '-', '@', '\t', or '\r',
    prepend a single quote (') so spreadsheet engines treat it strictly as text.
    """
    if value is None:
        return ""
    str_val = str(value)
    if str_val and str_val[0] in ('=', '+', '-', '@', '\t', '\r'):
        return f"'{str_val}"
    return str_val


app = Flask(__name__)
app.config.from_object(Config)

# Enable CSRF Protection
csrf = CSRFProtect(app)

# Register database teardown
app.teardown_appcontext(database.close_db)

# -------------------------------------------------------------
# Context Processors & Template Helpers
# -------------------------------------------------------------
@app.context_processor
def inject_global_data():
    """Inject common variables into all templates."""
    db_type = getattr(g, 'db_type', 'mysql')
    return {
        'current_user': session.get('user'),
        'current_year': datetime.datetime.now().year,
        'attendance_threshold': Config.ATTENDANCE_THRESHOLD,
        'db_type': db_type,
        'lan_ip': get_server_lan_ip()
    }

# -------------------------------------------------------------
# Authentication & Authorization Decorators
# -------------------------------------------------------------
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user' not in session:
            flash("Please sign in to access this page.", "warning")
            return redirect(url_for('login', next=request.url))
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user' not in session:
            return redirect(url_for('login'))
        if session['user']['role'] != 'admin':
            abort(403)
        return f(*args, **kwargs)
    return decorated_function

def teacher_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user' not in session:
            return redirect(url_for('login'))
        if session['user']['role'] not in ('teacher', 'admin'):
            abort(403)
        return f(*args, **kwargs)
    return decorated_function

def student_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user' not in session:
            target = request.full_path if request.query_string else request.path
            return redirect(url_for('login', next=target))
        if session['user']['role'] != 'student':
            abort(403)
        return f(*args, **kwargs)
    return decorated_function

# -------------------------------------------------------------
# Landing Page & Public Routes
# -------------------------------------------------------------
@app.route('/')
def index():
    if 'user' in session:
        role = session['user']['role']
        if role == 'admin':
            return redirect(url_for('admin_dashboard'))
        elif role == 'teacher':
            return redirect(url_for('teacher_dashboard'))
        elif role == 'student':
            return redirect(url_for('student_dashboard'))
            
    # Fetch live counts for landing page counters with graceful fallback
    try:
        s_row = database.query_one("SELECT COUNT(*) AS c FROM users WHERE role = 'student' AND account_status = 'active'")
        t_row = database.query_one("SELECT COUNT(*) AS c FROM users WHERE role = 'teacher' AND account_status = 'active'")
        sub_row = database.query_one("SELECT COUNT(*) AS c FROM subjects")
        rec_row = database.query_one("SELECT COUNT(*) AS c FROM attendance")
        stats = {
            'students': s_row['c'] if s_row else 5,
            'teachers': t_row['c'] if t_row else 2,
            'subjects': sub_row['c'] if sub_row else 4,
            'records': rec_row['c'] if rec_row else 35,
            'is_live': True
        }
    except Exception:
        stats = {
            'students': 5,
            'teachers': 2,
            'subjects': 4,
            'records': 35,
            'is_live': False
        }
    return render_template('landing.html', stats=stats)

@app.route('/login', methods=['GET', 'POST'])
def login():
    if 'user' in session:
        role = session['user']['role']
        if role == 'admin':
            return redirect(url_for('admin_dashboard'))
        elif role == 'teacher':
            return redirect(url_for('teacher_dashboard'))
        return redirect(url_for('student_dashboard'))

    client_ip = request.remote_addr or '127.0.0.1'

    # Check IP lockout status
    now_ts = time.time()
    rate_record = LOGIN_ATTEMPTS.get(client_ip, {'attempts': 0, 'lockout_until': 0})
    if rate_record['lockout_until'] > now_ts:
        remaining_secs = int(rate_record['lockout_until'] - now_ts)
        flash(f"Account access temporarily throttled due to multiple failed login attempts. Please wait {remaining_secs}s before retrying.", "danger")
        return render_template('login.html'), 429

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        if not username or not password:
            flash("Please enter both username and password.", "danger")
            return render_template('login.html')

        user = database.query_one(
            "SELECT * FROM users WHERE username = %s OR email = %s",
            (username, username)
        )

        if not user or not check_password_hash(user['password_hash'], password):
            rate_record['attempts'] += 1
            if rate_record['attempts'] >= MAX_LOGIN_ATTEMPTS:
                rate_record['lockout_until'] = now_ts + LOCKOUT_DURATION_SECONDS
                LOGIN_ATTEMPTS[client_ip] = rate_record
                database.log_audit(None, 'LOGIN_LOCKED', 'auth', None, f"IP {client_ip} locked out after {MAX_LOGIN_ATTEMPTS} failed attempts.")
                flash("Too many failed login attempts. Your IP has been temporarily locked for 15 minutes for security.", "danger")
                return render_template('login.html'), 429
            else:
                LOGIN_ATTEMPTS[client_ip] = rate_record
                attempts_left = MAX_LOGIN_ATTEMPTS - rate_record['attempts']
                flash(f"Invalid username or password. {attempts_left} attempt(s) remaining before security lockout.", "danger")
                return render_template('login.html')

        if user['account_status'] != 'active':
            flash("Your account is deactivated. Please contact the administrator.", "danger")
            return render_template('login.html')

        # Reset rate limiting counter upon successful authentication
        LOGIN_ATTEMPTS.pop(client_ip, None)

        # Store user details in session
        session['user'] = {
            'id': user['id'],
            'full_name': user['full_name'],
            'username': user['username'],
            'email': user['email'],
            'role': user['role'],
            'student_usn': user.get('student_usn')
        }
        
        # Log audit trail
        database.log_audit(user['id'], 'LOGIN', 'users', user['id'], f"User {user['username']} logged in successfully.")

        flash(f"Welcome back, {user['full_name']}!", "success")
        next_url = request.args.get('next') or request.form.get('next')
        if next_url and next_url.startswith('/'):
            return redirect(next_url)

        if user['role'] == 'admin':
            return redirect(url_for('admin_dashboard'))
        elif user['role'] == 'teacher':
            return redirect(url_for('teacher_dashboard'))
        else:
            return redirect(url_for('student_dashboard'))

    return render_template('login.html')

@app.route('/logout')
def logout():
    if 'user' in session:
        user_id = session['user']['id']
        username = session['user']['username']
        database.log_audit(user_id, 'LOGOUT', 'users', user_id, f"User {username} logged out.")
        session.clear()
        flash("You have been signed out successfully.", "info")
    return redirect(url_for('login'))

# -------------------------------------------------------------
# Admin Portal Routes
# -------------------------------------------------------------
@app.route('/admin/dashboard')
@admin_required
def admin_dashboard():
    # Fetch KPI metrics directly from database
    total_students = database.query_one("SELECT COUNT(*) AS c FROM users WHERE role = 'student'")['c']
    total_teachers = database.query_one("SELECT COUNT(*) AS c FROM users WHERE role = 'teacher'")['c']
    total_subjects = database.query_one("SELECT COUNT(*) AS c FROM subjects")['c']
    total_sessions = database.query_one("SELECT COUNT(*) AS c FROM class_sessions")['c']
    
    # Calculate overall attendance percentage
    att_stats = database.query_one("""
        SELECT 
            COUNT(*) AS total,
            SUM(CASE WHEN status = 'present' THEN 1 ELSE 0 END) AS present_count,
            SUM(CASE WHEN status = 'late' THEN 1 ELSE 0 END) AS late_count,
            SUM(CASE WHEN status = 'absent' THEN 1 ELSE 0 END) AS absent_count
        FROM attendance
    """)
    total_att = att_stats['total'] or 0
    present_att = att_stats['present_count'] or 0
    late_att = att_stats['late_count'] or 0
    absent_att = att_stats['absent_count'] or 0
    
    overall_percentage = round(((present_att + late_att) / total_att * 100), 1) if total_att > 0 else 0.0

    # Recent Audit Activity
    recent_activity = database.query_all("""
        SELECT a.id, a.action, a.entity_type, a.details, a.created_at, u.full_name, u.username, u.role
        FROM audit_logs a
        LEFT JOIN users u ON a.actor_user_id = u.id
        ORDER BY a.created_at DESC
        LIMIT 8
    """)

    # Subject-wise attendance breakdown for Chart.js
    subject_stats = database.query_all("""
        SELECT s.subject_code, s.subject_name,
               COUNT(a.id) AS total_records,
               SUM(CASE WHEN a.status = 'present' OR a.status = 'late' THEN 1 ELSE 0 END) AS attended_records
        FROM subjects s
        LEFT JOIN class_sessions cs ON s.id = cs.subject_id
        LEFT JOIN attendance a ON cs.id = a.class_session_id
        GROUP BY s.id, s.subject_code, s.subject_name
        ORDER BY s.subject_code ASC
    """)
    
    # Format for charts
    sub_labels = [row['subject_code'] for row in subject_stats]
    sub_rates = [
        round((row['attended_records'] / row['total_records'] * 100), 1) if row['total_records'] and row['total_records'] > 0 else 0
        for row in subject_stats
    ]

    return render_template('admin/dashboard.html',
        total_students=total_students,
        total_teachers=total_teachers,
        total_subjects=total_subjects,
        total_sessions=total_sessions,
        overall_percentage=overall_percentage,
        present_att=present_att,
        late_att=late_att,
        absent_att=absent_att,
        recent_activity=recent_activity,
        sub_labels=sub_labels,
        sub_rates=sub_rates
    )

@app.route('/admin/students', methods=['GET', 'POST'])
@admin_required
def admin_students():
    if request.method == 'POST':
        action = request.form.get('action')
        
        if action == 'create':
            full_name = request.form.get('full_name', '').strip()
            username = request.form.get('username', '').strip()
            email = request.form.get('email', '').strip()
            student_usn = request.form.get('student_usn', '').strip().upper()
            password = request.form.get('password', '').strip()

            if not all([full_name, username, email, student_usn, password]):
                flash("All student fields are required.", "danger")
            else:
                # Check uniqueness
                exists = database.query_one(
                    "SELECT id FROM users WHERE username = %s OR email = %s OR student_usn = %s",
                    (username, email, student_usn)
                )
                if exists:
                    flash("Student with this Username, Email, or USN already exists.", "danger")
                else:
                    pw_hash = generate_password_hash(password)
                    new_id = database.execute_write(
                        """INSERT INTO users (full_name, username, email, password_hash, role, student_usn, account_status)
                           VALUES (%s, %s, %s, %s, 'student', %s, 'active')""",
                        (full_name, username, email, pw_hash, student_usn)
                    )
                    database.log_audit(session['user']['id'], 'CREATE_STUDENT', 'users', new_id, f"Added student {full_name} ({student_usn})")
                    flash(f"Student {full_name} registered successfully!", "success")

        elif action == 'toggle_status':
            student_id = request.form.get('student_id')
            student = database.query_one("SELECT * FROM users WHERE id = %s AND role = 'student'", (student_id,))
            if student:
                new_status = 'inactive' if student['account_status'] == 'active' else 'active'
                database.execute_write("UPDATE users SET account_status = %s WHERE id = %s", (new_status, student_id))
                database.log_audit(session['user']['id'], 'UPDATE_STATUS', 'users', student_id, f"Changed status to {new_status}")
                flash(f"Student account {new_status.capitalize()}d successfully.", "info")

        elif action == 'edit':
            student_id = request.form.get('student_id')
            full_name = request.form.get('full_name', '').strip()
            email = request.form.get('email', '').strip()
            student_usn = request.form.get('student_usn', '').strip().upper()
            new_password = request.form.get('password', '').strip()

            if new_password:
                pw_hash = generate_password_hash(new_password)
                database.execute_write(
                    "UPDATE users SET full_name = %s, email = %s, student_usn = %s, password_hash = %s WHERE id = %s",
                    (full_name, email, student_usn, pw_hash, student_id)
                )
            else:
                database.execute_write(
                    "UPDATE users SET full_name = %s, email = %s, student_usn = %s WHERE id = %s",
                    (full_name, email, student_usn, student_id)
                )
            database.log_audit(session['user']['id'], 'EDIT_STUDENT', 'users', student_id, f"Updated info for student {full_name}")
            flash(f"Student details updated successfully.", "success")

        return redirect(url_for('admin_students'))

    # Search and Filter
    q = request.args.get('q', '').strip()
    status_filter = request.args.get('status', '').strip()

    sql = """
        SELECT u.id, u.full_name, u.username, u.email, u.student_usn, u.account_status, u.created_at,
               COUNT(e.id) AS enrolled_courses
        FROM users u
        LEFT JOIN enrollments e ON u.id = e.student_id
        WHERE u.role = 'student'
    """
    params = []
    if q:
        sql += " AND (u.full_name LIKE %s OR u.username LIKE %s OR u.student_usn LIKE %s OR u.email LIKE %s)"
        like_q = f"%{q}%"
        params.extend([like_q, like_q, like_q, like_q])
    if status_filter in ('active', 'inactive'):
        sql += " AND u.account_status = %s"
        params.append(status_filter)

    sql += " GROUP BY u.id, u.full_name, u.username, u.email, u.student_usn, u.account_status, u.created_at ORDER BY u.student_usn ASC"
    students = database.query_all(sql, params)

    return render_template('admin/students.html', students=students, q=q, status_filter=status_filter)

@app.route('/admin/teachers', methods=['GET', 'POST'])
@admin_required
def admin_teachers():
    if request.method == 'POST':
        action = request.form.get('action')

        if action == 'create':
            full_name = request.form.get('full_name', '').strip()
            username = request.form.get('username', '').strip()
            email = request.form.get('email', '').strip()
            password = request.form.get('password', '').strip()

            if not all([full_name, username, email, password]):
                flash("All faculty fields are required.", "danger")
            else:
                exists = database.query_one("SELECT id FROM users WHERE username = %s OR email = %s", (username, email))
                if exists:
                    flash("Teacher with this Username or Email already exists.", "danger")
                else:
                    pw_hash = generate_password_hash(password)
                    new_id = database.execute_write(
                        """INSERT INTO users (full_name, username, email, password_hash, role, account_status)
                           VALUES (%s, %s, %s, %s, 'teacher', 'active')""",
                        (full_name, username, email, pw_hash)
                    )
                    database.log_audit(session['user']['id'], 'CREATE_TEACHER', 'users', new_id, f"Added faculty {full_name}")
                    flash(f"Teacher {full_name} registered successfully!", "success")

        elif action == 'toggle_status':
            teacher_id = request.form.get('teacher_id')
            teacher = database.query_one("SELECT * FROM users WHERE id = %s AND role = 'teacher'", (teacher_id,))
            if teacher:
                new_status = 'inactive' if teacher['account_status'] == 'active' else 'active'
                database.execute_write("UPDATE users SET account_status = %s WHERE id = %s", (new_status, teacher_id))
                database.log_audit(session['user']['id'], 'UPDATE_STATUS', 'users', teacher_id, f"Faculty status changed to {new_status}")
                flash(f"Faculty account status updated to {new_status}.", "info")

        return redirect(url_for('admin_teachers'))

    teachers = database.query_all("""
        SELECT u.id, u.full_name, u.username, u.email, u.account_status, u.created_at,
               COUNT(s.id) AS assigned_subjects
        FROM users u
        LEFT JOIN subjects s ON u.id = s.teacher_id
        WHERE u.role = 'teacher'
        GROUP BY u.id, u.full_name, u.username, u.email, u.account_status, u.created_at
        ORDER BY u.full_name ASC
    """)
    return render_template('admin/teachers.html', teachers=teachers)

@app.route('/admin/subjects', methods=['GET', 'POST'])
@admin_required
def admin_subjects():
    if request.method == 'POST':
        action = request.form.get('action')

        if action == 'create':
            subject_code = request.form.get('subject_code', '').strip().upper()
            subject_name = request.form.get('subject_name', '').strip()
            teacher_id = request.form.get('teacher_id') or None

            if not subject_code or not subject_name:
                flash("Subject code and name are required.", "danger")
            else:
                exists = database.query_one("SELECT id FROM subjects WHERE subject_code = %s", (subject_code,))
                if exists:
                    flash(f"Subject with code {subject_code} already exists.", "danger")
                else:
                    new_id = database.execute_write(
                        "INSERT INTO subjects (subject_code, subject_name, teacher_id) VALUES (%s, %s, %s)",
                        (subject_code, subject_name, teacher_id)
                    )
                    database.log_audit(session['user']['id'], 'CREATE_SUBJECT', 'subjects', new_id, f"Created {subject_code} - {subject_name}")
                    flash(f"Subject {subject_code} created successfully!", "success")

        elif action == 'edit':
            subject_id = request.form.get('subject_id')
            subject_name = request.form.get('subject_name', '').strip()
            teacher_id = request.form.get('teacher_id') or None

            database.execute_write(
                "UPDATE subjects SET subject_name = %s, teacher_id = %s WHERE id = %s",
                (subject_name, teacher_id, subject_id)
            )
            database.log_audit(session['user']['id'], 'EDIT_SUBJECT', 'subjects', subject_id, f"Updated subject {subject_id}")
            flash("Subject updated successfully.", "success")

        elif action == 'delete':
            subject_id = request.form.get('subject_id')
            database.execute_write("DELETE FROM subjects WHERE id = %s", (subject_id,))
            database.log_audit(session['user']['id'], 'DELETE_SUBJECT', 'subjects', subject_id, f"Deleted subject {subject_id}")
            flash("Subject deleted successfully.", "info")

        return redirect(url_for('admin_subjects'))

    subjects = database.query_all("""
        SELECT s.id, s.subject_code, s.subject_name, s.created_at,
               u.id AS teacher_id, u.full_name AS teacher_name,
               COUNT(e.id) AS enrolled_students
        FROM subjects s
        LEFT JOIN users u ON s.teacher_id = u.id
        LEFT JOIN enrollments e ON s.id = e.subject_id
        GROUP BY s.id, s.subject_code, s.subject_name, s.created_at, u.id, u.full_name
        ORDER BY s.subject_code ASC
    """)
    active_teachers = database.query_all("SELECT id, full_name FROM users WHERE role = 'teacher' AND account_status = 'active' ORDER BY full_name")
    return render_template('admin/subjects.html', subjects=subjects, teachers=active_teachers)

@app.route('/admin/enrollments', methods=['GET', 'POST'])
@admin_required
def admin_enrollments():
    if request.method == 'POST':
        action = request.form.get('action')

        if action == 'enroll_single':
            student_id = request.form.get('student_id')
            subject_id = request.form.get('subject_id')

            if student_id and subject_id:
                try:
                    database.execute_write(
                        "INSERT INTO enrollments (student_id, subject_id) VALUES (%s, %s)",
                        (student_id, subject_id)
                    )
                    database.log_audit(session['user']['id'], 'ENROLL_STUDENT', 'enrollments', None, f"Enrolled student {student_id} in subject {subject_id}")
                    flash("Student enrolled successfully!", "success")
                except Exception:
                    flash("Student is already enrolled in this subject.", "warning")

        elif action == 'remove':
            enrollment_id = request.form.get('enrollment_id')
            database.execute_write("DELETE FROM enrollments WHERE id = %s", (enrollment_id,))
            flash("Enrollment removed.", "info")

        elif action == 'bulk_enroll':
            subject_id = request.form.get('subject_id')
            student_ids = request.form.getlist('student_ids')
            if subject_id and student_ids:
                count = 0
                for sid in student_ids:
                    try:
                        database.execute_write(
                            "INSERT INTO enrollments (student_id, subject_id) VALUES (%s, %s)",
                            (sid, subject_id)
                        )
                        count += 1
                    except Exception:
                        pass
                flash(f"Successfully enrolled {count} student(s) into selected subject.", "success")

        return redirect(url_for('admin_enrollments', subject_id=request.form.get('subject_id', '')))

    selected_subject_id = request.args.get('subject_id', type=int)
    subjects = database.query_all("SELECT id, subject_code, subject_name FROM subjects ORDER BY subject_code")
    students = database.query_all("SELECT id, full_name, student_usn FROM users WHERE role = 'student' AND account_status = 'active' ORDER BY student_usn")

    current_enrollments = []
    if selected_subject_id:
        current_enrollments = database.query_all("""
            SELECT e.id, e.enrolled_at, u.id AS student_id, u.full_name, u.student_usn, u.email
            FROM enrollments e
            JOIN users u ON e.student_id = u.id
            WHERE e.subject_id = %s
            ORDER BY u.student_usn ASC
        """, (selected_subject_id,))

    return render_template('admin/enrollments.html', 
        subjects=subjects, 
        students=students, 
        selected_subject_id=selected_subject_id,
        current_enrollments=current_enrollments
    )

@app.route('/admin/audit-logs')
@admin_required
def admin_audit_logs():
    logs = database.query_all("""
        SELECT a.id, a.action, a.entity_type, a.entity_id, a.details, a.created_at,
               u.full_name, u.username, u.role
        FROM audit_logs a
        LEFT JOIN users u ON a.actor_user_id = u.id
        ORDER BY a.created_at DESC
        LIMIT 100
    """)
    return render_template('admin/audit_logs.html', logs=logs)

# -------------------------------------------------------------
# Teacher Portal Routes
# -------------------------------------------------------------
@app.route('/teacher/dashboard')
@teacher_required
def teacher_dashboard():
    teacher_id = session['user']['id']
    is_admin = session['user']['role'] == 'admin'

    # Assigned subjects
    if is_admin:
        assigned_subjects = database.query_all("""
            SELECT s.id, s.subject_code, s.subject_name, COUNT(e.id) AS student_count
            FROM subjects s
            LEFT JOIN enrollments e ON s.id = e.subject_id
            GROUP BY s.id, s.subject_code, s.subject_name
            ORDER BY s.subject_code ASC
        """)
    else:
        assigned_subjects = database.query_all("""
            SELECT s.id, s.subject_code, s.subject_name, COUNT(e.id) AS student_count
            FROM subjects s
            LEFT JOIN enrollments e ON s.id = e.subject_id
            WHERE s.teacher_id = %s
            GROUP BY s.id, s.subject_code, s.subject_name
            ORDER BY s.subject_code ASC
        """, (teacher_id,))

    # Recent class sessions
    recent_sessions = database.query_all("""
        SELECT cs.id, cs.class_date, cs.start_time, cs.end_time, cs.session_type, cs.status,
               s.subject_code, s.subject_name,
               COUNT(a.id) AS total_marked,
               SUM(CASE WHEN a.status = 'present' THEN 1 ELSE 0 END) AS present_count
        FROM class_sessions cs
        JOIN subjects s ON cs.subject_id = s.id
        LEFT JOIN attendance a ON cs.id = a.class_session_id
        WHERE cs.teacher_id = %s OR %s = 1
        GROUP BY cs.id, cs.class_date, cs.start_time, cs.end_time, cs.session_type, cs.status, s.subject_code, s.subject_name
        ORDER BY cs.class_date DESC, cs.start_time DESC
        LIMIT 6
    """, (teacher_id, 1 if is_admin else 0))

    return render_template('teacher/dashboard.html',
        assigned_subjects=assigned_subjects,
        recent_sessions=recent_sessions
    )

@app.route('/teacher/attendance/manual', methods=['GET', 'POST'])
@teacher_required
def manual_attendance():
    teacher_id = session['user']['id']
    is_admin = session['user']['role'] == 'admin'

    # Get authorized subjects
    if is_admin:
        subjects = database.query_all("SELECT id, subject_code, subject_name FROM subjects ORDER BY subject_code")
    else:
        subjects = database.query_all("SELECT id, subject_code, subject_name FROM subjects WHERE teacher_id = %s ORDER BY subject_code", (teacher_id,))

    selected_subject_id = request.args.get('subject_id', type=int)
    if not selected_subject_id and subjects:
        selected_subject_id = subjects[0]['id']

    students = []
    if selected_subject_id:
        students = database.query_all("""
            SELECT u.id, u.full_name, u.student_usn, u.email
            FROM enrollments e
            JOIN users u ON e.student_id = u.id
            WHERE e.subject_id = %s AND u.account_status = 'active'
            ORDER BY u.student_usn ASC
        """, (selected_subject_id,))

    if request.method == 'POST':
        subject_id = request.form.get('subject_id', type=int)
        class_date = request.form.get('class_date', str(datetime.date.today()))
        start_time = request.form.get('start_time', '09:00:00')
        end_time = request.form.get('end_time', '10:00:00')
        session_type = request.form.get('session_type', 'lecture')

        if not subject_id or not students:
            flash("Cannot record attendance: No students enrolled or invalid subject.", "danger")
            return redirect(url_for('manual_attendance', subject_id=subject_id))

        # 1. Create Class Session Record
        session_id = database.execute_write("""
            INSERT INTO class_sessions (subject_id, teacher_id, class_date, start_time, end_time, session_type, status)
            VALUES (%s, %s, %s, %s, %s, %s, 'completed')
        """, (subject_id, teacher_id, class_date, start_time, end_time, session_type))

        # 2. Insert attendance status for each enrolled student
        attendance_batch = []
        for s in students:
            status_val = request.form.get(f"status_{s['id']}", 'absent')
            attendance_batch.append((session_id, s['id'], status_val, teacher_id, 'manual'))

        database.execute_many("""
            INSERT INTO attendance (class_session_id, student_id, status, marked_by, marking_method)
            VALUES (%s, %s, %s, %s, %s)
        """, attendance_batch)

        database.log_audit(
            teacher_id, 'MANUAL_ATTENDANCE', 'class_sessions', session_id,
            f"Recorded manual attendance for session #{session_id} ({len(attendance_batch)} students)"
        )

        flash(f"Attendance successfully recorded for {len(attendance_batch)} students!", "success")
        return redirect(url_for('session_history'))

    today_str = datetime.date.today().isoformat()
    return render_template('teacher/manual_attendance.html',
        subjects=subjects,
        selected_subject_id=selected_subject_id,
        students=students,
        today_str=today_str
    )

@app.route('/teacher/qr/create', methods=['GET', 'POST'])
@teacher_required
def qr_create():
    teacher_id = session['user']['id']
    is_admin = session['user']['role'] == 'admin'

    if is_admin:
        subjects = database.query_all("SELECT id, subject_code, subject_name FROM subjects ORDER BY subject_code")
    else:
        subjects = database.query_all("SELECT id, subject_code, subject_name FROM subjects WHERE teacher_id = %s ORDER BY subject_code", (teacher_id,))

    active_qr_session = None
    if request.method == 'POST':
        subject_id = request.form.get('subject_id', type=int)
        duration_minutes = request.form.get('duration', type=int) or Config.QR_DEFAULT_EXPIRY_MINUTES
        session_type = request.form.get('session_type', 'lecture')

        now = datetime.datetime.now()
        expires_at = now + datetime.timedelta(minutes=duration_minutes)

        # Create class session
        start_time_str = now.strftime('%H:%M:%S')
        end_time_str = (now + datetime.timedelta(hours=1)).strftime('%H:%M:%S')
        
        class_sess_id = database.execute_write("""
            INSERT INTO class_sessions (subject_id, teacher_id, class_date, start_time, end_time, session_type, status)
            VALUES (%s, %s, %s, %s, %s, %s, 'scheduled')
        """, (subject_id, teacher_id, now.date().isoformat(), start_time_str, end_time_str, session_type))

        # Generate secure random token
        token_hash = secrets.token_urlsafe(24)

        qr_id = database.execute_write("""
            INSERT INTO qr_sessions (class_session_id, token_hash, starts_at, expires_at, is_active, created_by)
            VALUES (%s, %s, %s, %s, 1, %s)
        """, (class_sess_id, token_hash, now.strftime('%Y-%m-%d %H:%M:%S'), expires_at.strftime('%Y-%m-%d %H:%M:%S'), teacher_id))

        database.log_audit(teacher_id, 'CREATE_QR_SESSION', 'qr_sessions', qr_id, f"Initiated {duration_minutes}-min QR session for subject #{subject_id}")
        return redirect(url_for('qr_live_view', qr_id=qr_id))

    return render_template('teacher/qr_create.html', subjects=subjects)

@app.route('/teacher/qr/<int:qr_id>')
@teacher_required
def qr_live_view(qr_id):
    qr_sess = database.query_one("""
        SELECT qr.*, cs.subject_id, cs.class_date, s.subject_code, s.subject_name
        FROM qr_sessions qr
        JOIN class_sessions cs ON qr.class_session_id = cs.id
        JOIN subjects s ON cs.subject_id = s.id
        WHERE qr.id = %s
    """, (qr_id,))

    if not qr_sess:
        flash("QR session not found.", "danger")
        return redirect(url_for('teacher_dashboard'))

    # Build check-in URL for QR code encoding (uses LAN IP for mobile reachability)
    checkin_url = get_server_base_url() + url_for('student_checkin_token', token=qr_sess['token_hash'])

    # Get list of already checked-in students
    attended_students = database.query_all("""
        SELECT a.marked_at, u.full_name, u.student_usn
        FROM attendance a
        JOIN users u ON a.student_id = u.id
        WHERE a.class_session_id = %s
        ORDER BY a.marked_at DESC
    """, (qr_sess['class_session_id'],))

    return render_template('teacher/qr_live.html',
        qr_sess=qr_sess,
        checkin_url=checkin_url,
        attended_students=attended_students
    )

@app.route('/api/qr/<int:qr_id>/live-feed')
@teacher_required
def qr_live_feed(qr_id):
    """API endpoint to poll checked-in students during live QR presentation."""
    qr_sess = database.query_one("SELECT class_session_id, expires_at, is_active FROM qr_sessions WHERE id = %s", (qr_id,))
    if not qr_sess:
        return jsonify({'error': 'Not found'}), 404

    attended = database.query_all("""
        SELECT a.marked_at, u.full_name, u.student_usn
        FROM attendance a
        JOIN users u ON a.student_id = u.id
        WHERE a.class_session_id = %s
        ORDER BY a.marked_at DESC
    """, (qr_sess['class_session_id'],))

    return jsonify({
        'count': len(attended),
        'students': attended,
        'expires_at': str(qr_sess['expires_at']),
        'is_active': bool(qr_sess['is_active'])
    })

@app.route('/teacher/sessions')
@teacher_required
def session_history():
    teacher_id = session['user']['id']
    is_admin = session['user']['role'] == 'admin'

    sessions = database.query_all("""
        SELECT cs.id, cs.class_date, cs.start_time, cs.end_time, cs.session_type, cs.status,
               s.subject_code, s.subject_name,
               u.full_name AS teacher_name,
               COUNT(a.id) AS total_students,
               SUM(CASE WHEN a.status = 'present' THEN 1 ELSE 0 END) AS present_count,
               SUM(CASE WHEN a.status = 'late' THEN 1 ELSE 0 END) AS late_count,
               SUM(CASE WHEN a.status = 'absent' THEN 1 ELSE 0 END) AS absent_count
        FROM class_sessions cs
        JOIN subjects s ON cs.subject_id = s.id
        JOIN users u ON cs.teacher_id = u.id
        LEFT JOIN attendance a ON cs.id = a.class_session_id
        WHERE cs.teacher_id = %s OR %s = 1
        GROUP BY cs.id, cs.class_date, cs.start_time, cs.end_time, cs.session_type, cs.status, s.subject_code, s.subject_name, u.full_name
        ORDER BY cs.class_date DESC, cs.start_time DESC
    """, (teacher_id, 1 if is_admin else 0))

    return render_template('teacher/session_history.html', sessions=sessions)

@app.route('/teacher/sessions/<int:session_id>/edit', methods=['GET', 'POST'])
@teacher_required
def edit_session_attendance(session_id):
    teacher_id = session['user']['id']
    is_admin = session['user']['role'] == 'admin'

    sess_info = database.query_one("""
        SELECT cs.*, s.subject_code, s.subject_name, u.full_name AS teacher_name
        FROM class_sessions cs
        JOIN subjects s ON cs.subject_id = s.id
        JOIN users u ON cs.teacher_id = u.id
        WHERE cs.id = %s
    """, (session_id,))

    if not sess_info:
        flash("Session not found.", "danger")
        return redirect(url_for('session_history'))

    # Security check: only assigned teacher or admin
    if not is_admin and sess_info['teacher_id'] != teacher_id:
        abort(403)

    if request.method == 'POST':
        justification = request.form.get('justification', '').strip()
        if not justification:
            flash("Audit Requirement: A justification note is required to correct attendance records.", "danger")
        else:
            records = database.query_all("SELECT student_id, status FROM attendance WHERE class_session_id = %s", (session_id,))
            changes_count = 0
            for r in records:
                sid = r['student_id']
                new_status = request.form.get(f"status_{sid}")
                if new_status and new_status != r['status']:
                    database.execute_write(
                        "UPDATE attendance SET status = %s, marked_by = %s, updated_at = CURRENT_TIMESTAMP WHERE class_session_id = %s AND student_id = %s",
                        (new_status, teacher_id, session_id, sid)
                    )
                    changes_count += 1

            database.log_audit(
                teacher_id, 'EDIT_ATTENDANCE', 'class_sessions', session_id,
                f"Updated {changes_count} attendance records for session #{session_id}. Reason: {justification}"
            )
            flash(f"Successfully updated attendance with audit logging ({changes_count} changes saved).", "success")
            return redirect(url_for('session_history'))

    # Load students in this session
    attendance_list = database.query_all("""
        SELECT a.id, a.status, a.marking_method, a.marked_at, a.updated_at,
               u.id AS student_id, u.full_name, u.student_usn
        FROM attendance a
        JOIN users u ON a.student_id = u.id
        WHERE a.class_session_id = %s
        ORDER BY u.student_usn ASC
    """, (session_id,))

    return render_template('teacher/edit_attendance.html', session=sess_info, attendance_list=attendance_list)

# -------------------------------------------------------------
# Student Portal Routes
# -------------------------------------------------------------
@app.route('/student/dashboard')
@student_required
def student_dashboard():
    student_id = session['user']['id']

    # Enrolled subjects and subject-wise attendance statistics
    subject_stats = database.query_all("""
        SELECT s.id AS subject_id, s.subject_code, s.subject_name, u.full_name AS teacher_name,
               COUNT(cs.id) AS total_classes,
               SUM(CASE WHEN a.status = 'present' THEN 1 ELSE 0 END) AS present_count,
               SUM(CASE WHEN a.status = 'late' THEN 1 ELSE 0 END) AS late_count,
               SUM(CASE WHEN a.status = 'absent' THEN 1 ELSE 0 END) AS absent_count
        FROM enrollments e
        JOIN subjects s ON e.subject_id = s.id
        LEFT JOIN users u ON s.teacher_id = u.id
        LEFT JOIN class_sessions cs ON s.id = cs.subject_id
        LEFT JOIN attendance a ON cs.id = a.class_session_id AND a.student_id = e.student_id
        WHERE e.student_id = %s
        GROUP BY s.id, s.subject_code, s.subject_name, u.full_name
        ORDER BY s.subject_code ASC
    """, (student_id,))

    # Calculate overall metrics
    total_classes = 0
    total_present = 0
    total_late = 0
    total_absent = 0

    enriched_subjects = []
    has_shortage = False

    for sub in subject_stats:
        tc = sub['total_classes'] or 0
        p = sub['present_count'] or 0
        l = sub['late_count'] or 0
        ab = sub['absent_count'] or 0
        
        total_classes += tc
        total_present += p
        total_late += l
        total_absent += ab

        pct = round(((p + l) / tc * 100), 1) if tc > 0 else 100.0
        is_low = pct < Config.ATTENDANCE_THRESHOLD
        if is_low and tc > 0:
            has_shortage = True

        enriched_subjects.append({
            **sub,
            'percentage': pct,
            'is_shortage': is_low and tc > 0
        })

    overall_pct = round(((total_present + total_late) / total_classes * 100), 1) if total_classes > 0 else 100.0
    overall_shortage = overall_pct < Config.ATTENDANCE_THRESHOLD and total_classes > 0

    # Recent 6 attendance entries for student
    recent_records = database.query_all("""
        SELECT a.status, a.marking_method, a.marked_at,
               cs.class_date, cs.session_type, s.subject_code, s.subject_name
        FROM attendance a
        JOIN class_sessions cs ON a.class_session_id = cs.id
        JOIN subjects s ON cs.subject_id = s.id
        WHERE a.student_id = %s
        ORDER BY cs.class_date DESC, a.marked_at DESC
        LIMIT 6
    """, (student_id,))

    return render_template('student/dashboard.html',
        subjects=enriched_subjects,
        total_classes=total_classes,
        total_present=total_present,
        total_late=total_late,
        total_absent=total_absent,
        overall_pct=overall_pct,
        overall_shortage=overall_shortage,
        recent_records=recent_records
    )

@app.route('/student/checkin', methods=['GET', 'POST'])
@student_required
def student_checkin():
    if request.method == 'POST':
        token = request.form.get('token', '').strip()
        if not token:
            flash("Please enter or scan a valid attendance code.", "danger")
            return render_template('student/checkin.html')
        return redirect(url_for('student_checkin_token', token=token))
        
    return render_template('student/checkin.html')

@app.route('/student/checkin/<token>')
@student_required
def student_checkin_token(token):
    student_id = session['user']['id']

    # 1. Look up active QR session by token
    qr_sess = database.query_one("""
        SELECT qr.*, cs.subject_id, cs.class_date, cs.start_time, s.subject_code, s.subject_name
        FROM qr_sessions qr
        JOIN class_sessions cs ON qr.class_session_id = cs.id
        JOIN subjects s ON cs.subject_id = s.id
        WHERE qr.token_hash = %s
    """, (token,))

    if not qr_sess:
        flash("Invalid QR code or session not found.", "danger")
        return redirect(url_for('student_checkin'))

    # 2. Check if expired or deactivated
    now = datetime.datetime.now()
    expires_at = qr_sess['expires_at']
    if isinstance(expires_at, str):
        expires_at = datetime.datetime.fromisoformat(expires_at)

    if not qr_sess['is_active'] or now > expires_at:
        flash("This QR attendance session has expired. Please inform your instructor.", "danger")
        return redirect(url_for('student_checkin'))

    # 3. Check if student is enrolled in this subject
    enrollment = database.query_one(
        "SELECT id FROM enrollments WHERE student_id = %s AND subject_id = %s",
        (student_id, qr_sess['subject_id'])
    )
    if not enrollment:
        flash(f"You are not enrolled in {qr_sess['subject_code']} - {qr_sess['subject_name']}.", "danger")
        return redirect(url_for('student_checkin'))

    # 4. Check if student is already marked
    existing_att = database.query_one(
        "SELECT id, status, marked_at FROM attendance WHERE class_session_id = %s AND student_id = %s",
        (qr_sess['class_session_id'], student_id)
    )

    if existing_att:
        flash("You have already recorded your attendance for this class session.", "info")
        return render_template('student/checkin_confirm.html', 
            qr_sess=qr_sess, 
            status=existing_att['status'], 
            already_recorded=True,
            marked_at=existing_att['marked_at']
        )

    # 5. Record attendance as Present via QR
    marked_time = datetime.datetime.now()
    database.execute_write("""
        INSERT INTO attendance (class_session_id, student_id, status, marked_by, marking_method, marked_at)
        VALUES (%s, %s, 'present', %s, 'qr_code', %s)
    """, (qr_sess['class_session_id'], student_id, qr_sess['created_by'], marked_time.strftime('%Y-%m-%d %H:%M:%S')))

    database.log_audit(student_id, 'QR_CHECKIN', 'attendance', qr_sess['class_session_id'], f"Student checked in via QR code for {qr_sess['subject_code']}")

    return render_template('student/checkin_confirm.html',
        qr_sess=qr_sess,
        status='present',
        already_recorded=False,
        marked_at=marked_time
    )

@app.route('/student/history')
@student_required
def student_history():
    student_id = session['user']['id']

    # Filter parameters
    subject_id = request.args.get('subject_id', type=int)
    status_filter = request.args.get('status', '').strip()

    sql = """
        SELECT a.id, a.status, a.marking_method, a.marked_at,
               cs.class_date, cs.start_time, cs.end_time, cs.session_type,
               s.subject_code, s.subject_name, u.full_name AS teacher_name
        FROM attendance a
        JOIN class_sessions cs ON a.class_session_id = cs.id
        JOIN subjects s ON cs.subject_id = s.id
        JOIN users u ON cs.teacher_id = u.id
        WHERE a.student_id = %s
    """
    params = [student_id]

    if subject_id:
        sql += " AND s.id = %s"
        params.append(subject_id)
    if status_filter in ('present', 'absent', 'late'):
        sql += " AND a.status = %s"
        params.append(status_filter)

    sql += " ORDER BY cs.class_date DESC, cs.start_time DESC"
    records = database.query_all(sql, params)

    # Enrolled subjects for filter dropdown
    enrolled_subjects = database.query_all("""
        SELECT s.id, s.subject_code, s.subject_name
        FROM enrollments e
        JOIN subjects s ON e.subject_id = s.id
        WHERE e.student_id = %s
        ORDER BY s.subject_code
    """, (student_id,))

    return render_template('student/history.html',
        records=records,
        subjects=enrolled_subjects,
        selected_subject_id=subject_id,
        status_filter=status_filter
    )

# -------------------------------------------------------------
# Reports, Analytics & CSV Export Routes
# -------------------------------------------------------------
@app.route('/reports')
@login_required
def reports():
    user = session['user']
    role = user['role']

    # Filter params
    subject_id = request.args.get('subject_id', type=int)
    student_id = request.args.get('student_id', type=int)
    status_filter = request.args.get('status', '').strip()
    from_date = request.args.get('from_date', '').strip()
    to_date = request.args.get('to_date', '').strip()

    # Base query
    sql = """
        SELECT a.id, a.status, a.marking_method, a.marked_at,
               cs.class_date, cs.start_time, cs.end_time, cs.session_type,
               s.subject_code, s.subject_name,
               u_stu.full_name AS student_name, u_stu.student_usn,
               u_tea.full_name AS teacher_name
        FROM attendance a
        JOIN class_sessions cs ON a.class_session_id = cs.id
        JOIN subjects s ON cs.subject_id = s.id
        JOIN users u_stu ON a.student_id = u_stu.id
        JOIN users u_tea ON cs.teacher_id = u_tea.id
        WHERE 1=1
    """
    params = []

    # Enforce role-based data boundaries
    if role == 'student':
        sql += " AND a.student_id = %s"
        params.append(user['id'])
    elif role == 'teacher':
        sql += " AND cs.teacher_id = %s"
        params.append(user['id'])

    # Apply filters
    if subject_id:
        sql += " AND s.id = %s"
        params.append(subject_id)
    if student_id and role != 'student':
        sql += " AND a.student_id = %s"
        params.append(student_id)
    if status_filter in ('present', 'absent', 'late'):
        sql += " AND a.status = %s"
        params.append(status_filter)
    if from_date:
        sql += " AND cs.class_date >= %s"
        params.append(from_date)
    if to_date:
        sql += " AND cs.class_date <= %s"
        params.append(to_date)

    sql += " ORDER BY cs.class_date DESC, cs.start_time DESC LIMIT 200"
    records = database.query_all(sql, params)

    # Filter dropdown options
    if role == 'student':
        subjects = database.query_all("SELECT s.id, s.subject_code, s.subject_name FROM enrollments e JOIN subjects s ON e.subject_id = s.id WHERE e.student_id = %s ORDER BY s.subject_code", (user['id'],))
        students = []
    elif role == 'teacher':
        subjects = database.query_all("SELECT id, subject_code, subject_name FROM subjects WHERE teacher_id = %s ORDER BY subject_code", (user['id'],))
        students = database.query_all("SELECT DISTINCT u.id, u.full_name, u.student_usn FROM users u JOIN enrollments e ON u.id = e.student_id JOIN subjects s ON e.subject_id = s.id WHERE s.teacher_id = %s ORDER BY u.student_usn", (user['id'],))
    else:
        subjects = database.query_all("SELECT id, subject_code, subject_name FROM subjects ORDER BY subject_code")
        students = database.query_all("SELECT id, full_name, student_usn FROM users WHERE role = 'student' ORDER BY student_usn")

    return render_template('reports/index.html',
        records=records,
        subjects=subjects,
        students=students,
        selected_subject_id=subject_id,
        selected_student_id=student_id,
        status_filter=status_filter,
        from_date=from_date,
        to_date=to_date
    )

@app.route('/reports/export-csv')
@login_required
def export_csv():
    user = session['user']
    role = user['role']

    subject_id = request.args.get('subject_id', type=int)
    student_id = request.args.get('student_id', type=int)
    status_filter = request.args.get('status', '').strip()
    from_date = request.args.get('from_date', '').strip()
    to_date = request.args.get('to_date', '').strip()

    sql = """
        SELECT cs.class_date, cs.start_time, cs.end_time, cs.session_type,
               s.subject_code, s.subject_name,
               u_stu.full_name AS student_name, u_stu.student_usn,
               a.status, a.marking_method, a.marked_at,
               u_tea.full_name AS teacher_name
        FROM attendance a
        JOIN class_sessions cs ON a.class_session_id = cs.id
        JOIN subjects s ON cs.subject_id = s.id
        JOIN users u_stu ON a.student_id = u_stu.id
        JOIN users u_tea ON cs.teacher_id = u_tea.id
        WHERE 1=1
    """
    params = []

    if role == 'student':
        sql += " AND a.student_id = %s"
        params.append(user['id'])
    elif role == 'teacher':
        sql += " AND cs.teacher_id = %s"
        params.append(user['id'])

    if subject_id:
        sql += " AND s.id = %s"
        params.append(subject_id)
    if student_id and role != 'student':
        sql += " AND a.student_id = %s"
        params.append(student_id)
    if status_filter in ('present', 'absent', 'late'):
        sql += " AND a.status = %s"
        params.append(status_filter)
    if from_date:
        sql += " AND cs.class_date >= %s"
        params.append(from_date)
    if to_date:
        sql += " AND cs.class_date <= %s"
        params.append(to_date)

    sql += " ORDER BY cs.class_date DESC, cs.start_time DESC"
    records = database.query_all(sql, params)

    # Generate CSV stream
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "Date", "Start Time", "End Time", "Session Type",
        "Subject Code", "Subject Name", "Student USN",
        "Student Name", "Attendance Status", "Marking Method",
        "Timestamp", "Faculty"
    ])

    for r in records:
        writer.writerow([
            sanitize_csv_cell(r['class_date']),
            sanitize_csv_cell(r['start_time']),
            sanitize_csv_cell(r['end_time']),
            sanitize_csv_cell(r['session_type'].capitalize()),
            sanitize_csv_cell(r['subject_code']),
            sanitize_csv_cell(r['subject_name']),
            sanitize_csv_cell(r['student_usn']),
            sanitize_csv_cell(r['student_name']),
            sanitize_csv_cell(r['status'].upper()),
            sanitize_csv_cell(r['marking_method'].replace('_', ' ').title()),
            sanitize_csv_cell(r['marked_at']),
            sanitize_csv_cell(r['teacher_name'])
        ])

    csv_data = output.getvalue()
    timestamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
    filename = f"SmartAttend_Report_{timestamp}.csv"

    database.log_audit(user['id'], 'EXPORT_CSV', 'reports', None, f"Exported attendance report ({len(records)} rows)")

    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment;filename={filename}"}
    )

@app.route('/teacher/qr/<int:qr_id>/deactivate', methods=['POST'])
@teacher_required
def qr_deactivate(qr_id):
    teacher_id = session['user']['id']
    is_admin = session['user']['role'] == 'admin'

    qr_sess = database.query_one("SELECT * FROM qr_sessions WHERE id = %s", (qr_id,))
    if not qr_sess:
        flash("QR session not found.", "danger")
        return redirect(url_for('teacher_dashboard'))

    if not is_admin and qr_sess['created_by'] != teacher_id:
        abort(403)

    database.execute_write("UPDATE qr_sessions SET is_active = 0 WHERE id = %s", (qr_id,))
    database.log_audit(teacher_id, 'DEACTIVATE_QR', 'qr_sessions', qr_id, f"Manually deactivated QR session #{qr_id}")
    flash("QR Attendance session has been deactivated. Further student check-ins will be rejected.", "warning")
    return redirect(url_for('qr_live_view', qr_id=qr_id))

@app.route('/analytics')
@login_required
def analytics():
    # Only faculty and admin can view system-wide analytics
    if session['user']['role'] == 'student':
        return redirect(url_for('student_dashboard'))

    # Total counts by status
    status_counts = database.query_one("""
        SELECT 
            SUM(CASE WHEN status = 'present' THEN 1 ELSE 0 END) AS present_count,
            SUM(CASE WHEN status = 'late' THEN 1 ELSE 0 END) AS late_count,
            SUM(CASE WHEN status = 'absent' THEN 1 ELSE 0 END) AS absent_count,
            COUNT(*) AS total
        FROM attendance
    """)

    # Day-of-week attendance patterns
    daily_stats = database.query_all("""
        SELECT cs.class_date,
               COUNT(a.id) AS total_marked,
               SUM(CASE WHEN a.status = 'present' THEN 1 ELSE 0 END) AS present_count,
               SUM(CASE WHEN a.status = 'late' THEN 1 ELSE 0 END) AS late_count
        FROM class_sessions cs
        JOIN attendance a ON cs.id = a.class_session_id
        GROUP BY cs.class_date
        ORDER BY cs.class_date DESC
        LIMIT 7
    """)
    daily_stats.reverse() # chronological order

    # Students with low attendance (< 75%)
    low_att_students = database.query_all("""
        SELECT u.full_name, u.student_usn, u.email,
               COUNT(a.id) AS total_classes,
               SUM(CASE WHEN a.status = 'present' OR a.status = 'late' THEN 1 ELSE 0 END) AS attended
        FROM users u
        JOIN attendance a ON u.id = a.student_id
        WHERE u.role = 'student' AND u.account_status = 'active'
        GROUP BY u.id, u.full_name, u.student_usn, u.email
        HAVING (attended * 100.0 / total_classes) < 75.0
        ORDER BY (attended * 100.0 / total_classes) ASC
    """)

    for s in low_att_students:
        s['percentage'] = round((s['attended'] / s['total_classes'] * 100), 1) if s['total_classes'] > 0 else 0

    return render_template('reports/analytics.html',
        status_counts=status_counts,
        daily_stats=daily_stats,
        low_att_students=low_att_students
    )

# -------------------------------------------------------------
# QR Code Generator Route (Dynamic In-Memory Image)
# -------------------------------------------------------------
@app.route('/qr-image/<token>')
def generate_qr_image(token):
    """Dynamically generates a PNG QR Code representing the check-in URL reachable across local network."""
    checkin_url = get_server_base_url() + url_for('student_checkin_token', token=token)
    
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=10,
        border=2,
    )
    qr.add_data(checkin_url)
    qr.make(fit=True)

    img = qr.make_image(fill_color="#4f46e5", back_color="#ffffff")
    buf = io.BytesIO()
    img.save(buf, format='PNG')
    buf.seek(0)
    return send_file(buf, mimetype='image/png')

# -------------------------------------------------------------
# Error Handlers
# -------------------------------------------------------------
@app.errorhandler(CSRFError)
def handle_csrf_error(e):
    if request.is_json or request.headers.get('X-Requested-With') == 'XMLHttpRequest':
        return jsonify({'success': False, 'error': 'CSRF Error', 'message': 'CSRF token missing or expired. Please refresh the page.'}), 400
    return render_template('errors/csrf_error.html', reason=e.description), 400

@app.errorhandler(400)
def bad_request_error(e):
    if request.is_json or request.headers.get('X-Requested-With') == 'XMLHttpRequest':
        return jsonify({'success': False, 'error': 'Bad Request', 'message': str(e)}), 400
    return render_template('errors/400.html'), 400

@app.errorhandler(403)
def forbidden_error(e):
    if request.is_json or request.headers.get('X-Requested-With') == 'XMLHttpRequest':
        return jsonify({'success': False, 'error': 'Forbidden', 'message': 'Access denied.'}), 403
    return render_template('errors/403.html'), 403

@app.errorhandler(404)
def not_found_error(e):
    if request.is_json or request.headers.get('X-Requested-With') == 'XMLHttpRequest':
        return jsonify({'success': False, 'error': 'Not Found', 'message': 'The requested resource was not found.'}), 404
    return render_template('errors/404.html'), 404

@app.errorhandler(500)
def internal_error(e):
    if request.is_json or request.headers.get('X-Requested-With') == 'XMLHttpRequest':
        return jsonify({'success': False, 'error': 'Internal Server Error', 'message': 'An unexpected server error occurred.'}), 500
    return render_template('errors/500.html'), 500

if __name__ == '__main__':
    # Auto-initialize database tables if not present
    from db_init import init_db
    init_db()
    lan_ip = get_server_lan_ip()
    print("=" * 65)
    print(" SmartAttend Web Application is LIVE")
    print(f" [*] Laptop / Local:          http://127.0.0.1:5000")
    print(f" [*] Mobile Scanning (Wi-Fi):  http://{lan_ip}:5000")
    print("=" * 65)
    app.run(host='0.0.0.0', port=5000, debug=Config.DEBUG)

