import unittest
import json
from app import app
import database

class SmartAttendTestSuite(unittest.TestCase):
    def setUp(self):
        self.app = app
        self.client = self.app.test_client()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False # Disable CSRF for programmatic unit testing

    def test_01_landing_page(self):
        response = self.client.get('/')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Smart', response.data)
        self.assertIn(b'Attend', response.data)
        self.assertIn(b'5th Semester', response.data)

    def test_02_login_admin(self):
        # Test Admin Login
        response = self.client.post('/login', data={
            'username': 'admin',
            'password': 'Admin@123'
        }, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Administrative Overview', response.data)
        self.assertIn(b'Avg Attendance', response.data)

    def test_03_admin_routes(self):
        with self.client.session_transaction() as sess:
            sess['user'] = {
                'id': 1,
                'full_name': 'Dr. Vikram Sethi (Admin)',
                'username': 'admin',
                'email': 'admin@smartattend.edu',
                'role': 'admin'
            }
        
        # Test Students Page
        r_students = self.client.get('/admin/students')
        self.assertEqual(r_students.status_code, 200)
        self.assertIn(b'Student Management', r_students.data)

        # Test Teachers Page
        r_teachers = self.client.get('/admin/teachers')
        self.assertEqual(r_teachers.status_code, 200)
        self.assertIn(b'Faculty & Teacher Directory', r_teachers.data)

        # Test Subjects Page
        r_subjects = self.client.get('/admin/subjects')
        self.assertEqual(r_subjects.status_code, 200)
        self.assertIn(b'Subject & Course Management', r_subjects.data)

        # Test Enrollments Page
        r_enroll = self.client.get('/admin/enrollments')
        self.assertEqual(r_enroll.status_code, 200)
        self.assertIn(b'Subject Enrollments', r_enroll.data)

        # Test Audit Logs
        r_audit = self.client.get('/admin/audit-logs')
        self.assertEqual(r_audit.status_code, 200)
        self.assertIn(b'Security & Audit Logs', r_audit.data)

    def test_04_teacher_routes(self):
        with self.client.session_transaction() as sess:
            sess['user'] = {
                'id': 2,
                'full_name': 'Prof. Rajesh Sharma',
                'username': 'prof_sharma',
                'email': 'r.sharma@smartattend.edu',
                'role': 'teacher'
            }

        # Teacher Dashboard
        r_dash = self.client.get('/teacher/dashboard')
        self.assertEqual(r_dash.status_code, 200)
        self.assertIn(b'Instructor Command Center', r_dash.data)

        # Manual Attendance Form
        r_att = self.client.get('/teacher/attendance/manual')
        self.assertEqual(r_att.status_code, 200)
        self.assertIn(b'Manual Attendance Register', r_att.data)

        # QR Create
        r_qr = self.client.get('/teacher/qr/create')
        self.assertEqual(r_qr.status_code, 200)
        self.assertIn(b'Create QR Attendance Session', r_qr.data)

        # Sessions History
        r_sess = self.client.get('/teacher/sessions')
        self.assertEqual(r_sess.status_code, 200)
        self.assertIn(b'Class Sessions & Attendance History', r_sess.data)

    def test_05_student_routes(self):
        # Test student with high attendance: rahul_verma
        with self.client.session_transaction() as sess:
            sess['user'] = {
                'id': 4,
                'full_name': 'Rahul Verma',
                'username': 'rahul_verma',
                'email': 'rahul.v@smartattend.edu',
                'role': 'student',
                'student_usn': '1RV21CS001'
            }

        r_dash = self.client.get('/student/dashboard')
        self.assertEqual(r_dash.status_code, 200)
        self.assertIn(b'Student Attendance Portal', r_dash.data)

        r_scan = self.client.get('/student/checkin')
        self.assertEqual(r_scan.status_code, 200)
        self.assertIn(b'Class Attendance Check-in', r_scan.data)

        r_hist = self.client.get('/student/history')
        self.assertEqual(r_hist.status_code, 200)
        self.assertIn(b'My Attendance History', r_hist.data)

    def test_06_student_shortage_alert(self):
        # Test student with shortage (<75%): kartik_nair
        with self.client.session_transaction() as sess:
            sess['user'] = {
                'id': 6,
                'full_name': 'Kartik Nair',
                'username': 'kartik_nair',
                'email': 'kartik.n@smartattend.edu',
                'role': 'student',
                'student_usn': '1RV21CS003'
            }

        r_dash = self.client.get('/student/dashboard')
        self.assertEqual(r_dash.status_code, 200)
        self.assertIn(b'Attendance Shortage Warning!', r_dash.data)

    def test_07_reports_and_csv_export(self):
        with self.client.session_transaction() as sess:
            sess['user'] = {
                'id': 1,
                'full_name': 'Dr. Vikram Sethi (Admin)',
                'username': 'admin',
                'email': 'admin@smartattend.edu',
                'role': 'admin'
            }

        # Reports View
        r_rep = self.client.get('/reports')
        self.assertEqual(r_rep.status_code, 200)
        self.assertIn(b'Attendance Reports & CSV Export', r_rep.data)

        # CSV Export Stream
        r_csv = self.client.get('/reports/export-csv')
        self.assertEqual(r_csv.status_code, 200)
        self.assertEqual(r_csv.mimetype, 'text/csv')
        self.assertIn(b'Subject Code,Subject Name,Student USN', r_csv.data)

        # Visual Analytics
        r_ana = self.client.get('/analytics')
        self.assertEqual(r_ana.status_code, 200)
        self.assertIn(b'Attendance Analytics & Trends', r_ana.data)

    def test_08_dynamic_qr_image(self):
        # Test QR PNG generator
        response = self.client.get('/qr-image/test-token-12345')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, 'image/png')
        self.assertTrue(len(response.data) > 100)

if __name__ == '__main__':
    unittest.main()
