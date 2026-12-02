@echo off
title SmartAttend - Smart Student Attendance Management System
color 0B
echo =========================================================================
echo    SmartAttend - Smart Student Attendance Management System (v2.5)
echo    5th-Semester Engineering Mini-Project
echo =========================================================================
echo.
echo [*] Checking database initialization...
python db_init.py

echo.
echo [*] Starting Flask web server on http://127.0.0.1:5000 ...
echo [*] Launching browser automatically...
start http://127.0.0.1:5000
echo [*] Press Ctrl+C in this window to stop the server when done.
echo.
python app.py
pause

