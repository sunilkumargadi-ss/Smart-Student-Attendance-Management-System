import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent

# Load .env file
load_dotenv(BASE_DIR / '.env')

class Config:
    SECRET_KEY = os.getenv('SECRET_KEY', 'smartattend-default-dev-secret-key-replace-in-prod')
    DEBUG = os.getenv('FLASK_DEBUG', 'True').lower() in ('true', '1', 'yes')
    
    # Database Settings
    DB_TYPE = os.getenv('DB_TYPE', 'mysql') # 'mysql' or 'sqlite'
    DB_HOST = os.getenv('DB_HOST', '127.0.0.1')
    DB_PORT = int(os.getenv('DB_PORT', 3306))
    DB_USER = os.getenv('DB_USER', 'root')
    DB_PASSWORD = os.getenv('DB_PASSWORD', '')
    DB_NAME = os.getenv('DB_NAME', 'smartattend_db')
    
    # SQLite fallback file
    SQLITE_PATH = BASE_DIR / 'smartattend.db'
    
    # Attendance Configuration
    ATTENDANCE_THRESHOLD = float(os.getenv('ATTENDANCE_THRESHOLD', 75.0))
    QR_DEFAULT_EXPIRY_MINUTES = int(os.getenv('QR_DEFAULT_EXPIRY_MINUTES', 10))
    
    # Session Security
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 7200 # 2 hours
