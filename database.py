import os
import sqlite3
import pymysql
import pymysql.cursors
from flask import g, current_app
from config import Config

_MYSQL_AVAILABLE = None

def is_mysql_available():
    """Check if MySQL server is reachable with configured credentials."""
    global _MYSQL_AVAILABLE
    if _MYSQL_AVAILABLE is not None:
        return _MYSQL_AVAILABLE
    try:
        conn = pymysql.connect(
            host=Config.DB_HOST,
            port=Config.DB_PORT,
            user=Config.DB_USER,
            password=Config.DB_PASSWORD,
            connect_timeout=1
        )
        conn.close()
        _MYSQL_AVAILABLE = True
        return True
    except Exception:
        _MYSQL_AVAILABLE = False
        return False

def get_db():
    """
    Get a database connection for the current Flask request context.
    Prioritizes MySQL if available, otherwise seamlessly falls back to SQLite.
    """
    if 'db' not in g:
        use_mysql = False
        if Config.DB_TYPE == 'mysql' and is_mysql_available():
            try:
                g.db = pymysql.connect(
                    host=Config.DB_HOST,
                    port=Config.DB_PORT,
                    user=Config.DB_USER,
                    password=Config.DB_PASSWORD,
                    database=Config.DB_NAME,
                    cursorclass=pymysql.cursors.DictCursor,
                    autocommit=False,
                    charset='utf8mb4'
                )
                g.db_type = 'mysql'
                use_mysql = True
            except pymysql.MySQLError:
                use_mysql = False

        if not use_mysql:
            # Fallback to SQLite
            db_path = str(Config.SQLITE_PATH)
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            g.db = conn
            g.db_type = 'sqlite'
            
    return g.db

def close_db(e=None):
    """Close the database connection at the end of the request."""
    db = g.pop('db', None)
    if db is not None:
        try:
            db.close()
        except Exception:
            pass

def format_sql(sql):
    """Format parameterized SQL query to match the active database engine."""
    db_type = getattr(g, 'db_type', 'mysql')
    if db_type == 'sqlite':
        # Replace MySQL %s placeholders with SQLite ?
        # Handle simple %s placeholder substitutions safely
        return sql.replace('%s', '?')
    return sql

def query_all(sql, params=None):
    """Execute a SELECT query and return all rows as a list of dicts."""
    db = get_db()
    db_type = getattr(g, 'db_type', 'mysql')
    formatted_sql = format_sql(sql)
    params = params or ()
    
    if db_type == 'mysql':
        with db.cursor() as cursor:
            cursor.execute(formatted_sql, params)
            return cursor.fetchall()
    else:
        cursor = db.cursor()
        cursor.execute(formatted_sql, params)
        rows = cursor.fetchall()
        return [dict(row) for row in rows]

def query_one(sql, params=None):
    """Execute a SELECT query and return a single row as a dict or None."""
    db = get_db()
    db_type = getattr(g, 'db_type', 'mysql')
    formatted_sql = format_sql(sql)
    params = params or ()
    
    if db_type == 'mysql':
        with db.cursor() as cursor:
            cursor.execute(formatted_sql, params)
            return cursor.fetchone()
    else:
        cursor = db.cursor()
        cursor.execute(formatted_sql, params)
        row = cursor.fetchone()
        return dict(row) if row else None

def execute_write(sql, params=None):
    """Execute an INSERT, UPDATE, or DELETE query and commit transaction."""
    db = get_db()
    db_type = getattr(g, 'db_type', 'mysql')
    formatted_sql = format_sql(sql)
    params = params or ()
    
    try:
        if db_type == 'mysql':
            with db.cursor() as cursor:
                cursor.execute(formatted_sql, params)
                last_id = cursor.lastrowid
            db.commit()
            return last_id
        else:
            cursor = db.cursor()
            cursor.execute(formatted_sql, params)
            last_id = cursor.lastrowid
            db.commit()
            return last_id
    except Exception as e:
        if db_type == 'mysql':
            db.rollback()
        else:
            db.rollback()
        raise e

def execute_many(sql, params_list):
    """Execute a batch insert or update with transaction commit."""
    if not params_list:
        return 0
    db = get_db()
    db_type = getattr(g, 'db_type', 'mysql')
    formatted_sql = format_sql(sql)
    
    try:
        if db_type == 'mysql':
            with db.cursor() as cursor:
                cursor.executemany(formatted_sql, params_list)
                count = cursor.rowcount
            db.commit()
            return count
        else:
            cursor = db.cursor()
            cursor.executemany(formatted_sql, params_list)
            count = cursor.rowcount
            db.commit()
            return count
    except Exception as e:
        db.rollback()
        raise e

def log_audit(actor_id, action, entity_type, entity_id=None, details=None):
    """Record an audit trail event for security and compliance."""
    try:
        execute_write(
            """INSERT INTO audit_logs (actor_user_id, action, entity_type, entity_id, details, created_at)
               VALUES (%s, %s, %s, %s, %s, CURRENT_TIMESTAMP)""",
            (actor_id, action, entity_type, entity_id, details)
        )
    except Exception as e:
        # Prevent audit log failure from crashing main operations, but print warning
        print(f"[AUDIT LOG ERROR] {e}")
