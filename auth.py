#!/usr/bin/env python3
"""
Authentication and security module for Device Location Tracking System
"""

import hashlib
import secrets
import os
from functools import wraps
from datetime import datetime, timedelta
import sqlite3
import logging
from flask import session, request, redirect, url_for, flash, render_template_string

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class AuthManager:
    def __init__(self, db_path="device_tracker.db"):
        self.db_path = db_path
        self.init_auth_tables()
        self.create_default_admin()
    
    def init_auth_tables(self):
        """Initialize authentication tables"""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            
            # Users table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    salt TEXT NOT NULL,
                    role TEXT DEFAULT 'user',
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_login TIMESTAMP,
                    is_active BOOLEAN DEFAULT 1
                )
            ''')
            
            # Session tokens table for enhanced security
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS session_tokens (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    token_hash TEXT NOT NULL,
                    expires_at TIMESTAMP NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (user_id) REFERENCES users (id)
                )
            ''')
            
            # Audit log table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER,
                    username TEXT,
                    action TEXT NOT NULL,
                    resource TEXT,
                    ip_address TEXT,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            conn.commit()
            logger.info("Authentication tables initialized")
    
    def create_default_admin(self):
        """Create default admin user if none exists"""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT COUNT(*) FROM users WHERE role = "admin"')
            admin_count = cursor.fetchone()[0]
            
            if admin_count == 0:
                # Create default admin with random password
                default_password = self.generate_password()
                self.create_user("admin", default_password, "admin")
                
                # Save credentials to file for first-time setup
                with open("admin_credentials.txt", "w") as f:
                    f.write(f"Default Admin Credentials:\n")
                    f.write(f"Username: admin\n")
                    f.write(f"Password: {default_password}\n")
                    f.write(f"\nIMPORTANT: Change this password immediately after first login!\n")
                    f.write(f"Delete this file after reading.\n")
                
                logger.info("Default admin user created. Check admin_credentials.txt for login details.")
    
    def generate_password(self, length=12):
        """Generate a secure random password"""
        import string
        characters = string.ascii_letters + string.digits + "!@#$%^&*"
        return ''.join(secrets.choice(characters) for _ in range(length))
    
    def hash_password(self, password, salt=None):
        """Hash a password with salt"""
        if salt is None:
            salt = secrets.token_hex(32)
        
        password_hash = hashlib.pbkdf2_hmac(
            'sha256',
            password.encode('utf-8'),
            salt.encode('utf-8'),
            100000  # iterations
        )
        
        return password_hash.hex(), salt
    
    def verify_password(self, password, stored_hash, salt):
        """Verify a password against stored hash"""
        password_hash, _ = self.hash_password(password, salt)
        return secrets.compare_digest(password_hash, stored_hash)
    
    def create_user(self, username, password, role="user"):
        """Create a new user"""
        try:
            password_hash, salt = self.hash_password(password)
            
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO users (username, password_hash, salt, role)
                    VALUES (?, ?, ?, ?)
                ''', (username, password_hash, salt, role))
                
                user_id = cursor.lastrowid
                self.log_action(user_id, username, "USER_CREATED", f"Role: {role}")
                
                conn.commit()
                logger.info(f"User created: {username} (role: {role})")
                return True
                
        except sqlite3.IntegrityError:
            logger.error(f"User {username} already exists")
            return False
        except Exception as e:
            logger.error(f"Error creating user: {e}")
            return False
    
    def authenticate_user(self, username, password, ip_address=None):
        """Authenticate a user and return user info"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()
                
                cursor.execute('''
                    SELECT id, username, password_hash, salt, role, is_active
                    FROM users WHERE username = ?
                ''', (username,))
                
                user = cursor.fetchone()
                
                if not user:
                    self.log_action(None, username, "LOGIN_FAILED", "User not found", ip_address)
                    return None
                
                if not user['is_active']:
                    self.log_action(user['id'], username, "LOGIN_FAILED", "Account disabled", ip_address)
                    return None
                
                if self.verify_password(password, user['password_hash'], user['salt']):
                    # Update last login
                    cursor.execute('''
                        UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = ?
                    ''', (user['id'],))
                    
                    self.log_action(user['id'], username, "LOGIN_SUCCESS", None, ip_address)
                    conn.commit()
                    
                    return {
                        'id': user['id'],
                        'username': user['username'],
                        'role': user['role']
                    }
                else:
                    self.log_action(user['id'], username, "LOGIN_FAILED", "Invalid password", ip_address)
                    return None
                    
        except Exception as e:
            logger.error(f"Authentication error: {e}")
            return None
    
    def change_password(self, username, old_password, new_password):
        """Change user password"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()
                
                # Verify current password
                cursor.execute('''
                    SELECT id, password_hash, salt FROM users WHERE username = ?
                ''', (username,))
                
                user = cursor.fetchone()
                if not user or not self.verify_password(old_password, user['password_hash'], user['salt']):
                    return False
                
                # Update password
                password_hash, salt = self.hash_password(new_password)
                cursor.execute('''
                    UPDATE users SET password_hash = ?, salt = ? WHERE id = ?
                ''', (password_hash, salt, user['id']))
                
                self.log_action(user['id'], username, "PASSWORD_CHANGED")
                conn.commit()
                
                logger.info(f"Password changed for user: {username}")
                return True
                
        except Exception as e:
            logger.error(f"Error changing password: {e}")
            return False
    
    def log_action(self, user_id, username, action, resource=None, ip_address=None):
        """Log user action for audit trail"""
        try:
            with sqlite3.connect(self.db_path, timeout=10.0) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO audit_log (user_id, username, action, resource, ip_address)
                    VALUES (?, ?, ?, ?, ?)
                ''', (user_id, username, action, resource, ip_address))
                conn.commit()
        except sqlite3.OperationalError as e:
            if "database is locked" in str(e):
                # Skip logging if database is locked to avoid blocking the main flow
                pass
            else:
                logger.error(f"Error logging action: {e}")
        except Exception as e:
            logger.error(f"Error logging action: {e}")
    
    def get_audit_log(self, limit=100):
        """Get recent audit log entries"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()
                cursor.execute('''
                    SELECT * FROM audit_log 
                    ORDER BY timestamp DESC 
                    LIMIT ?
                ''', (limit,))
                return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            logger.error(f"Error getting audit log: {e}")
            return []

# Flask integration functions
def require_auth(f):
    """Decorator to require authentication"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to access this page.', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def require_admin(f):
    """Decorator to require admin role"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to access this page.', 'warning')
            return redirect(url_for('login'))
        
        if session.get('role') != 'admin':
            flash('Administrator access required.', 'danger')
            return redirect(url_for('dashboard'))
        
        return f(*args, **kwargs)
    return decorated_function

def get_client_ip():
    """Get client IP address"""
    if request.environ.get('HTTP_X_FORWARDED_FOR') is None:
        return request.environ['REMOTE_ADDR']
    else:
        return request.environ['HTTP_X_FORWARDED_FOR']

# Login template (simple inline template)
LOGIN_TEMPLATE = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Login - Device Location Tracker</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.10.0/font/bootstrap-icons.css" rel="stylesheet">
</head>
<body class="bg-light">
    <div class="container">
        <div class="row justify-content-center">
            <div class="col-md-6 col-lg-4">
                <div class="card shadow mt-5">
                    <div class="card-header text-center bg-primary text-white">
                        <h4><i class="bi bi-radar"></i> Device Tracker</h4>
                        <p class="mb-0">Admin Login</p>
                    </div>
                    <div class="card-body">
                        {% with messages = get_flashed_messages(with_categories=true) %}
                            {% if messages %}
                                {% for category, message in messages %}
                                    <div class="alert alert-{{ 'danger' if category == 'error' else category }} alert-dismissible fade show">
                                        {{ message }}
                                        <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
                                    </div>
                                {% endfor %}
                            {% endif %}
                        {% endwith %}
                        
                        <form method="POST">
                            <div class="mb-3">
                                <label for="username" class="form-label">Username</label>
                                <input type="text" class="form-control" id="username" name="username" required>
                            </div>
                            <div class="mb-3">
                                <label for="password" class="form-label">Password</label>
                                <input type="password" class="form-control" id="password" name="password" required>
                            </div>
                            <div class="d-grid">
                                <button type="submit" class="btn btn-primary">
                                    <i class="bi bi-box-arrow-in-right"></i> Login
                                </button>
                            </div>
                        </form>
                        
                        <hr>
                        <div class="text-center">
                            <small class="text-muted">
                                <i class="bi bi-shield-check"></i> Secure Access Required
                            </small>
                        </div>
                    </div>
                </div>
                
                <div class="text-center mt-3">
                    <small class="text-muted">
                        Device Location Tracking System<br>
                        For authorized personnel only
                    </small>
                </div>
            </div>
        </div>
    </div>
    
    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>
'''

if __name__ == "__main__":
    # Test authentication system
    auth = AuthManager()
    
    # Create test user
    auth.create_user("testuser", "testpass123", "user")
    
    # Test authentication
    user = auth.authenticate_user("admin", "admin123")
    if user:
        print(f"Authentication successful: {user}")
    else:
        print("Authentication failed")
    
    # Show audit log
    print("\nAudit Log:")
    for entry in auth.get_audit_log(5):
        print(f"{entry['timestamp']}: {entry['username']} - {entry['action']}")