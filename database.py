#!/usr/bin/env python3
"""
SQLite database management for Device Location Tracking System
"""

import sqlite3
import logging
from datetime import datetime, timedelta
from typing import List, Dict, Optional, Tuple
from enum import Enum
import json

logger = logging.getLogger(__name__)

class DeviceStatus(Enum):
    """Device status enumeration"""
    SEARCHING = "searching"
    FOUND = "found"
    LOST = "lost"
    OFFLINE = "offline"

class DatabaseManager:
    """Manages SQLite database operations for device tracking"""
    
    def __init__(self, db_path: str = "device_tracker.db"):
        self.db_path = db_path
        self.init_database()
    
    def init_database(self):
        """Initialize database tables if they don't exist"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                
                # Create tracked devices table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS tracked_devices (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        mac_address TEXT UNIQUE NOT NULL,
                        name TEXT NOT NULL,
                        description TEXT,
                        owner TEXT,
                        status TEXT DEFAULT 'searching',
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                ''')
                
                # Create discovered devices table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS discovered_devices (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        mac_address TEXT NOT NULL,
                        ip_address TEXT,
                        hostname TEXT,
                        vendor TEXT,
                        first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        is_tracked BOOLEAN DEFAULT FALSE,
                        rssi INTEGER,
                        access_point TEXT
                    )
                ''')
                
                # Create access points table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS access_points (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        bssid TEXT UNIQUE NOT NULL,
                        ssid TEXT,
                        channel INTEGER,
                        frequency REAL,
                        location_x REAL,
                        location_y REAL,
                        floor INTEGER DEFAULT 1,
                        building TEXT,
                        description TEXT,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                ''')
                
                # Create scan results table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS scan_results (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        mac_address TEXT NOT NULL,
                        ip_address TEXT,
                        access_point TEXT,
                        rssi INTEGER,
                        distance REAL,
                        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        scan_type TEXT DEFAULT 'auto'
                    )
                ''')
                
                # Create device history table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS device_history (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        mac_address TEXT NOT NULL,
                        action TEXT NOT NULL,
                        details TEXT,
                        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                ''')
                
                # Create users table for authentication
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS users (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        username TEXT UNIQUE NOT NULL,
                        password_hash TEXT NOT NULL,
                        role TEXT DEFAULT 'admin',
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        last_login TIMESTAMP
                    )
                ''')
                
                # Create login attempts table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS login_attempts (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ip_address TEXT NOT NULL,
                        username TEXT,
                        success BOOLEAN DEFAULT FALSE,
                        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                ''')
                
                # Create action logs table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS action_logs (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        user_id INTEGER,
                        username TEXT,
                        action TEXT NOT NULL,
                        details TEXT,
                        ip_address TEXT,
                        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                ''')
                
                conn.commit()
                logger.info("Database initialized successfully")
                
        except Exception as e:
            logger.error(f"Error initializing database: {e}")
            raise
    
    def add_device(self, mac_address: str, name: str, description: str = "", owner: str = "") -> bool:
        """Add a new device to track"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT OR REPLACE INTO tracked_devices 
                    (mac_address, name, description, owner, status, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                ''', (mac_address.lower(), name, description, owner, DeviceStatus.SEARCHING.value, datetime.now()))
                conn.commit()
                logger.info(f"Added device: {mac_address}")
                return True
        except Exception as e:
            logger.error(f"Error adding device: {e}")
            return False
    
    def get_device_by_mac(self, mac_address: str) -> Optional[Dict]:
        """Get device by MAC address"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    SELECT * FROM tracked_devices WHERE mac_address = ?
                ''', (mac_address.lower(),))
                row = cursor.fetchone()
                if row:
                    columns = [description[0] for description in cursor.description]
                    return dict(zip(columns, row))
                return None
        except Exception as e:
            logger.error(f"Error getting device: {e}")
            return None
    
    def get_all_devices(self) -> List[Dict]:
        """Get all tracked devices"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('SELECT * FROM tracked_devices ORDER BY created_at DESC')
                rows = cursor.fetchall()
                columns = [description[0] for description in cursor.description]
                return [dict(zip(columns, row)) for row in rows]
        except Exception as e:
            logger.error(f"Error getting all devices: {e}")
            return []
    
    def delete_device(self, mac_address: str) -> bool:
        """Delete a tracked device"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('DELETE FROM tracked_devices WHERE mac_address = ?', (mac_address.lower(),))
                conn.commit()
                logger.info(f"Deleted device: {mac_address}")
                return True
        except Exception as e:
            logger.error(f"Error deleting device: {e}")
            return False
    
    def update_device_status(self, mac_address: str, status: DeviceStatus) -> bool:
        """Update device status"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    UPDATE tracked_devices 
                    SET status = ?, updated_at = ? 
                    WHERE mac_address = ?
                ''', (status.value, datetime.now(), mac_address.lower()))
                conn.commit()
                logger.info(f"Updated device {mac_address} status to {status.value}")
                return True
        except Exception as e:
            logger.error(f"Error updating device status: {e}")
            return False
    
    def add_discovered_device(self, mac_address: str, ip_address: str = "", hostname: str = "", 
                            vendor: str = "", rssi: int = None, access_point: str = "") -> bool:
        """Add or update a discovered device"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                
                # Check if device already exists
                cursor.execute('''
                    SELECT id FROM discovered_devices WHERE mac_address = ?
                ''', (mac_address.lower(),))
                
                if cursor.fetchone():
                    # Update existing device
                    cursor.execute('''
                        UPDATE discovered_devices 
                        SET ip_address = ?, hostname = ?, vendor = ?, last_seen = ?, 
                            rssi = ?, access_point = ?
                        WHERE mac_address = ?
                    ''', (ip_address, hostname, vendor, datetime.now(), rssi, access_point, mac_address.lower()))
                else:
                    # Insert new device
                    cursor.execute('''
                        INSERT INTO discovered_devices 
                        (mac_address, ip_address, hostname, vendor, rssi, access_point)
                        VALUES (?, ?, ?, ?, ?, ?)
                    ''', (mac_address.lower(), ip_address, hostname, vendor, rssi, access_point))
                
                conn.commit()
                return True
        except Exception as e:
            logger.error(f"Error adding discovered device: {e}")
            return False
    
    def get_all_discovered_devices(self, limit: int = 100) -> List[Dict]:
        """Get all discovered devices"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    SELECT * FROM discovered_devices 
                    ORDER BY last_seen DESC 
                    LIMIT ?
                ''', (limit,))
                rows = cursor.fetchall()
                columns = [description[0] for description in cursor.description]
                return [dict(zip(columns, row)) for row in rows]
        except Exception as e:
            logger.error(f"Error getting discovered devices: {e}")
            return []
    
    def search_discovered_devices(self, search_term: str) -> List[Dict]:
        """Search discovered devices by MAC, IP, or hostname"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                search_pattern = f"%{search_term}%"
                cursor.execute('''
                    SELECT * FROM discovered_devices 
                    WHERE mac_address LIKE ? OR ip_address LIKE ? OR hostname LIKE ? OR vendor LIKE ?
                    ORDER BY last_seen DESC
                ''', (search_pattern, search_pattern, search_pattern, search_pattern))
                rows = cursor.fetchall()
                columns = [description[0] for description in cursor.description]
                return [dict(zip(columns, row)) for row in rows]
        except Exception as e:
            logger.error(f"Error searching discovered devices: {e}")
            return []
    
    def mark_device_as_tracked(self, mac_address: str, is_tracked: bool) -> bool:
        """Mark a discovered device as tracked"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    UPDATE discovered_devices 
                    SET is_tracked = ? 
                    WHERE mac_address = ?
                ''', (is_tracked, mac_address.lower()))
                conn.commit()
                return True
        except Exception as e:
            logger.error(f"Error marking device as tracked: {e}")
            return False
    
    def add_access_point(self, bssid: str, ssid: str = "", channel: int = None, 
                        frequency: float = None, location_x: float = None, 
                        location_y: float = None, floor: int = 1, 
                        building: str = "", description: str = "") -> bool:
        """Add or update an access point"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT OR REPLACE INTO access_points 
                    (bssid, ssid, channel, frequency, location_x, location_y, floor, building, description)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (bssid.lower(), ssid, channel, frequency, location_x, location_y, floor, building, description))
                conn.commit()
                logger.info(f"Added/updated access point: {bssid}")
                return True
        except Exception as e:
            logger.error(f"Error adding access point: {e}")
            return False
    
    def get_all_access_points(self) -> List[Dict]:
        """Get all access points"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('SELECT * FROM access_points ORDER BY ssid, bssid')
                rows = cursor.fetchall()
                columns = [description[0] for description in cursor.description]
                return [dict(zip(columns, row)) for row in rows]
        except Exception as e:
            logger.error(f"Error getting access points: {e}")
            return []
    
    def add_scan_result(self, mac_address: str, ip_address: str = "", access_point: str = "", 
                       rssi: int = None, distance: float = None, scan_type: str = "auto") -> bool:
        """Add a scan result"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO scan_results 
                    (mac_address, ip_address, access_point, rssi, distance, scan_type)
                    VALUES (?, ?, ?, ?, ?, ?)
                ''', (mac_address.lower(), ip_address, access_point, rssi, distance, scan_type))
                conn.commit()
                return True
        except Exception as e:
            logger.error(f"Error adding scan result: {e}")
            return False
    
    def get_recent_scan_results(self, mac_address: str = None, hours: int = 24) -> List[Dict]:
        """Get recent scan results, optionally filtered by MAC address"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                since_time = datetime.now() - timedelta(hours=hours)
                
                if mac_address:
                    cursor.execute('''
                        SELECT * FROM scan_results 
                        WHERE mac_address = ? AND timestamp > ?
                        ORDER BY timestamp DESC
                    ''', (mac_address.lower(), since_time))
                else:
                    cursor.execute('''
                        SELECT * FROM scan_results 
                        WHERE timestamp > ?
                        ORDER BY timestamp DESC
                    ''', (since_time,))
                
                rows = cursor.fetchall()
                columns = [description[0] for description in cursor.description]
                return [dict(zip(columns, row)) for row in rows]
        except Exception as e:
            logger.error(f"Error getting scan results: {e}")
            return []
    
    def get_device_location_estimate(self, mac_address: str, minutes: int = 60) -> Optional[Dict]:
        """Get device location estimate based on recent scan results"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                since_time = datetime.now() - timedelta(minutes=minutes)
                
                cursor.execute('''
                    SELECT access_point, rssi, distance, timestamp
                    FROM scan_results 
                    WHERE mac_address = ? AND timestamp > ?
                    ORDER BY timestamp DESC
                    LIMIT 10
                ''', (mac_address.lower(), since_time))
                
                rows = cursor.fetchall()
                if not rows:
                    return None
                
                # Calculate average position from multiple access points
                ap_data = {}
                for row in rows:
                    ap, rssi, distance, timestamp = row
                    if ap not in ap_data:
                        ap_data[ap] = {'rssi_sum': 0, 'count': 0, 'last_seen': timestamp}
                    ap_data[ap]['rssi_sum'] += rssi or 0
                    ap_data[ap]['count'] += 1
                
                # Get access point locations
                ap_locations = {}
                for ap in ap_data.keys():
                    cursor.execute('''
                        SELECT location_x, location_y, floor, building
                        FROM access_points WHERE bssid = ?
                    ''', (ap,))
                    location = cursor.fetchone()
                    if location:
                        ap_locations[ap] = {
                            'x': location[0],
                            'y': location[1],
                            'floor': location[2],
                            'building': location[3]
                        }
                
                # Calculate weighted average position
                total_weight = 0
                weighted_x = 0
                weighted_y = 0
                
                for ap, data in ap_data.items():
                    if ap in ap_locations:
                        weight = data['rssi_sum'] / data['count'] if data['count'] > 0 else 1
                        weighted_x += ap_locations[ap]['x'] * weight
                        weighted_y += ap_locations[ap]['y'] * weight
                        total_weight += weight
                
                if total_weight > 0:
                    avg_x = weighted_x / total_weight
                    avg_y = weighted_y / total_weight
                    
                    return {
                        'x': avg_x,
                        'y': avg_y,
                        'floor': list(ap_locations.values())[0]['floor'] if ap_locations else 1,
                        'building': list(ap_locations.values())[0]['building'] if ap_locations else '',
                        'accuracy': 'high' if len(ap_data) >= 3 else 'medium' if len(ap_data) >= 2 else 'low',
                        'last_update': max(data['last_seen'] for data in ap_data.values())
                    }
                
                return None
        except Exception as e:
            logger.error(f"Error getting location estimate: {e}")
            return None
    
    def get_device_history(self, mac_address: str, days: int = 30) -> List[Dict]:
        """Get device history"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                since_time = datetime.now() - timedelta(days=days)
                
                cursor.execute('''
                    SELECT * FROM device_history 
                    WHERE mac_address = ? AND timestamp > ?
                    ORDER BY timestamp DESC
                ''', (mac_address.lower(), since_time))
                
                rows = cursor.fetchall()
                columns = [description[0] for description in cursor.description]
                return [dict(zip(columns, row)) for row in rows]
        except Exception as e:
            logger.error(f"Error getting device history: {e}")
            return []
    
    def get_vendor_from_mac(self, mac_address: str) -> str:
        """Get vendor information from MAC address (OUI lookup)"""
        # This is a simplified implementation
        # In production, you'd want to use a proper OUI database
        oui = mac_address[:8].upper().replace(':', '')
        
        # Common vendor OUIs (this is just a small sample)
        vendors = {
            '001122': 'Test Vendor',
            'AABBCC': 'Test Vendor 2',
            '16:67:75': 'Tecno Mobile Limited',  # Based on your device_tracker_monitor.py
        }
        
        # Try exact match first
        for vendor_oui, vendor_name in vendors.items():
            if oui.startswith(vendor_oui.replace(':', '')):
                return vendor_name
        
        # Try partial match
        for vendor_oui, vendor_name in vendors.items():
            if vendor_oui.replace(':', '') in oui:
                return vendor_name
        
        return "Unknown Vendor"
    
    def log_device_action(self, mac_address: str, action: str, details: str = "") -> bool:
        """Log a device action"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO device_history 
                    (mac_address, action, details)
                    VALUES (?, ?, ?)
                ''', (mac_address.lower(), action, details))
                conn.commit()
                return True
        except Exception as e:
            logger.error(f"Error logging device action: {e}")
            return False

# Initialize database when module is imported
if __name__ == "__main__":
    db = DatabaseManager()
    print("Database initialized successfully!") 