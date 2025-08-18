#!/usr/bin/env python3
"""
Main runner script for the Device Location Tracking System
"""

import os
import sys
import threading
import time
from app import app
from scanner_service import ScannerService

def run_web_app():
    """Run the Flask web application"""
    app.run(debug=False, host='0.0.0.0', port=5000, threaded=True)

def run_scanner_service():
    """Run the background scanner service"""
    service = ScannerService(scan_interval_minutes=2)  # Scan every 2 minutes
    service.start()
    
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        service.stop()

def main():
    print("=" * 60)
    print("Device Location Tracking System")
    print("=" * 60)
    print()
    print("🔍 For finding missing/stolen devices on campus networks")
    print("📡 Tracks device locations using WiFi signal strength")
    print("🗺️  Provides mapping and admin interface")
    print()
    print("Starting services...")
    print("- Web Interface: http://localhost:5000")
    print("- Background Scanner: Every 2 minutes")
    print()
    print("Press Ctrl+C to stop all services")
    print("=" * 60)
    
    try:
        # Start scanner service in background thread
        scanner_thread = threading.Thread(target=run_scanner_service, daemon=True)
        scanner_thread.start()
        
        # Start web app in main thread
        run_web_app()
        
    except KeyboardInterrupt:
        print("\nShutting down services...")
        sys.exit(0)

if __name__ == "__main__":
    main()