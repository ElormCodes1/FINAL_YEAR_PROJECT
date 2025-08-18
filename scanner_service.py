#!/usr/bin/env python3
"""
Scheduled scanning service for continuous device monitoring
"""

import time
import threading
import schedule
import logging
from datetime import datetime
from database import DatabaseManager
from network_scanner import NetworkScanner

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class ScannerService:
    def __init__(self, scan_interval_minutes=5):
        self.db = DatabaseManager()
        self.scanner = NetworkScanner(self.db)
        self.scan_interval = scan_interval_minutes
        self.running = False
        self.thread = None
        
    def start(self):
        """Start the scanning service"""
        if self.running:
            logger.warning("Scanner service is already running")
            return
            
        self.running = True
        logger.info(f"Starting scanner service with {self.scan_interval} minute intervals")
        
        # Schedule scans
        schedule.every(self.scan_interval).minutes.do(self._perform_scan)
        
        # Start the scheduler thread
        self.thread = threading.Thread(target=self._run_scheduler, daemon=True)
        self.thread.start()
        
        # Perform initial scan
        self._perform_scan()
        
    def stop(self):
        """Stop the scanning service"""
        self.running = False
        schedule.clear()
        logger.info("Scanner service stopped")
        
    def _run_scheduler(self):
        """Run the scheduler in a separate thread"""
        while self.running:
            schedule.run_pending()
            time.sleep(1)
            
    def _perform_scan(self):
        """Perform a network scan"""
        try:
            logger.info("Starting scheduled network scan")
            results = self.scanner.perform_device_scan()
            logger.info(f"Scan completed: {results}")
        except Exception as e:
            logger.error(f"Error during scheduled scan: {e}")

def main():
    """Run the scanner service"""
    service = ScannerService(scan_interval_minutes=5)
    
    try:
        service.start()
        logger.info("Scanner service started. Press Ctrl+C to stop.")
        
        # Keep the main thread alive
        while True:
            time.sleep(1)
            
    except KeyboardInterrupt:
        logger.info("Received interrupt signal")
        service.stop()
        
if __name__ == "__main__":
    main()