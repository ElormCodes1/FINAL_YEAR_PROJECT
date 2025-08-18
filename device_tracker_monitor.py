#!/usr/bin/env python3
"""
Device Tracker Monitor - Real-time monitoring of device discovery
This script helps track what devices appear and disappear from the network
"""

import time
import json
from datetime import datetime
from database import DatabaseManager
from network_scanner import NetworkScanner

def monitor_device_changes():
    """Monitor for new devices appearing on the network"""
    
    db = DatabaseManager()
    scanner = NetworkScanner(db)
    
    print("🔍 Device Tracker Monitor Starting...")
    print("=" * 60)
    print("This will continuously scan and show when devices appear/disappear")
    print("Press Ctrl+C to stop")
    print("=" * 60)
    
    # Get initial state
    previous_devices = set()
    scan_count = 0
    
    try:
        while True:
            scan_count += 1
            print(f"\n📡 Scan #{scan_count} - {datetime.now().strftime('%H:%M:%S')}")
            
            # Perform scan
            current_devices = scanner.scan_network_devices()
            current_macs = {device['mac'] for device in current_devices}
            
            # Check for new devices
            new_devices = current_macs - previous_devices
            disappeared_devices = previous_devices - current_macs
            
            if new_devices:
                print(f"✅ NEW DEVICES FOUND ({len(new_devices)}):")
                for device in current_devices:
                    if device['mac'] in new_devices:
                        vendor = db.get_vendor_from_mac(device['mac'])
                        print(f"   📱 {device['mac']} | IP: {device.get('ip', 'N/A')} | Vendor: {vendor}")
                        
                        # Check if this is a tracked device
                        tracked_device = db.get_device_by_mac(device['mac'])
                        if tracked_device:
                            print(f"      🎯 THIS IS A TRACKED DEVICE: {tracked_device['name']}")
                            # Update status to found
                            db.update_device_status(device['mac'], 'found')
                            print(f"      ✅ Status updated to 'found'")
            
            if disappeared_devices:
                print(f"❌ DEVICES DISAPPEARED ({len(disappeared_devices)}):")
                for mac in disappeared_devices:
                    print(f"   📱 {mac}")
                    
                    # Check if this was a tracked device
                    tracked_device = db.get_device_by_mac(mac)
                    if tracked_device:
                        print(f"      🎯 TRACKED DEVICE LOST: {tracked_device['name']}")
            
            if not new_devices and not disappeared_devices:
                print(f"📊 No changes - {len(current_devices)} devices stable")
            
            # Show all current devices
            if len(current_devices) > 0:
                print(f"\n📋 Currently visible devices ({len(current_devices)}):")
                for device in current_devices:
                    vendor = db.get_vendor_from_mac(device['mac'])[:20]
                    tracked = "🎯" if db.get_device_by_mac(device['mac']) else "  "
                    print(f"   {tracked} {device['mac']} | {vendor}")
            
            # Check specifically for our Tecno phone
            tecno_mac = '16:67:75:f3:68:d7'
            if tecno_mac in current_macs:
                print(f"\n🎉 TECNO PHONE DETECTED: {tecno_mac}")
                # Immediately fingerprint it
                tecno_device = next(d for d in current_devices if d['mac'] == tecno_mac)
                if tecno_device.get('ip'):
                    print(f"   🔍 Fingerprinting at IP: {tecno_device['ip']}")
                    fingerprint = scanner.fingerprinter.fingerprint_device(tecno_device['ip'], tecno_mac)
                    print(f"   📊 Fingerprint result: {json.dumps(fingerprint, indent=2)}")
            
            previous_devices = current_macs
            
            # Wait before next scan
            print(f"⏱️  Waiting 10 seconds before next scan...")
            time.sleep(10)
            
    except KeyboardInterrupt:
        print(f"\n\n🛑 Monitoring stopped. Performed {scan_count} scans.")
        
        # Final summary
        print("\n📊 FINAL SUMMARY:")
        all_discovered = db.get_all_discovered_devices()
        print(f"Total devices in database: {len(all_discovered)}")
        
        # Check for Tecno phone one last time
        tecno_found = db.search_discovered_devices('16:67:75:f3:68:d7')
        if tecno_found:
            print(f"✅ Tecno phone IS in database")
        else:
            print(f"❌ Tecno phone NOT in database")
            print("   Possible reasons:")
            print("   - MAC address randomization (phone using different MAC)")
            print("   - Phone not connected to WiFi")
            print("   - Phone in airplane mode or power saving")

if __name__ == "__main__":
    monitor_device_changes()