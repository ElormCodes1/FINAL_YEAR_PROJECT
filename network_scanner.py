#!/usr/bin/env python3
"""
Network scanning functionality to detect devices and access points
"""

import subprocess
import re
import time
import logging
import platform
from typing import List, Dict, Optional, Tuple
from datetime import datetime
import json

from database import DatabaseManager, DeviceStatus
from wifi_distance import calculate_distance, assess_signal_quality
from device_fingerprinter import DeviceFingerprinter

# Set up logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class NetworkScanner:
    def __init__(self, db_manager: DatabaseManager):
        self.db = db_manager
        self.system = platform.system()
        self.fingerprinter = DeviceFingerprinter()
        logger.info(f"Network scanner initialized for {self.system}")
    
    def scan_network_devices(self) -> List[Dict]:
        """Scan the network for all connected devices using ARP table"""
        devices = []
        
        try:
            if self.system == "Darwin":  # macOS
                devices = self._scan_arp_macos()
            elif self.system == "Linux":
                devices = self._scan_arp_linux()
            else:
                logger.warning(f"Unsupported system for ARP scanning: {self.system}")
                
        except Exception as e:
            logger.error(f"Error scanning network devices: {e}")
        
        return devices
    
    def _scan_arp_macos(self) -> List[Dict]:
        """Scan ARP table on macOS"""
        devices = []
        try:
            # Get ARP table devices
            result = subprocess.check_output(['arp', '-a'], stderr=subprocess.DEVNULL).decode()
            
            # Parse ARP output: ? (192.168.1.100) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]
            for line in result.split('\n'):
                if 'at' in line and ':' in line:
                    parts = line.split()
                    if len(parts) >= 4:
                        # Extract IP and MAC
                        ip_match = re.search(r'\(([\d.]+)\)', line)
                        mac_match = re.search(r'([a-fA-F0-9:]{17})', line)
                        
                        if ip_match and mac_match:
                            ip = ip_match.group(1)
                            mac = mac_match.group(1).lower()
                            
                            devices.append({
                                'ip': ip,
                                'mac': mac,
                                'hostname': self._get_hostname(ip),
                                'timestamp': datetime.now()
                            })
            
            # Get the current machine's real IP and MAC from ARP if available
            # Only add the local machine if we can determine its real IP address
            try:
                # Get real IP addresses for this machine
                local_ips = self._get_local_machine_ips()
                
                # Only add local machine if it has a real network IP (not localhost)
                for local_ip in local_ips:
                    # Try to find this IP in our ARP results
                    found_in_arp = False
                    for device in devices:
                        if device['ip'] == local_ip:
                            found_in_arp = True
                            break
                    
                    # If not in ARP, get MAC via ifconfig but only with real IP
                    if not found_in_arp:
                        mac = self._get_mac_for_ip(local_ip)
                        if mac:
                            devices.append({
                                'ip': local_ip,
                                'mac': mac,
                                'hostname': self._get_hostname(local_ip),
                                'timestamp': datetime.now()
                            })
                            logger.info(f"Added local machine: {mac} at {local_ip}")
                
            except Exception as e:
                logger.error(f"Error getting local machine info: {e}")
                
        except Exception as e:
            logger.error(f"Error scanning ARP on macOS: {e}")
        
        return devices
    
    def _scan_arp_linux(self) -> List[Dict]:
        """Scan ARP table on Linux"""
        devices = []
        try:
            result = subprocess.check_output(['arp', '-a'], stderr=subprocess.DEVNULL).decode()
            
            # Parse ARP output
            for line in result.split('\n'):
                if 'at' in line and ':' in line:
                    # Similar parsing logic as macOS
                    ip_match = re.search(r'\(([\d.]+)\)', line)
                    mac_match = re.search(r'([a-fA-F0-9:]{17})', line)
                    
                    if ip_match and mac_match:
                        ip = ip_match.group(1)
                        mac = mac_match.group(1).lower()
                        
                        devices.append({
                            'ip': ip,
                            'mac': mac,
                            'hostname': self._get_hostname(ip),
                            'timestamp': datetime.now()
                        })
        except Exception as e:
            logger.error(f"Error scanning ARP on Linux: {e}")
        
        return devices
    
    def _get_hostname(self, ip: str) -> str:
        """Try to get hostname for an IP address"""
        try:
            result = subprocess.check_output(['nslookup', ip], stderr=subprocess.DEVNULL, timeout=2).decode()
            # Extract hostname from nslookup output
            for line in result.split('\n'):
                if 'name =' in line:
                    hostname = line.split('name =')[1].strip().rstrip('.')
                    return hostname
        except:
            pass
        
        return ""
    
    def _get_local_machine_ips(self) -> List[str]:
        """Get real IP addresses for the local machine (excluding localhost)"""
        ips = []
        try:
            result = subprocess.check_output(['ifconfig'], stderr=subprocess.DEVNULL).decode()
            for line in result.split('\n'):
                if 'inet ' in line and '127.0.0.1' not in line and '::1' not in line:
                    ip_match = re.search(r'inet (\\d+\\.\\d+\\.\\d+\\.\\d+)', line)
                    if ip_match:
                        ip = ip_match.group(1)
                        # Skip link-local addresses
                        if not ip.startswith('169.254'):
                            ips.append(ip)
        except Exception as e:
            logger.error(f"Error getting local IPs: {e}")
        return ips
    
    def _get_mac_for_ip(self, ip: str) -> Optional[str]:
        """Get MAC address for a specific IP by checking interfaces"""
        try:
            result = subprocess.check_output(['ifconfig'], stderr=subprocess.DEVNULL).decode()
            
            current_interface = None
            current_ip = None
            
            for line in result.split('\n'):
                line = line.strip()
                
                if line and not line.startswith('inet') and not line.startswith('ether'):
                    # New interface block
                    current_interface = line.split(':')[0]
                    current_ip = None
                elif f'inet {ip}' in line:
                    # Found our IP in this interface
                    current_ip = ip
                elif 'ether' in line and current_ip == ip:
                    # Found MAC for our IP
                    mac_match = re.search(r'ether ([a-fA-F0-9:]{17})', line)
                    if mac_match:
                        return mac_match.group(1).lower()
        except Exception as e:
            logger.error(f"Error getting MAC for IP {ip}: {e}")
        return None
    
    def scan_wifi_access_points(self) -> List[Dict]:
        """Scan for WiFi access points"""
        access_points = []
        
        try:
            if self.system == "Darwin":  # macOS
                access_points = self._scan_wifi_macos()
            elif self.system == "Linux":
                access_points = self._scan_wifi_linux()
            else:
                logger.warning(f"Unsupported system for WiFi scanning: {self.system}")
                
        except Exception as e:
            logger.error(f"Error scanning WiFi access points: {e}")
        
        return access_points
    
    def _scan_wifi_macos(self) -> List[Dict]:
        """Scan WiFi networks on macOS"""
        access_points = []
        try:
            # Use airport utility for detailed WiFi scanning
            result = subprocess.check_output([
                '/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport',
                '-s'
            ], stderr=subprocess.DEVNULL).decode()
            
            lines = result.split('\n')[1:]  # Skip header
            for line in lines:
                if line.strip():
                    # Parse output format: SSID BSSID             RSSI  Channel CC
                    parts = line.split()
                    if len(parts) >= 4:
                        try:
                            ssid = parts[0]
                            bssid = parts[1].lower()
                            rssi = int(parts[2])
                            channel = int(parts[3])
                        except ValueError:
                            # Skip lines that can't be parsed
                            continue
                        
                        # Calculate frequency from channel
                        frequency = self._channel_to_frequency(channel)
                        
                        access_points.append({
                            'ssid': ssid,
                            'bssid': bssid,
                            'rssi': rssi,
                            'channel': channel,
                            'frequency': frequency,
                            'timestamp': datetime.now()
                        })
        except Exception as e:
            logger.error(f"Error scanning WiFi on macOS: {e}")
        
        return access_points
    
    def _scan_wifi_linux(self) -> List[Dict]:
        """Scan WiFi networks on Linux"""
        access_points = []
        try:
            # Use iwlist for WiFi scanning
            result = subprocess.check_output(['sudo', 'iwlist', 'scan'], stderr=subprocess.DEVNULL).decode()
            
            # Parse iwlist output (complex format)
            current_ap = {}
            for line in result.split('\n'):
                line = line.strip()
                
                if 'Address:' in line:
                    if current_ap:
                        access_points.append(current_ap)
                    
                    bssid = re.search(r'([a-fA-F0-9:]{17})', line)
                    current_ap = {
                        'bssid': bssid.group(1).lower() if bssid else "",
                        'timestamp': datetime.now()
                    }
                
                elif 'ESSID:' in line:
                    ssid_match = re.search(r'ESSID:"([^"]*)"', line)
                    current_ap['ssid'] = ssid_match.group(1) if ssid_match else ""
                
                elif 'Signal level=' in line:
                    rssi_match = re.search(r'Signal level=(-?\d+)', line)
                    current_ap['rssi'] = int(rssi_match.group(1)) if rssi_match else 0
                
                elif 'Channel:' in line:
                    channel_match = re.search(r'Channel:(\d+)', line)
                    if channel_match:
                        channel = int(channel_match.group(1))
                        current_ap['channel'] = channel
                        current_ap['frequency'] = self._channel_to_frequency(channel)
            
            # Add the last AP
            if current_ap:
                access_points.append(current_ap)
                
        except Exception as e:
            logger.error(f"Error scanning WiFi on Linux: {e}")
        
        return access_points
    
    def _channel_to_frequency(self, channel: int) -> float:
        """Convert WiFi channel to frequency in MHz"""
        if 1 <= channel <= 13:
            return 2412 + (channel - 1) * 5
        elif channel == 14:
            return 2484
        elif 36 <= channel <= 165:
            return 5000 + channel * 5
        else:
            return 0.0
    
    def perform_device_scan(self) -> Dict:
        """Perform a complete scan and update database"""
        scan_results = {
            'devices_found': 0,
            'devices_updated': 0,
            'access_points_found': 0,
            'scan_records_added': 0,
            'timestamp': datetime.now()
        }
        
        logger.info("Starting network device scan...")
        
        # Scan for network devices
        network_devices = self.scan_network_devices()
        scan_results['devices_found'] = len(network_devices)
        
        # Check each device against our tracking database
        tracked_devices = self.db.get_all_devices()
        tracked_macs = {device['mac_address'] for device in tracked_devices}
        
        found_macs = set()
        for device in network_devices:
            mac = device['mac'].lower()
            ip = device.get('ip', '')
            
            # Filter out dummy/local interface devices - only process real network devices
            if (ip == 'localhost' or 
                ip.startswith('169.254') or  # link-local addresses
                mac.startswith('b2:2e:') or  # virtual interfaces
                mac.startswith('42:0c:') or
                mac.startswith('36:04:') or
                mac.startswith('32:df:') or
                mac.startswith('e0:4e:') or
                mac == 'ff:ff:ff:ff:ff:ff'):  # broadcast address
                logger.debug(f"Skipping dummy/virtual device: {mac} at {ip}")
                continue
                
            found_macs.add(mac)
            
            # Perform deep fingerprinting for devices with IP addresses
            fingerprint_data = None
            profile_data = None
            
            if device.get('ip') and device['ip'] != 'localhost':
                try:
                    logger.info(f"Fingerprinting device {mac} at {device['ip']}")
                    fingerprint = self.fingerprinter.fingerprint_device(device['ip'], mac)
                    profile = self.fingerprinter.generate_device_profile(fingerprint)
                    
                    fingerprint_data = json.dumps(fingerprint)
                    profile_data = profile
                    
                    logger.info(f"Fingerprint complete: {profile['device_type']} (confidence: {profile['confidence_score']}%)")
                except Exception as e:
                    logger.debug(f"Fingerprinting failed for {mac}: {e}")
            
            # Get basic vendor info
            vendor = self.db.get_vendor_from_mac(mac)
            device_type = self._guess_device_type(device.get('hostname', ''), vendor)
            
            # Use fingerprint data if available
            if profile_data:
                device_type = profile_data.get('device_type', device_type)
                vendor = profile_data.get('manufacturer', vendor)
            
            # Prepare enhanced device data
            open_ports = None
            services = None
            http_info = None
            confidence_score = 0
            risk_level = 'low'
            operating_system = None
            
            if fingerprint_data:
                fingerprint = json.loads(fingerprint_data)
                open_ports = json.dumps(fingerprint.get('open_ports', []))
                services = json.dumps(fingerprint.get('services', []))
                
                if fingerprint.get('http_headers'):
                    http_info = json.dumps({
                        'status': fingerprint.get('http_status'),
                        'server': fingerprint.get('web_server'),
                        'title': fingerprint.get('web_title')
                    })
                
                operating_system = fingerprint.get('os_hint')
                
            if profile_data:
                confidence_score = profile_data.get('confidence_score', 0)
                risk_level = profile_data.get('risk_level', 'low')
            
            # Add/update in discovered devices table with enhanced data
            self.db.add_discovered_device(
                mac_address=mac,
                ip_address=device.get('ip'),
                hostname=device.get('hostname'),
                vendor=vendor,
                device_type=device_type,
                operating_system=operating_system,
                manufacturer=vendor,
                open_ports=open_ports,
                services=services,
                http_info=http_info,
                fingerprint_data=fingerprint_data,
                confidence_score=confidence_score,
                risk_level=risk_level,
                additional_info=f"Interface: {device.get('interface', 'network')}"
            )
            
            # Check if this is a tracked device
            if mac in tracked_macs:
                # Update device status to found
                self.db.update_device_status(mac, DeviceStatus.FOUND, device['timestamp'])
                self.db.mark_device_as_tracked(mac, True)  # Mark as tracked in discovered devices
                scan_results['devices_updated'] += 1
                logger.info(f"Found tracked device: {mac}")
            
            logger.info(f"Discovered device: {mac} ({vendor}) - {device_type}")
        
        # Mark devices not found as lost (if they were previously found)
        for device in tracked_devices:
            mac = device['mac_address']
            if mac not in found_macs and device['status'] == DeviceStatus.FOUND.value:
                self.db.update_device_status(mac, DeviceStatus.LOST)
                logger.info(f"Device went offline: {mac}")
        
        # Scan for access points and get RSSI data
        logger.info("Scanning WiFi access points...")
        access_points = self.scan_wifi_access_points()
        scan_results['access_points_found'] = len(access_points)
        
        # Store access points in database if not already present
        for ap in access_points:
            if ap.get('bssid') and ap.get('ssid'):
                # Try to add (will fail silently if already exists)
                self.db.add_access_point(
                    ap['bssid'], 
                    ap['ssid'], 
                    ap.get('channel', 0),
                    ap.get('frequency', 0.0)
                )
        
        # For each found tracked device, try to get RSSI from access points
        for device in network_devices:
            mac = device['mac'].lower()
            if mac in tracked_macs:
                # For demonstration, we'll use the first available access point
                # In reality, you'd want to get RSSI for this specific device from each AP
                for ap in access_points:
                    if ap.get('rssi') and ap.get('bssid'):
                        # Calculate distance and signal quality
                        distance = calculate_distance(ap['rssi'], -50)  # Assuming -50 dBm tx power
                        quality = assess_signal_quality(ap['rssi'])
                        
                        # Add scan result
                        if self.db.add_scan_result(
                            mac, 
                            ap['bssid'], 
                            ap['rssi'], 
                            distance, 
                            quality
                        ):
                            scan_results['scan_records_added'] += 1
                        
                        # Only record one AP per device per scan for now
                        break
        
        logger.info(f"Scan complete: {scan_results}")
        return scan_results
    
    def get_device_rssi(self, device_mac: str) -> Optional[Dict]:
        """Get RSSI for a specific device (if connected to WiFi)"""
        # This is a simplified version - in reality you'd need more sophisticated
        # methods to get per-device RSSI from the router or access point
        
        try:
            if self.system == "Darwin":
                # On macOS, if the device is the current machine, we can get its RSSI
                from wifi_distance import get_rssi
                rssi = get_rssi()
                if rssi:
                    return {
                        'rssi': rssi,
                        'quality': assess_signal_quality(rssi),
                        'timestamp': datetime.now()
                    }
        except Exception as e:
            logger.error(f"Error getting device RSSI: {e}")
        
        return None
    
    def _guess_device_type(self, hostname: str, vendor: str) -> str:
        """Guess device type based on hostname and vendor"""
        hostname = hostname.lower() if hostname else ""
        vendor = vendor.lower() if vendor else ""
        
        # Device type detection logic
        if 'iphone' in hostname or 'ios' in hostname:
            return 'iPhone'
        elif 'ipad' in hostname:
            return 'iPad'
        elif 'macbook' in hostname or 'imac' in hostname or 'mac' in hostname:
            return 'Mac Computer'
        elif 'android' in hostname or 'samsung' in vendor or 'xiaomi' in vendor or 'tecno' in vendor:
            return 'Android Phone'
        elif 'windows' in hostname or 'pc' in hostname or 'desktop' in hostname:
            return 'Windows Computer'
        elif 'laptop' in hostname:
            return 'Laptop'
        elif 'printer' in hostname or 'hp' in vendor or 'canon' in vendor or 'epson' in vendor:
            return 'Printer'
        elif 'router' in hostname or 'gateway' in hostname:
            return 'Router/Gateway'
        elif 'apple' in vendor:
            return 'Apple Device'
        elif 'smart' in hostname or 'iot' in hostname:
            return 'IoT Device'
        elif hostname.startswith('192.168') or hostname == 'localhost':
            return 'Network Device'
        else:
            return 'Unknown Device'
    
    def get_enhanced_device_info(self, ip_address: str) -> Dict:
        """Get additional device information"""
        info = {}
        
        try:
            # Try to get more detailed hostname
            import socket
            try:
                hostname = socket.gethostbyaddr(ip_address)[0]
                info['full_hostname'] = hostname
            except:
                pass
            
            # Try to ping and get response time
            try:
                import subprocess
                result = subprocess.run(['ping', '-c', '1', '-W', '1000', ip_address], 
                                      capture_output=True, text=True, timeout=3)
                if result.returncode == 0:
                    # Extract response time
                    for line in result.stdout.split('\n'):
                        if 'time=' in line:
                            time_match = re.search(r'time=([0-9.]+)', line)
                            if time_match:
                                info['ping_time'] = f"{time_match.group(1)}ms"
                                break
            except:
                pass
                
        except Exception as e:
            logger.debug(f"Error getting enhanced info for {ip_address}: {e}")
        
        return info

def main():
    """Test the network scanner"""
    db = DatabaseManager()
    scanner = NetworkScanner(db)
    
    print("Scanning network...")
    results = scanner.perform_device_scan()
    print(f"Scan results: {results}")
    
    print("\nRecent scan results:")
    recent_results = db.get_recent_scan_results(hours=1)
    for result in recent_results[:5]:  # Show first 5
        print(f"  {result['device_name']} at {result['ssid']}: {result['rssi']} dBm")

if __name__ == "__main__":
    main()