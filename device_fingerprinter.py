#!/usr/bin/env python3
"""
Advanced device fingerprinting to gather comprehensive device information
"""

import subprocess
import socket
import re
import json
import time
import logging
from typing import Dict, List, Optional
from datetime import datetime
import concurrent.futures
import requests

logger = logging.getLogger(__name__)

class DeviceFingerprinter:
    def __init__(self):
        self.timeout = 3
        self.common_ports = [22, 23, 25, 53, 80, 110, 443, 993, 995, 8080, 8443]
        
    def fingerprint_device(self, ip_address: str, mac_address: str = None) -> Dict:
        """Comprehensive device fingerprinting"""
        fingerprint = {
            'ip_address': ip_address,
            'mac_address': mac_address,
            'timestamp': datetime.now().isoformat(),
            'methods_used': []
        }
        
        try:
            # Run all fingerprinting methods
            fingerprint.update(self.get_hostname_info(ip_address))
            fingerprint.update(self.get_port_scan_info(ip_address))
            fingerprint.update(self.get_os_fingerprint(ip_address))
            fingerprint.update(self.get_http_info(ip_address))
            fingerprint.update(self.get_mdns_info(ip_address))
            fingerprint.update(self.get_netbios_info(ip_address))
            fingerprint.update(self.get_dhcp_fingerprint(mac_address))
            
            if mac_address:
                fingerprint.update(self.get_vendor_info(mac_address))
                
        except Exception as e:
            logger.error(f"Error fingerprinting {ip_address}: {e}")
            fingerprint['error'] = str(e)
            
        return fingerprint
    
    def get_hostname_info(self, ip_address: str) -> Dict:
        """Get hostname and DNS information"""
        info = {'methods_used': ['hostname_lookup']}
        
        try:
            # Forward DNS lookup
            hostname = socket.gethostbyaddr(ip_address)[0]
            info['hostname'] = hostname
            info['fqdn'] = hostname
            
            # Extract potential device info from hostname
            hostname_lower = hostname.lower()
            if 'iphone' in hostname_lower or 'ios' in hostname_lower:
                info['device_type_hint'] = 'iPhone'
            elif 'android' in hostname_lower:
                info['device_type_hint'] = 'Android'
            elif 'macbook' in hostname_lower or 'imac' in hostname_lower:
                info['device_type_hint'] = 'Mac Computer'
            elif 'windows' in hostname_lower or 'pc' in hostname_lower:
                info['device_type_hint'] = 'Windows Computer'
            elif 'printer' in hostname_lower or 'hp-' in hostname_lower:
                info['device_type_hint'] = 'Printer'
                
        except socket.herror:
            info['hostname'] = None
        except Exception as e:
            logger.debug(f"Hostname lookup error for {ip_address}: {e}")
            
        return info
    
    def get_port_scan_info(self, ip_address: str) -> Dict:
        """Scan common ports to identify services"""
        info = {'methods_used': ['port_scan'], 'open_ports': [], 'services': []}
        
        def scan_port(port):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                result = sock.connect_ex((ip_address, port))
                sock.close()
                return port if result == 0 else None
            except:
                return None
        
        # Use threading for faster scanning
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
            futures = {executor.submit(scan_port, port): port for port in self.common_ports}
            for future in concurrent.futures.as_completed(futures):
                port = future.result()
                if port:
                    info['open_ports'].append(port)
                    
                    # Identify services
                    service = self.identify_service(port)
                    if service:
                        info['services'].append(service)
        
        # Device type hints based on open ports
        if 22 in info['open_ports']:
            info['has_ssh'] = True
        if 80 in info['open_ports'] or 443 in info['open_ports']:
            info['has_web_server'] = True
        if 53 in info['open_ports']:
            info['device_type_hint'] = 'Router/DNS Server'
            
        return info
    
    def identify_service(self, port: int) -> str:
        """Identify service running on port"""
        service_map = {
            22: 'SSH',
            23: 'Telnet', 
            25: 'SMTP',
            53: 'DNS',
            80: 'HTTP',
            110: 'POP3',
            443: 'HTTPS',
            993: 'IMAPS',
            995: 'POP3S',
            8080: 'HTTP-Alt',
            8443: 'HTTPS-Alt'
        }
        return service_map.get(port, f'Unknown-{port}')
    
    def get_os_fingerprint(self, ip_address: str) -> Dict:
        """OS fingerprinting using TTL and other methods"""
        info = {'methods_used': ['os_fingerprint']}
        
        try:
            # Ping to get TTL
            result = subprocess.run(['ping', '-c', '1', ip_address], 
                                  capture_output=True, text=True, timeout=5)
            
            if result.returncode == 0:
                # Extract TTL from ping output
                ttl_match = re.search(r'ttl=(\d+)', result.stdout.lower())
                if ttl_match:
                    ttl = int(ttl_match.group(1))
                    info['ttl'] = ttl
                    
                    # OS fingerprinting based on TTL
                    if ttl <= 64:
                        info['os_hint'] = 'Linux/Unix/macOS'
                    elif ttl <= 128:
                        info['os_hint'] = 'Windows'
                    elif ttl <= 255:
                        info['os_hint'] = 'Network Device/Router'
                
                # Extract response time
                time_match = re.search(r'time=([0-9.]+)', result.stdout)
                if time_match:
                    info['ping_time'] = f"{time_match.group(1)}ms"
                    
        except Exception as e:
            logger.debug(f"OS fingerprint error for {ip_address}: {e}")
            
        return info
    
    def get_http_info(self, ip_address: str) -> Dict:
        """Get HTTP server information"""
        info = {'methods_used': ['http_fingerprint']}
        
        for port in [80, 443, 8080, 8443]:
            try:
                protocol = 'https' if port in [443, 8443] else 'http'
                url = f"{protocol}://{ip_address}:{port if port not in [80, 443] else ''}"
                
                response = requests.get(url, timeout=3, verify=False, 
                                      headers={'User-Agent': 'DeviceScanner/1.0'})
                
                info['http_status'] = response.status_code
                info['http_headers'] = dict(response.headers)
                
                # Extract server information
                server = response.headers.get('Server', '')
                if server:
                    info['web_server'] = server
                    
                    # Device type hints from server header
                    server_lower = server.lower()
                    if 'apache' in server_lower or 'nginx' in server_lower:
                        info['device_type_hint'] = 'Web Server'
                    elif 'microsoft' in server_lower or 'iis' in server_lower:
                        info['device_type_hint'] = 'Windows Server'
                
                # Try to get title from HTML
                if 'text/html' in response.headers.get('Content-Type', ''):
                    title_match = re.search(r'<title>(.*?)</title>', response.text, re.IGNORECASE)
                    if title_match:
                        info['web_title'] = title_match.group(1).strip()
                
                break  # Found working HTTP port
                
            except requests.exceptions.RequestException:
                continue
            except Exception as e:
                logger.debug(f"HTTP fingerprint error for {ip_address}:{port}: {e}")
                
        return info
    
    def get_mdns_info(self, ip_address: str) -> Dict:
        """Get mDNS/Bonjour service information"""
        info = {'methods_used': ['mdns_scan']}
        
        try:
            # Use avahi-browse on Linux or dns-sd on macOS
            try:
                result = subprocess.run(['dns-sd', '-B', '_http._tcp'], 
                                      capture_output=True, text=True, timeout=5)
                if result.returncode == 0:
                    info['mdns_services'] = result.stdout.split('\n')[:10]  # Limit output
            except FileNotFoundError:
                # Try avahi-browse on Linux
                try:
                    result = subprocess.run(['avahi-browse', '-t', '_http._tcp'], 
                                          capture_output=True, text=True, timeout=5)
                    if result.returncode == 0:
                        info['mdns_services'] = result.stdout.split('\n')[:10]
                except FileNotFoundError:
                    info['mdns_available'] = False
                    
        except Exception as e:
            logger.debug(f"mDNS scan error: {e}")
            
        return info
    
    def get_netbios_info(self, ip_address: str) -> Dict:
        """Get NetBIOS information (Windows)"""
        info = {'methods_used': ['netbios_scan']}
        
        try:
            # Try nmblookup
            result = subprocess.run(['nmblookup', '-A', ip_address], 
                                  capture_output=True, text=True, timeout=5)
            
            if result.returncode == 0:
                info['netbios_info'] = result.stdout
                
                # Extract computer name
                lines = result.stdout.split('\n')
                for line in lines:
                    if '<00>' in line and 'GROUP' not in line:
                        computer_name = line.split()[0].strip()
                        if computer_name:
                            info['computer_name'] = computer_name
                            break
                            
        except FileNotFoundError:
            info['netbios_available'] = False
        except Exception as e:
            logger.debug(f"NetBIOS scan error for {ip_address}: {e}")
            
        return info
    
    def get_dhcp_fingerprint(self, mac_address: str) -> Dict:
        """Get DHCP fingerprinting information"""
        info = {'methods_used': ['dhcp_fingerprint']}
        
        if not mac_address:
            return info
            
        try:
            # Check DHCP logs (requires root access)
            dhcp_logs = [
                '/var/log/dhcp.log',
                '/var/log/dhcpd.log', 
                '/var/log/syslog'
            ]
            
            for log_file in dhcp_logs:
                try:
                    with open(log_file, 'r') as f:
                        lines = f.readlines()[-1000:]  # Last 1000 lines
                        
                    for line in lines:
                        if mac_address.lower() in line.lower():
                            # Extract DHCP client information
                            if 'DHCPREQUEST' in line or 'DHCPACK' in line:
                                info['dhcp_activity'] = True
                                # Could extract more DHCP options here
                                break
                                
                except (PermissionError, FileNotFoundError):
                    continue
                    
        except Exception as e:
            logger.debug(f"DHCP fingerprint error: {e}")
            
        return info
    
    def get_vendor_info(self, mac_address: str) -> Dict:
        """Enhanced vendor information lookup"""
        info = {'methods_used': ['vendor_lookup']}
        
        if not mac_address:
            return info
            
        try:
            # Extract OUI (first 3 octets)
            oui = mac_address.replace(':', '').replace('-', '').upper()[:6]
            info['oui'] = oui
            
            # Enhanced vendor database (could be expanded with online API)
            vendor_db = {
                # Apple devices
                '001451': 'Apple Inc.',
                '001124': 'Apple Inc.',
                '001125': 'Apple Inc.',
                '90B21F': 'Apple Inc.',
                '14109F': 'Apple Inc.',
                'A4C361': 'Apple Inc.',
                '885395': 'Apple Inc.',
                '84A134': 'Apple Inc.',
                '002332': 'Apple Inc.',
                '7CD1C3': 'Apple Inc.',
                '68A86D': 'Apple Inc.',
                '3C0754': 'Apple Inc.',
                '001EC2': 'Apple Inc.',
                '001FF3': 'Apple Inc.',
                '68D93C': 'Apple Inc.',
                '20C9D0': 'Apple Inc.',
                '90FD61': 'Apple Inc.',
                'B8F6B1': 'Apple Inc.',
                'E88D28': 'Apple Inc.',
                
                # Samsung
                '001632': 'Samsung Electronics',
                '0016DB': 'Samsung Electronics',
                '002454': 'Samsung Electronics',
                '78F882': 'Samsung Electronics',
                
                # Google
                'DA7C02': 'Google Inc.',
                '6CAB31': 'Google Inc.',
                
                # Microsoft
                '00155D': 'Microsoft Corporation',
                '001DD8': 'Microsoft Corporation',
                
                # Common routers
                '001F3F': 'Cisco Systems',
                '000142': 'Cisco Systems',
                '0013C4': 'Linksys',
                'C83A35': 'Tenda Technology',
                '2C5439': 'Netgear',
                
                # Printers
                '001599': 'Hewlett Packard',
                '0016B9': 'Canon Inc.',
                '00904B': 'Epson',
            }
            
            vendor = vendor_db.get(oui, 'Unknown Vendor')
            info['vendor'] = vendor
            info['vendor_confidence'] = 'high' if oui in vendor_db else 'low'
            
            # Try online OUI lookup (optional - requires internet)
            try:
                response = requests.get(f'http://api.macvendors.com/{mac_address}', timeout=2)
                if response.status_code == 200:
                    online_vendor = response.text.strip()
                    if online_vendor and 'error' not in online_vendor.lower():
                        info['vendor_online'] = online_vendor
                        if vendor == 'Unknown Vendor':
                            info['vendor'] = online_vendor
                            info['vendor_confidence'] = 'medium'
            except:
                pass  # Ignore online lookup failures
                
        except Exception as e:
            logger.debug(f"Vendor lookup error: {e}")
            
        return info
    
    def generate_device_profile(self, fingerprint: Dict) -> Dict:
        """Generate a comprehensive device profile"""
        profile = {
            'confidence_score': 0,
            'device_type': 'Unknown',
            'operating_system': 'Unknown',
            'manufacturer': 'Unknown',
            'capabilities': [],
            'risk_level': 'low'
        }
        
        # Analyze fingerprint data to build profile
        confidence = 0
        
        # Vendor information
        if fingerprint.get('vendor') and fingerprint.get('vendor') != 'Unknown Vendor':
            profile['manufacturer'] = fingerprint['vendor']
            confidence += 20
            
            # Device type hints from vendor
            vendor_lower = fingerprint['vendor'].lower()
            if 'apple' in vendor_lower:
                profile['device_type'] = 'Apple Device'
                confidence += 10
            elif 'samsung' in vendor_lower:
                profile['device_type'] = 'Samsung Device'
                confidence += 10
        
        # Hostname analysis
        if fingerprint.get('device_type_hint'):
            profile['device_type'] = fingerprint['device_type_hint']
            confidence += 15
        
        # OS hints
        if fingerprint.get('os_hint'):
            profile['operating_system'] = fingerprint['os_hint']
            confidence += 15
        
        # Service analysis
        if fingerprint.get('open_ports'):
            profile['capabilities'].extend([f"Port {port}" for port in fingerprint['open_ports']])
            confidence += len(fingerprint['open_ports']) * 2
            
            # Risk assessment
            if 22 in fingerprint['open_ports']:  # SSH
                profile['risk_level'] = 'medium'
            if 23 in fingerprint['open_ports']:  # Telnet
                profile['risk_level'] = 'high'
        
        profile['confidence_score'] = min(confidence, 100)
        
        return profile

def main():
    """Test the fingerprinter"""
    fingerprinter = DeviceFingerprinter()
    
    # Test with local gateway
    test_ip = "192.168.0.1"
    print(f"Fingerprinting {test_ip}...")
    
    result = fingerprinter.fingerprint_device(test_ip)
    profile = fingerprinter.generate_device_profile(result)
    
    print(json.dumps(result, indent=2))
    print("\nDevice Profile:")
    print(json.dumps(profile, indent=2))

if __name__ == "__main__":
    main()