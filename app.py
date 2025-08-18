#!/usr/bin/env python3
"""
Flask web application for Device Location Tracking System Admin UI
"""

from flask import Flask, render_template, request, jsonify, redirect, url_for, flash, session, render_template_string
from datetime import datetime, timedelta
import json
import logging
from functools import wraps

from database import DatabaseManager, DeviceStatus
from network_scanner import NetworkScanner
from auth import AuthManager, require_auth, require_admin, get_client_ip, LOGIN_TEMPLATE

# Set up logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)
app.secret_key = 'your-secret-key-change-this-in-production'  # Change this!

# Initialize database, scanner, and auth
db = DatabaseManager()
scanner = NetworkScanner(db)
auth = AuthManager()

# Add custom Jinja2 filter for JSON serialization
@app.template_filter('tojsonfilter')
def to_json_filter(obj):
    return json.dumps(obj, default=str)

# Authentication routes
@app.route('/login', methods=['GET', 'POST'])
def login():
    """Login page"""
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        if not username or not password:
            flash('Username and password are required', 'error')
            return render_template_string(LOGIN_TEMPLATE)
        
        user = auth.authenticate_user(username, password, get_client_ip())
        
        if user:
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['role'] = user['role']
            flash(f'Welcome, {user["username"]}!', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid username or password', 'error')
    
    return render_template_string(LOGIN_TEMPLATE)

@app.route('/logout')
def logout():
    """Logout"""
    username = session.get('username', 'Unknown')
    auth.log_action(session.get('user_id'), username, "LOGOUT", ip_address=get_client_ip())
    session.clear()
    flash('You have been logged out', 'info')
    return redirect(url_for('login'))

@app.route('/change-password', methods=['GET', 'POST'])
@require_auth
def change_password():
    """Change password page"""
    if request.method == 'POST':
        old_password = request.form.get('old_password')
        new_password = request.form.get('new_password')
        confirm_password = request.form.get('confirm_password')
        
        if not all([old_password, new_password, confirm_password]):
            flash('All fields are required', 'error')
        elif new_password != confirm_password:
            flash('New passwords do not match', 'error')
        elif len(new_password) < 8:
            flash('Password must be at least 8 characters long', 'error')
        elif auth.change_password(session['username'], old_password, new_password):
            flash('Password changed successfully', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Current password is incorrect', 'error')
    
    return render_template('change_password.html')

@app.route('/')
@require_auth
def dashboard():
    """Main dashboard"""
    # Get summary statistics
    devices = db.get_all_devices()
    access_points = db.get_all_access_points()
    recent_scans = db.get_recent_scan_results(hours=24)
    
    stats = {
        'total_devices': len(devices),
        'searching_devices': len([d for d in devices if d['status'] == DeviceStatus.SEARCHING.value]),
        'found_devices': len([d for d in devices if d['status'] == DeviceStatus.FOUND.value]),
        'lost_devices': len([d for d in devices if d['status'] == DeviceStatus.LOST.value]),
        'total_access_points': len(access_points),
        'recent_scans': len(recent_scans)
    }
    
    # Get recent activity (last 10 scan results)
    recent_activity = recent_scans[:10]
    
    return render_template('dashboard.html', stats=stats, recent_activity=recent_activity)

@app.route('/devices')
@require_auth
def devices():
    """Device management page"""
    devices = db.get_all_devices()
    return render_template('devices.html', devices=devices)

@app.route('/devices/add', methods=['GET', 'POST'])
@require_auth
def add_device():
    """Add a new device"""
    if request.method == 'POST':
        mac_address = request.form.get('mac_address', '').strip()
        name = request.form.get('name', '').strip()
        description = request.form.get('description', '').strip()
        owner = request.form.get('owner', '').strip()
        
        if not mac_address or not name:
            flash('MAC address and name are required', 'error')
            return render_template('add_device.html')
        
        # Validate MAC address format
        import re
        if not re.match(r'^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$', mac_address):
            flash('Invalid MAC address format', 'error')
            return render_template('add_device.html')
        
        if db.add_device(mac_address, name, description, owner):
            flash(f'Device "{name}" added successfully', 'success')
            return redirect(url_for('devices'))
        else:
            flash('Error adding device (may already exist)', 'error')
    
    return render_template('add_device.html')

@app.route('/devices/<mac_address>/delete', methods=['POST'])
@require_auth
def delete_device(mac_address):
    """Delete a device"""
    if db.delete_device(mac_address):
        flash('Device deleted successfully', 'success')
    else:
        flash('Error deleting device', 'error')
    
    return redirect(url_for('devices'))

@app.route('/devices/<mac_address>')
@require_auth
def device_detail(mac_address):
    """Device detail page with location history"""
    device = db.get_device_by_mac(mac_address)
    if not device:
        flash('Device not found', 'error')
        return redirect(url_for('devices'))
    
    # Get recent scan results for this device
    scan_results = db.get_recent_scan_results(mac_address, hours=168)  # 7 days
    
    # Get location estimates
    location_data = db.get_device_location_estimate(mac_address, minutes=60)
    
    # Get fingerprinting data from discovered devices if available
    discovered_devices = db.search_discovered_devices(mac_address)
    fingerprint_data = discovered_devices[0] if discovered_devices else None
    
    # Get device history
    device_history = db.get_device_history(mac_address, days=30)
    
    return render_template('device_detail.html', 
                         device=device, 
                         scan_results=scan_results,
                         location_data=location_data,
                         fingerprint_data=fingerprint_data,
                         device_history=device_history)

@app.route('/access-points')
@require_auth
def access_points():
    """Access points management page"""
    access_points = db.get_all_access_points()
    return render_template('access_points.html', access_points=access_points)

@app.route('/access-points/add', methods=['GET', 'POST'])
@require_auth
def add_access_point():
    """Add a new access point"""
    if request.method == 'POST':
        try:
            # Get form data safely
            bssid = request.form.get('bssid', '').strip()
            ssid = request.form.get('ssid', '').strip()
            
            # Validate required fields
            if not bssid or not ssid:
                flash('BSSID and SSID are required', 'error')
                return render_template('add_access_point.html')
            
            # Handle channel safely
            channel_str = request.form.get('channel', '0')
            try:
                channel = int(channel_str) if channel_str.strip() else 0
            except (ValueError, TypeError):
                channel = 0
            
            # Handle frequency safely
            frequency_str = request.form.get('frequency', '0.0')
            try:
                frequency = float(frequency_str) if frequency_str.strip() else 0.0
            except (ValueError, TypeError):
                frequency = 0.0
            
            # Handle transmit power safely
            tx_power_str = request.form.get('tx_power', '-50')
            try:
                tx_power = int(tx_power_str) if tx_power_str.strip() else -50
            except (ValueError, TypeError):
                tx_power = -50
            
            # Handle location coordinates safely
            location_x_str = request.form.get('location_x', '').strip()
            location_y_str = request.form.get('location_y', '').strip()
            location_description = request.form.get('location_description', '').strip()
            
            # Convert coordinates to float or None
            location_x = None
            if location_x_str:
                try:
                    location_x = float(location_x_str)
                except (ValueError, TypeError):
                    location_x = None
            
            location_y = None
            if location_y_str:
                try:
                    location_y = float(location_y_str)
                except (ValueError, TypeError):
                    location_y = None
            
            # Validate MAC address format
            import re
            if not re.match(r'^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$', bssid):
                flash('Invalid BSSID format', 'error')
                return render_template('add_access_point.html')
            
            # Try to add the access point
            if db.add_access_point(bssid, ssid, channel, frequency, 
                                  location_x, location_y, location_description, tx_power):
                flash(f'Access point "{ssid}" added successfully', 'success')
                return redirect(url_for('access_points'))
            else:
                flash('Error adding access point (may already exist)', 'error')
                
        except Exception as e:
            logger.error(f"Error in add_access_point: {e}")
            flash('An error occurred while adding the access point', 'error')
    
    return render_template('add_access_point.html')

@app.route('/scan')
@require_auth
def scan_page():
    """Manual scan page"""
    return render_template('scan.html')

@app.route('/api/scan', methods=['POST'])
@require_auth
def api_scan():
    """API endpoint to trigger a network scan"""
    try:
        results = scanner.perform_device_scan()
        return jsonify({
            'success': True,
            'results': {
                'devices_found': results['devices_found'],
                'devices_updated': results['devices_updated'],
                'access_points_found': results['access_points_found'],
                'scan_records_added': results['scan_records_added'],
                'timestamp': results['timestamp'].isoformat()
            }
        })
    except Exception as e:
        logger.error(f"Error during scan: {e}")
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500

@app.route('/api/devices')
@require_auth
def api_devices():
    """API endpoint to get all devices"""
    devices = db.get_all_devices()
    return jsonify(devices)

@app.route('/api/devices/<mac_address>/status', methods=['PUT'])
@require_auth
def api_update_device_status(mac_address):
    """API endpoint to update device status"""
    data = request.get_json()
    status = data.get('status')
    
    try:
        status_enum = DeviceStatus(status)
        if db.update_device_status(mac_address, status_enum):
            return jsonify({'success': True})
        else:
            return jsonify({'success': False, 'error': 'Device not found'}), 404
    except ValueError:
        return jsonify({'success': False, 'error': 'Invalid status'}), 400
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/map')
@require_auth
def map_view():
    """Map view of device locations"""
    # Get all access points with coordinates
    access_points = [ap for ap in db.get_all_access_points() 
                    if ap['location_x'] is not None and ap['location_y'] is not None]
    
    # Get recent device locations
    device_locations = {}
    devices = db.get_all_devices()
    
    for device in devices:
        location_data = db.get_device_location_estimate(device['mac_address'], minutes=30)
        if location_data:
            # Calculate average position weighted by signal strength
            total_weight = 0
            weighted_x = 0
            weighted_y = 0
            
            for scan in location_data:
                # Use inverse square of distance as weight (stronger signal = more weight)
                weight = 1 / (scan['estimated_distance'] ** 2) if scan['estimated_distance'] else 1
                weighted_x += scan['location_x'] * weight
                weighted_y += scan['location_y'] * weight
                total_weight += weight
            
            if total_weight > 0:
                device_locations[device['mac_address']] = {
                    'name': device['name'],
                    'x': weighted_x / total_weight,
                    'y': weighted_y / total_weight,
                    'status': device['status'],
                    'last_seen': device['last_seen']
                }
    
    return render_template('map.html', 
                         access_points=access_points, 
                         device_locations=device_locations)

@app.route('/settings')
@require_auth
def settings():
    """Settings page"""
    return render_template('settings.html')

@app.route('/admin')
@require_admin
def admin_panel():
    """Admin panel"""
    audit_log = auth.get_audit_log(50)
    return render_template('admin.html', audit_log=audit_log)

@app.route('/admin/users')
@require_admin
def admin_users():
    """User management"""
    # This would show user management interface
    return render_template('admin_users.html')

@app.route('/discovered-devices')
@require_auth
def discovered_devices():
    """View all discovered devices"""
    search = request.args.get('search', '')
    
    if search:
        devices = db.search_discovered_devices(search)
    else:
        devices = db.get_all_discovered_devices(limit=500)
    
    return render_template('discovered_devices.html', devices=devices, search=search)

@app.route('/discovered-devices/<mac_address>')
@require_auth
def discovered_device_detail(mac_address):
    """View details of a discovered device"""
    # Get device from discovered devices
    devices = db.search_discovered_devices(mac_address)
    device = devices[0] if devices else None
    
    if not device:
        flash('Device not found', 'error')
        return redirect(url_for('discovered_devices'))
    
    # Get device history
    history = db.get_device_history(mac_address, days=30)
    
    return render_template('discovered_device_detail.html', device=device, history=history)

@app.route('/discovered-devices/<mac_address>/track', methods=['POST'])
@require_auth
def track_discovered_device(mac_address):
    """Convert discovered device to tracked device"""
    # Get device from discovered devices
    devices = db.search_discovered_devices(mac_address)
    device = devices[0] if devices else None
    
    if not device:
        flash('Device not found', 'error')
        return redirect(url_for('discovered_devices'))
    
    # Get form data
    name = request.form.get('name', f"{device['device_type']} - {device['vendor']}")
    description = request.form.get('description', f"Auto-tracked from discovered devices")
    owner = request.form.get('owner', '')
    
    # Add to tracked devices
    if db.add_device(mac_address, name, description, owner):
        # Mark as tracked in discovered devices
        db.mark_device_as_tracked(mac_address, True)
        flash(f'Device "{name}" is now being tracked', 'success')
    else:
        flash('Error adding device to tracking (may already exist)', 'error')
    
    return redirect(url_for('devices'))

# Error handlers
@app.errorhandler(404)
def not_found_error(error):
    return render_template('error.html', 
                         error_code=404, 
                         error_message="Page not found"), 404

@app.errorhandler(500)
def internal_error(error):
    return render_template('error.html', 
                         error_code=500, 
                         error_message="Internal server error"), 500

@app.route('/favicon.ico')
def favicon():
    """Serve favicon to prevent 404 errors"""
    from flask import send_from_directory
    return send_from_directory(os.path.join(app.root_path, 'static'),
                               'favicon.ico', mimetype='image/vnd.microsoft.icon')

if __name__ == '__main__':
    # Create templates directory if it doesn't exist
    import os
    os.makedirs('templates', exist_ok=True)
    os.makedirs('static/css', exist_ok=True)
    os.makedirs('static/js', exist_ok=True)
    
    print("Starting Device Location Tracking System...")
    print("Access the admin interface at: http://localhost:5000/login")
    
    app.run(debug=True, host='0.0.0.0', port=5000)