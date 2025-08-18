# Device Location Tracking System

A comprehensive system for locating devices on campus networks using WiFi signal strength and network monitoring. Perfect for finding missing or stolen devices that are still connected to the network.

## 🎯 Purpose

This system helps locate missing or stolen devices on large networks (like university campuses) by:
- Tracking device MAC addresses on the network
- Measuring WiFi signal strength to estimate distances
- Mapping device locations using access point triangulation
- Providing a web-based admin interface for device management

## 🚀 Features

- **Device Management**: Add/remove devices to track by MAC address
- **Network Scanning**: Automated scanning for devices and access points
- **Location Estimation**: Calculate device distances using RSSI measurements
- **Status Tracking**: Monitor device status (Searching/Found/Lost/Offline)
- **Web Admin UI**: Modern web interface for all operations
- **Real-time Updates**: Continuous background scanning
- **Access Point Management**: Configure AP locations for mapping

## 📋 Requirements

- Python 3.8+
- Network access (for scanning)
- sudo privileges (for some network operations on macOS/Linux)

## 🛠️ Installation

1. **Clone and setup**:
   ```bash
   cd /Users/elormdokosi/Developer/Pdev/final_year_project
   python -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   pip install -r requirements.txt
   ```

2. **Initialize database**:
   ```bash
   python database.py
   ```

## 🚀 Quick Start

### Method 1: All-in-One (Recommended)
```bash
python run.py
```
This starts both the web interface and background scanner.

### Method 2: Separate Services
```bash
# Terminal 1: Web interface
python app.py

# Terminal 2: Background scanner
python scanner_service.py
```

### 🔐 First-Time Login
1. After starting the system, check `admin_credentials.txt` for default login details
2. Visit: http://localhost:5000/login
3. Login with the admin credentials
4. **IMPORTANT**: Change the default password immediately via Settings → Change Password
5. Delete the `admin_credentials.txt` file after reading

## 📱 Usage

### 1. Add Devices to Track
- Go to "Devices" → "Add Device"
- Enter the device's MAC address and details
- Device status starts as "Searching"

### 2. Configure Access Points
- Go to "Access Points" → "Add Access Point"
- Add known WiFi access points with their locations
- This enables distance calculations and mapping

### 3. Run Network Scans
- Use "Scan" page for manual scans
- Background service runs automatic scans every 2 minutes
- View results on the Dashboard

### 4. Monitor Device Status
- **Searching**: Device added but not yet found
- **Found**: Device detected on network
- **Lost**: Previously found device now offline
- **Offline**: Manually marked as offline

## 🗂️ Project Structure

```
final_year_project/
├── app.py                 # Flask web application
├── database.py            # SQLite database management
├── network_scanner.py     # Network scanning functionality
├── wifi_distance.py       # RSSI-based distance calculation
├── scanner_service.py     # Background scanning service
├── run.py                # Main application runner
├── templates/            # HTML templates
│   ├── base.html
│   ├── dashboard.html
│   ├── devices.html
│   ├── add_device.html
│   ├── scan.html
│   └── access_points.html
├── static/               # CSS/JS assets
│   ├── css/custom.css
│   └── js/custom.js
└── requirements.txt      # Python dependencies
```

## 🔧 Configuration

### Network Scanning
The system uses different methods based on your OS:
- **macOS**: `wdutil`, `airport`, `arp`
- **Linux**: `iwlist`, `iwconfig`, `arp`

### Database
- SQLite database: `device_tracker.db`
- Automatic schema creation on first run

### Scanning Intervals
- Background service: Every 2 minutes (configurable in `run.py`)
- Manual scans: On-demand via web interface

## 🎛️ Admin Interface

### Dashboard
- Overview of all device statuses
- Recent scan activity
- Quick action buttons

### Device Management
- Add/edit/delete tracked devices
- Update device status manually
- View device location history

### Access Point Management
- Configure known access points
- Set physical locations for mapping
- View AP details and coverage

### Network Scanner
- Manual scan triggers
- Real-time scan results
- Auto-scan configuration

## 📊 How It Works

1. **Device Detection**: Scans ARP table to find devices on network
2. **Signal Measurement**: Measures RSSI from WiFi access points
3. **Distance Calculation**: Uses path loss models to estimate distances
4. **Location Estimation**: Triangulates position using multiple APs
5. **Status Updates**: Automatically updates device status based on scans

## 🔒 Security Notes

- This tool requires network access and may need elevated privileges
- Only use on networks you own or have permission to monitor
- MAC addresses are logged - ensure compliance with privacy policies
- Consider implementing authentication for production use

## 🛠️ Troubleshooting

### Permission Issues
```bash
# On macOS, you may need to grant Terminal full disk access
# Go to: System Preferences → Security & Privacy → Full Disk Access

# For network scanning commands:
sudo python network_scanner.py
```

### No Devices Found
- Ensure devices are connected to the same network
- Check if firewall is blocking network discovery
- Verify MAC addresses are correct

### RSSI Not Available
- Ensure WiFi is enabled
- Some systems require elevated privileges for RSSI access
- Consider using router-based monitoring for better accuracy

## 🎯 Campus Deployment Tips

1. **Access Point Mapping**: Survey and map all campus APs with coordinates
2. **Network Integration**: Consider integration with existing network management
3. **Privacy Compliance**: Ensure compliance with institutional privacy policies
4. **Scalability**: For large campuses, consider distributed scanning nodes

## 📈 Future Enhancements

- GPS integration for outdoor tracking
- Machine learning for movement prediction
- Mobile app for field operations
- Integration with campus security systems
- Historical movement analysis

## 🤝 Contributing

This is a final year project system. For production use, consider:
- Adding proper authentication
- Implementing role-based access control
- Adding API rate limiting
- Enhancing error handling
- Adding comprehensive logging

## 📄 License

Educational/Academic use. Please ensure compliance with local network monitoring laws and institutional policies.

---

**Note**: This system is designed for legitimate device recovery purposes. Always ensure you have proper authorization before monitoring network devices.