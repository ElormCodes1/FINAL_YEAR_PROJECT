import math
import subprocess
import re
import platform
import time

def get_rssi():
    """Get RSSI value based on the operating system"""
    system = platform.system()
    
    if system == "Darwin":  # macOS
        return get_rssi_macos()
    elif system == "Linux":
        return get_rssi_linux()
    else:
        print(f"Unsupported operating system: {system}")
        return None

def get_rssi_macos():
    """Get RSSI on macOS using wdutil command"""
    try:
        # Use wdutil info command (requires sudo)
        result = subprocess.check_output(['sudo', 'wdutil', 'info'], stderr=subprocess.DEVNULL).decode()
        
        # Extract RSSI value from the output
        match = re.search(r'RSSI\s+:\s*(-?\d+)\s+dBm', result)
        if match:
            return int(match.group(1))
        else:
            print("Could not find RSSI in wdutil output")
            return None
    except Exception as e:
        print(f"Error getting RSSI on macOS: {e}")
        return None

def get_rssi_linux():
    """Get RSSI on Linux using iwconfig"""
    try:
        result = subprocess.check_output(['iwconfig'], stderr=subprocess.DEVNULL).decode()
        match = re.search(r'Signal level=(-?\d+) dBm', result)
        if match:
            return int(match.group(1))
        else:
            print("Could not find RSSI in iwconfig output")
            return None
    except Exception as e:
        print(f"Error getting RSSI on Linux: {e}")
        return None

def assess_signal_quality(rssi):
    """Assess WiFi signal quality based on RSSI"""
    if rssi is None:
        return "Unknown"
    
    if rssi >= -50:
        return "Excellent"
    elif rssi >= -60:
        return "Very Good"
    elif rssi >= -70:
        return "Good"
    elif rssi >= -80:
        return "Fair"
    else:
        return "Poor"

def calculate_distance(rssi, txPower):
    """Calculate distance from RSSI and transmit power"""
    if rssi is None:
        print("RSSI is None, cannot calculate distance")
        return None
    
    if rssi == 0:
        return -1.0
    
    # Log distance calculation parameters
    print(f"Calculating distance with RSSI: {rssi} dBm, TxPower: {txPower} dBm")
    
    # Use the standard WiFi path loss model
    # RSSI = A - 10 * n * log10(distance)
    # Where A is the RSSI at 1 meter, n is the path loss exponent
    
    # For typical indoor WiFi:
    # A (RSSI at 1m) ≈ -30 to -40 dBm
    # n (path loss exponent) ≈ 2.5 to 3.5
    
    # Using a simplified model: distance = 10^((A - RSSI) / (10 * n))
    # Where A = -30 dBm (typical RSSI at 1m) and n = 3 (typical path loss exponent)
    
    A = -30  # RSSI at 1 meter
    n = 3    # Path loss exponent
    
    distance = 10 ** ((A - rssi) / (10 * n))
    
    print(f"Using A={A} dBm, n={n}")
    print(f"Calculated distance: {distance:.2f} meters")
    
    return distance

def calculate_distance_alternative(rssi, txPower):
    """Alternative distance calculation method"""
    if rssi is None:
        return None
    
    # Alternative formula: distance = 10^((txPower - rssi) / (10 * 2.4))
    distance = 10 ** ((txPower - rssi) / (10 * 2.4))
    return distance

# Alternative distance calculation methods (commented out)
# def calculate_distance_from_rssi(rssi, txPower):
#     return 10 ** ((txPower - rssi) / (10 * 2.4))

# def calculate_distance_from_dbm(dbm, txPower):
#     return 10 ** ((txPower - dbm) / (10 * 2.4))

# def calculate_distance_from_mw(mw, txPower):
#     return 10 ** ((txPower - mw) / (10 * 2.4))

def main():
    print("=" * 50)
    print("WiFi Distance Calculator")
    print("=" * 50)
    
    rssi = get_rssi()
    txPower = -50  # Typical transmit power in dBm
    
    if rssi is not None:
        print(f"📶 RSSI: {rssi} dBm")
        print(f"📊 Signal Quality: {assess_signal_quality(rssi)}")
        
        # Calculate distance using primary method
        distance = calculate_distance(rssi, txPower)
        if distance is not None:
            print(f"📏 Estimated Distance: {distance:.2f} meters ({distance*3.28:.1f} feet)")
        
        # Calculate distance using alternative method
        alt_distance = calculate_distance_alternative(rssi, txPower)
        if alt_distance is not None:
            print(f"📏 Alternative Distance: {alt_distance:.2f} meters ({alt_distance*3.28:.1f} feet)")
        
        print("\n💡 Tips:")
        if rssi >= -60:
            print("   • You have excellent signal strength!")
        elif rssi >= -70:
            print("   • Signal is good for most applications")
        else:
            print("   • Consider moving closer to the router for better performance")
            
    else:
        print("❌ Could not get RSSI value")
        print("   • Make sure you're connected to WiFi")
        print("   • Try running with sudo if on macOS")

if __name__ == "__main__":
    main()