What You're Proposing
Log new device connections

✅ Possible: via router logs, hostapd, or network monitoring tools (MAC, IP, hostname).

Detect the physical location of a device's Wi-Fi antenna (e.g., top-left of laptop)

❌ Not feasible automatically: OSs and routers don’t expose antenna placement.

✅ Feasible manually, e.g., store known antenna location per device model or type.

Log RSSI over time for connected devices

✅ Yes, especially if you control the router or use SNMP / iw tools / Wi-Fi controllers.

📉 RSSI is noisy, so collecting many samples helps with smoothing.

Estimate direction from the router based on strongest RSSI + antenna orientation info

✅ Roughly possible if:

You know the device's antenna orientation.

You can assume a direct line-of-sight (or low reflection environment).

You collect RSSI at various router antenna orientations or over time.

🧠 What You’re Really Building
A primitive directional detection system based on:

Device position + orientation (possibly static or logged at connection time),

Router-side signal monitoring,

Signal strength profiling over time.

Think of it like a poor man’s Wi-Fi radar.

🛠️ Feasibility Breakdown
Component	Feasibility	Notes
Logging MAC, IP, name	✅ Easy	Use arp, dhcpd.leases, router API, or SNMP
Detecting device antenna location	❌ Automatic	✅ Manual (store per-model metadata)
Logging RSSI per device over time	✅	On router: OpenWRT + scripts or SNMP, or monitor on the device side
Estimating direction from RSSI	⚠️ Crude	Can estimate a sector or quadrant, not exact angle
Adjusting for multipath interference	❌ Difficult	Indoors, signal can bounce and confuse location estimates

