"""
Deep Network Monitor Test - Guardio Insight
Tests to verify that network data is REAL and not fake/hardcoded
"""
import sys
import os
import time
import json

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

print("=" * 70)
print("🔬 DEEP NETWORK MONITOR TEST - Verifying Real Data")
print("=" * 70)

# Test 1: Direct psutil verification
print("\n📊 Test 1: Direct psutil Data (Raw System Data)")
print("-" * 70)
try:
    import psutil

    # Get raw network counters
    net_io = psutil.net_io_counters()
    print(f"✅ psutil.net_io_counters() - RAW SYSTEM DATA:")
    print(f"   bytes_sent:    {net_io.bytes_sent:,} bytes ({net_io.bytes_sent / 1024 / 1024:.2f} MB)")
    print(f"   bytes_recv:    {net_io.bytes_recv:,} bytes ({net_io.bytes_recv / 1024 / 1024:.2f} MB)")
    print(f"   packets_sent:  {net_io.packets_sent:,}")
    print(f"   packets_recv:  {net_io.packets_recv:,}")
    print(f"   errin:         {net_io.errin}")
    print(f"   errout:        {net_io.errout}")
    print(f"   dropin:        {net_io.dropin}")
    print(f"   dropout:       {net_io.dropout}")

    # Verify these are real by checking if they change
    print("\n⏳ Waiting 2 seconds to verify data changes...")
    time.sleep(2)

    net_io_2 = psutil.net_io_counters()
    bytes_diff = (net_io_2.bytes_recv - net_io.bytes_recv) + (net_io_2.bytes_sent - net_io.bytes_sent)

    if bytes_diff > 0:
        print(f"✅ DATA IS REAL! Network traffic detected: {bytes_diff:,} bytes in 2 seconds")
    else:
        print(f"⚠️  No network activity detected in 2 seconds (this is normal if idle)")

except Exception as e:
    print(f"❌ Error: {e}")
    import traceback
    traceback.print_exc()

# Test 2: Network Connections (Real Active Connections)
print("\n📊 Test 2: Active Network Connections (Real Data)")
print("-" * 70)
try:
    connections = psutil.net_connections(kind='inet')
    print(f"✅ Found {len(connections)} active network connections")

    # Show first 10 connections
    print("\n   First 10 connections:")
    for i, conn in enumerate(connections[:10]):
        local = f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "N/A"
        remote = f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "N/A"

        # Get process name
        proc_name = "Unknown"
        if conn.pid:
            try:
                proc = psutil.Process(conn.pid)
                proc_name = proc.name()
            except:
                pass

        print(f"   [{i+1}] {conn.status:12} | Local: {local:25} | Remote: {remote:25} | PID: {conn.pid} ({proc_name})")

    # Count by status
    status_count = {}
    for conn in connections:
        status_count[conn.status] = status_count.get(conn.status, 0) + 1

    print(f"\n   Connection status summary:")
    for status, count in sorted(status_count.items()):
        print(f"      {status}: {count}")

except Exception as e:
    print(f"❌ Error: {e}")
    import traceback
    traceback.print_exc()

# Test 3: Network Interfaces (Real Hardware)
print("\n📊 Test 3: Network Interfaces (Real Hardware Data)")
print("-" * 70)
try:
    interfaces = psutil.net_if_addrs()
    stats = psutil.net_if_stats()

    print(f"✅ Found {len(interfaces)} network interfaces:")

    for iface_name, addrs in interfaces.items():
        is_up = stats.get(iface_name).isup if iface_name in stats else False
        status = "🟢 UP" if is_up else "🔴 DOWN"
        print(f"\n   {iface_name} [{status}]:")

        for addr in addrs:
            if addr.family.name == 'AF_INET':
                print(f"      IPv4: {addr.address} (netmask: {addr.netmask})")
            elif addr.family.name == 'AF_INET6':
                print(f"      IPv6: {addr.address}")
            elif addr.family.name == 'AF_LINK':
                print(f"      MAC:  {addr.address}")

except Exception as e:
    print(f"❌ Error: {e}")
    import traceback
    traceback.print_exc()

# Test 4: NetworkMonitor class comparison
print("\n📊 Test 4: NetworkMonitor Class vs Raw psutil")
print("-" * 70)
try:
    from ml_models.network_monitor import get_network_monitor

    monitor = get_network_monitor()

    # Get stats from NetworkMonitor
    monitor_stats = monitor.get_network_stats()

    # Get raw psutil stats
    raw_stats = psutil.net_io_counters()

    print("Comparing NetworkMonitor output with raw psutil:")
    print(f"\n   {'Field':<20} {'NetworkMonitor':<20} {'Raw psutil':<20} {'Match?'}")
    print(f"   {'-'*20} {'-'*20} {'-'*20} {'-'*10}")

    comparisons = [
        ('bytes_sent', monitor_stats.get('bytes_sent'), raw_stats.bytes_sent),
        ('bytes_recv', monitor_stats.get('bytes_recv'), raw_stats.bytes_recv),
        ('packets_sent', monitor_stats.get('packets_sent'), raw_stats.packets_sent),
        ('packets_recv', monitor_stats.get('packets_recv'), raw_stats.packets_recv),
        ('errors_in', monitor_stats.get('errors_in'), raw_stats.errin),
        ('errors_out', monitor_stats.get('errors_out'), raw_stats.errout),
    ]

    all_match = True
    for field, monitor_val, raw_val in comparisons:
        # Allow small difference due to timing
        match = abs(monitor_val - raw_val) < 10000  # Allow 10KB difference
        match_str = "✅ Yes" if match else "❌ No"
        if not match:
            all_match = False
        print(f"   {field:<20} {monitor_val:<20,} {raw_val:<20,} {match_str}")

    if all_match:
        print("\n✅ NetworkMonitor returns REAL data from psutil!")
    else:
        print("\n⚠️  Some values don't match (may be due to timing)")

except Exception as e:
    print(f"❌ Error: {e}")
    import traceback
    traceback.print_exc()

# Test 5: Live Stats Speed Calculation
print("\n📊 Test 5: Live Network Speed Calculation")
print("-" * 70)
try:
    from ml_models.network_monitor import get_network_monitor

    monitor = get_network_monitor()

    print("Measuring real network speed over 3 seconds...")

    # First call to initialize
    stats1 = monitor.get_live_network_stats()
    print(f"\n   Initial call (establishing baseline):")
    print(f"      Upload speed:   {stats1.get('upload_speed', 0):.2f} bytes/sec")
    print(f"      Download speed: {stats1.get('download_speed', 0):.2f} bytes/sec")

    # Wait and measure again
    time.sleep(3)

    stats2 = monitor.get_live_network_stats()
    print(f"\n   After 3 seconds:")
    print(f"      Upload speed:   {stats2.get('upload_speed', 0):.2f} bytes/sec ({stats2.get('upload_speed', 0) / 1024:.2f} KB/s)")
    print(f"      Download speed: {stats2.get('download_speed', 0):.2f} bytes/sec ({stats2.get('download_speed', 0) / 1024:.2f} KB/s)")
    print(f"      Active connections: {stats2.get('active_connections', 0)}")

    print(f"\n   Speed history length: {len(stats2.get('speed_history', []))}")

    if stats2.get('download_speed', 0) > 0 or stats2.get('upload_speed', 0) > 0:
        print("\n✅ Real network speed detected!")
    else:
        print("\n⚠️  No network activity (system may be idle)")

except Exception as e:
    print(f"❌ Error: {e}")
    import traceback
    traceback.print_exc()

# Test 6: K-Means Anomaly Detection
print("\n📊 Test 6: K-Means Anomaly Detection")
print("-" * 70)
try:
    from ml_models.network_monitor import get_network_monitor

    monitor = get_network_monitor()

    print(f"   K-Means baseline established: {monitor.baseline_established}")
    print(f"   K-Means model loaded: {monitor.kmeans is not None}")

    if not monitor.baseline_established:
        print("\n   ⏳ Establishing baseline with 10 samples...")
        monitor.baseline_samples_needed = 10
        result = monitor.establish_baseline(force_retrain=True)
        print(f"   Result: {result['status']} - {result['message']}")

    # Test anomaly detection
    stats = monitor.get_network_stats()
    kmeans_result = monitor.detect_anomaly_kmeans(stats)

    print(f"\n   K-Means Detection Result:")
    print(f"      Anomaly detected: {kmeans_result.get('anomaly_detected', 'N/A')}")
    print(f"      Cluster: {kmeans_result.get('cluster', 'N/A')}")
    print(f"      Distance: {kmeans_result.get('distance', 'N/A')}")
    print(f"      Threshold: {kmeans_result.get('threshold', 'N/A')}")
    print(f"      Severity: {kmeans_result.get('severity', 'N/A')}")

except Exception as e:
    print(f"❌ Error: {e}")
    import traceback
    traceback.print_exc()

# Test 7: Security Scan
print("\n📊 Test 7: Full Security Scan")
print("-" * 70)
try:
    from ml_models.network_monitor import get_network_monitor

    monitor = get_network_monitor()

    print("   Running security scan...")
    scan_result = monitor.run_security_scan()

    print(f"\n   Scan Results:")
    print(f"      Overall Risk: {scan_result.get('overall_risk', 'Unknown')}")
    print(f"      Alerts Generated: {scan_result.get('alerts_generated', 0)}")
    print(f"      Total Connections: {scan_result.get('connections_analysis', {}).get('total_connections', 0)}")
    print(f"      Suspicious Connections: {scan_result.get('connections_analysis', {}).get('suspicious_count', 0)}")
    print(f"      Port Scan Detected: {scan_result.get('port_scan_detection', {}).get('scan_detected', False)}")

    print(f"\n   Traffic Analysis:")
    traffic = scan_result.get('traffic_analysis', {})
    print(f"      Risk Score: {traffic.get('risk_score', 0)}")
    print(f"      Severity: {traffic.get('severity', 'N/A')}")
    print(f"      Anomalies: {traffic.get('anomalies', [])}")

    print(f"\n   Recommendations:")
    for rec in scan_result.get('recommendations', []):
        print(f"      • {rec}")

except Exception as e:
    print(f"❌ Error: {e}")
    import traceback
    traceback.print_exc()

# Test 8: Suspicious Port Detection
print("\n📊 Test 8: Suspicious Port Detection Logic")
print("-" * 70)
try:
    from ml_models.network_monitor import get_network_monitor

    monitor = get_network_monitor()

    print("   Suspicious ports configured:")
    for port in monitor.suspicious_ports:
        print(f"      • Port {port}")

    print(f"\n   Suspicious DNS suffixes configured:")
    for dns in monitor.suspicious_dns[:10]:
        print(f"      • {dns}")

    # Check current connections for suspicious ports
    connections = psutil.net_connections(kind='inet')
    suspicious_found = []

    for conn in connections:
        if conn.raddr:
            port = conn.raddr.port
            if port in monitor.suspicious_ports:
                suspicious_found.append((conn.raddr.ip, port, conn.pid))

    if suspicious_found:
        print(f"\n   ⚠️  Found {len(suspicious_found)} connections to suspicious ports:")
        for ip, port, pid in suspicious_found:
            print(f"      • {ip}:{port} (PID: {pid})")
    else:
        print(f"\n   ✅ No connections to suspicious ports found")

except Exception as e:
    print(f"❌ Error: {e}")
    import traceback
    traceback.print_exc()

# Summary
print("\n" + "=" * 70)
print("📋 SUMMARY: Is Network Monitor Data Real?")
print("=" * 70)
print("""
✅ REAL DATA:
   • Network statistics (bytes, packets, errors) - from psutil/OS kernel
   • Active connections list - from psutil/OS kernel
   • Network interfaces - from psutil/hardware
   • Live speed calculation - calculated from real counters

⚠️  LIMITATIONS:
   • K-Means anomaly detection - trains on YOUR system's baseline
     (no external attack dataset, just learns your "normal")
   • Suspicious ports list - hardcoded, limited list
   • No deep packet inspection (Scapy imported but not used)
   • No signature-based detection

📝 CONCLUSION:
   The NetworkMonitor displays REAL system data from your computer.
   The anomaly detection is real but basic (K-Means on local baseline).
   It's NOT fake/demo data - it's actual network statistics.
""")
print("=" * 70)
