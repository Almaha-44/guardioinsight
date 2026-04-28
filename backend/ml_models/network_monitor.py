"""
Network Monitor Module - Guardio Insight
Monitors network traffic for suspicious activity
Uses K-Means clustering + Isolation Forest for anomaly detection
"""
import os
import time
import threading
import logging
from typing import Dict, List, Tuple, Optional
from datetime import datetime, timezone
from collections import defaultdict, deque
import json

import numpy as np
from sklearn.cluster import KMeans
from sklearn.preprocessing import StandardScaler
import psutil
import joblib

# Try to import scapy (may require admin privileges)
try:
    from scapy.all import sniff, IP, TCP, UDP, DNS, ARP, ICMP
    from scapy.layers.http import HTTPRequest
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    logging.warning("Scapy not available. Network monitoring will be limited.")

logger = logging.getLogger(__name__)


class NetworkMonitor:
    """
    Network traffic monitoring and anomaly detection
    Features:
    - Real-time packet capture
    - Traffic analysis
    - Anomaly detection using K-Means
    - Alert generation
    """
    
    def __init__(self, kmeans_clusters=3, baseline_samples=100):
        """Initialize Network Monitor"""
        self.is_monitoring = False
        self.monitor_thread = None
        self.alerts = []
        self.traffic_stats = defaultdict(lambda: {
            'packets': 0,
            'bytes': 0,
            'protocols': defaultdict(int),
            'ports': defaultdict(int)
        })
        
        # Thread safety
        self._lock = threading.Lock()
        
        # Live stats tracking (for calculating speed)
        self._last_stats = None
        self._last_stats_time = None
        self._speed_history = []  # For charts
        self._max_history_points = 60  # Keep 60 data points (e.g., 2 minutes at 2sec intervals)
        
        # Anomaly detection with K-Means
        self.scaler = StandardScaler()
        self.kmeans = None
        self.baseline_established = False
        self.baseline_data = []
        self.kmeans_clusters = kmeans_clusters
        self.baseline_samples_needed = baseline_samples
        
        # Use absolute path relative to this file
        base_dir = os.path.dirname(os.path.abspath(__file__))
        self.kmeans_model_path = os.path.join(base_dir, 'network_monitor', 'kmeans_model.pkl')
        self.scaler_path = os.path.join(base_dir, 'network_monitor', 'scaler.pkl')
        
        # Try to load existing K-Means model
        self._load_kmeans_model()
        
        # Suspicious indicators
        self.suspicious_ports = [
            4444,   # Metasploit default
            5555,   # Android ADB
            6666,   # IRC (often used by botnets)
            31337,  # Back Orifice
            12345,  # NetBus
            27374,  # SubSeven
            1337,   # Common hacker port
        ]
        
        self.suspicious_dns = [
            '.tk', '.ml', '.cf', '.ga', '.gq',  # Free domains often used for phishing
            '.xyz', '.top', '.work', '.click',
            'duckdns.org', 'no-ip.org', 'ddns.net'
        ]
        
        # Rate limiting thresholds
        self.rate_thresholds = {
            'packets_per_second': 1000,
            'connections_per_minute': 100,
            'dns_queries_per_minute': 50
        }
        
        # Statistics
        self.start_time = None
        self.packet_count = 0
        self.alert_count = 0

        # ===== Scapy Real Packet Capture (Expert approach: thepythoncode.com) =====
        # Buffer of captured packets for the Packet Log table
        self._packet_log = deque(maxlen=200)
        # Maps (sport, dport) -> PID for attributing packets to processes
        self._connection2pid = {}
        # Maps PID -> process name (cached)
        self._pid_name_cache = {}
        # Get all local MAC addresses to distinguish upload vs download
        self._local_macs = set()
        if SCAPY_AVAILABLE:
            try:
                from scapy.all import ifaces
                self._local_macs = {iface.mac for iface in ifaces.values() if iface.mac}
            except Exception:
                pass
        # Background threads for packet capture
        self._sniffer_thread = None
        self._conn_map_thread = None
        self._capture_running = False

    
    def _load_kmeans_model(self):
        """Load existing K-Means model if available"""
        try:
            if os.path.exists(self.kmeans_model_path) and os.path.exists(self.scaler_path):
                self.kmeans = joblib.load(self.kmeans_model_path)
                self.scaler = joblib.load(self.scaler_path)
                self.baseline_established = True
                logger.info("K-Means model loaded successfully")
            else:
                logger.info("No existing K-Means model found. Will train on baseline data.")
        except Exception as e:
            logger.error(f"Error loading K-Means model: {e}")
    
    def _save_kmeans_model(self):
        """Save K-Means model and scaler"""
        try:
            # Create directory if it doesn't exist
            os.makedirs(os.path.dirname(self.kmeans_model_path), exist_ok=True)
            
            joblib.dump(self.kmeans, self.kmeans_model_path)
            joblib.dump(self.scaler, self.scaler_path)
            logger.info("K-Means model saved successfully")
        except Exception as e:
            logger.error(f"Error saving K-Means model: {e}")
    
    def extract_traffic_features(self, stats: Dict) -> np.ndarray:
        """
        Extract features from network statistics for anomaly detection.
        Now includes 14 features: 9 base + 5 temporal/protocol.
        
        Args:
            stats: Network statistics dictionary
            
        Returns:
            Feature vector as numpy array
        """
        bytes_sent = stats.get('bytes_sent', 0)
        bytes_recv = stats.get('bytes_recv', 0)
        packets_sent = stats.get('packets_sent', 0)
        packets_recv = stats.get('packets_recv', 0)
        
        # Base features (original 9)
        features = [
            bytes_sent,
            bytes_recv,
            packets_sent,
            packets_recv,
            stats.get('errors_in', 0),
            stats.get('errors_out', 0),
            stats.get('drops_in', 0),
            stats.get('drops_out', 0),
            stats.get('active_connections', 0),
        ]
        
        # NEW: Temporal features
        # Data ratio (asymmetry — C&C beacons have specific ratios)
        total_bytes = bytes_sent + bytes_recv
        data_ratio = bytes_sent / max(bytes_recv, 1)  # >1 = sending more
        features.append(round(data_ratio, 4))
        
        # Packet size average (small packets = scanning, large = exfiltration)
        total_packets = packets_sent + packets_recv
        avg_packet_size = total_bytes / max(total_packets, 1)
        features.append(round(avg_packet_size, 2))
        
        # Error rate (high errors = suspicious)
        error_rate = (stats.get('errors_in', 0) + stats.get('errors_out', 0)) / max(total_packets, 1)
        features.append(round(error_rate, 6))
        
        # Drop rate 
        drop_rate = (stats.get('drops_in', 0) + stats.get('drops_out', 0)) / max(total_packets, 1)
        features.append(round(drop_rate, 6))
        
        # Connection-to-packet ratio (many connections, few packets = port scan)
        conn_pkt_ratio = stats.get('active_connections', 0) / max(total_packets, 1)
        features.append(round(conn_pkt_ratio, 6))
        
        return np.array(features).reshape(1, -1)
    
    def establish_baseline(self, force_retrain=False):
        """
        Establish baseline by collecting normal traffic data
        
        Args:
            force_retrain: Force retraining even if baseline exists
            
        Returns:
            Status dictionary
        """
        if self.baseline_established and not force_retrain:
            return {
                'status': 'already_established',
                'message': 'Baseline already established',
                'samples': len(self.baseline_data)
            }
        
        logger.info("Establishing network traffic baseline...")
        self.baseline_data = []
        
        # Collect baseline samples
        for i in range(self.baseline_samples_needed):
            try:
                stats = self.get_network_stats()
                features = self.extract_traffic_features(stats)
                self.baseline_data.append(features[0])
                
                # Small delay between samples
                time.sleep(0.1)
                
                if (i + 1) % 20 == 0:
                    logger.info(f"Collected {i + 1}/{self.baseline_samples_needed} baseline samples")
                    
            except Exception as e:
                logger.error(f"Error collecting baseline sample: {e}")
        
        if len(self.baseline_data) >= 10:  # Minimum samples
            self.train_kmeans()
            return {
                'status': 'success',
                'message': 'Baseline established successfully',
                'samples': len(self.baseline_data)
            }
        else:
            return {
                'status': 'failed',
                'message': 'Not enough samples collected',
                'samples': len(self.baseline_data)
            }
    
    def train_kmeans(self):
        """
        Train K-Means clustering + Isolation Forest on baseline data.
        Hybrid approach for better anomaly detection.
        
        Returns:
            Training status
        """
        if len(self.baseline_data) < 10:
            logger.warning("Not enough baseline data for training")
            return False
        
        try:
            logger.info(f"Training anomaly detectors with {len(self.baseline_data)} samples...")
            
            # Convert to numpy array
            X = np.array(self.baseline_data)
            
            # Scale features
            X_scaled = self.scaler.fit_transform(X)
            
            # Train K-Means
            self.kmeans = KMeans(
                n_clusters=self.kmeans_clusters,
                random_state=42,
                n_init=10
            )
            self.kmeans.fit(X_scaled)
            
            # Train Isolation Forest (second layer)
            from sklearn.ensemble import IsolationForest
            self.isolation_forest = IsolationForest(
                n_estimators=100,
                contamination=0.1,  # Expect ~10% anomalies
                random_state=42
            )
            self.isolation_forest.fit(X_scaled)
            
            self.baseline_established = True
            
            # Save model
            self._save_kmeans_model()
            
            logger.info(f"Training completed. K-Means clusters: {self.kmeans_clusters}, Isolation Forest: trained")
            return True
            
        except Exception as e:
            logger.error(f"Training error: {e}")
            return False
    
    def detect_anomaly_kmeans(self, stats: Dict) -> Dict:
        """
        Detect anomalies using hybrid K-Means + Isolation Forest.
        Both models must agree for high-confidence detection.
        
        Args:
            stats: Network statistics
            
        Returns:
            Anomaly detection result
        """
        if not self.baseline_established or self.kmeans is None:
            return {
                'anomaly_detected': False,
                'message': 'Anomaly detection models not trained',
                'distance': 0,
                'cluster': -1
            }
        
        try:
            # Extract features (now 14 instead of 9)
            features = self.extract_traffic_features(stats)
            
            # Scale features
            features_scaled = self.scaler.transform(features)
            
            # === Layer 1: K-Means distance ===
            cluster = self.kmeans.predict(features_scaled)[0]
            distances = self.kmeans.transform(features_scaled)[0]
            min_distance = np.min(distances)
            avg_distance = np.mean(distances)
            threshold = 2.0 * avg_distance
            kmeans_anomaly = min_distance > threshold
            
            # === Layer 2: Isolation Forest ===
            iforest_anomaly = False
            iforest_score = 0.0
            if hasattr(self, 'isolation_forest') and self.isolation_forest is not None:
                iforest_pred = self.isolation_forest.predict(features_scaled)[0]
                iforest_score = float(self.isolation_forest.score_samples(features_scaled)[0])
                iforest_anomaly = (iforest_pred == -1)
            
            # === Hybrid Decision ===
            # Both agree → high confidence
            # One agrees → medium confidence
            # Neither → not anomalous
            if kmeans_anomaly and iforest_anomaly:
                is_anomalous = True
                confidence = 'High'
            elif kmeans_anomaly or iforest_anomaly:
                is_anomalous = True
                confidence = 'Medium'
            else:
                is_anomalous = False
                confidence = 'Low'
            
            # Severity based on distance magnitude
            if min_distance > 3 * avg_distance and iforest_anomaly:
                severity = 'High'
            elif is_anomalous:
                severity = 'Medium'
            else:
                severity = 'Low'
            
            return {
                'anomaly_detected': is_anomalous,
                'cluster': int(cluster),
                'distance': float(min_distance),
                'threshold': float(threshold),
                'severity': severity,
                'confidence': confidence,
                'kmeans_anomaly': kmeans_anomaly,
                'iforest_anomaly': iforest_anomaly,
                'iforest_score': round(iforest_score, 4),
                'features_used': 14
            }
            
        except Exception as e:
            logger.error(f"Anomaly detection error: {e}")
            return {
                'anomaly_detected': False,
                'error': str(e),
                'distance': 0,
                'cluster': -1
            }
    
    def get_network_interfaces(self) -> List[Dict]:
        """
        Get list of available network interfaces
        
        Returns:
            List of interface information
        """
        interfaces = []
        
        try:
            net_if = psutil.net_if_addrs()
            net_stats = psutil.net_if_stats()
            
            for iface_name, addrs in net_if.items():
                iface_info = {
                    'name': iface_name,
                    'addresses': [],
                    'is_up': net_stats.get(iface_name, {}).isup if hasattr(net_stats.get(iface_name, {}), 'isup') else False
                }
                
                for addr in addrs:
                    if addr.family.name == 'AF_INET':
                        iface_info['addresses'].append({
                            'type': 'IPv4',
                            'address': addr.address,
                            'netmask': addr.netmask
                        })
                    elif addr.family.name == 'AF_INET6':
                        iface_info['addresses'].append({
                            'type': 'IPv6',
                            'address': addr.address
                        })
                
                interfaces.append(iface_info)
                
        except Exception as e:
            logger.error(f"Error getting interfaces: {e}")
        
        return interfaces
    
    def get_network_stats(self) -> Dict:
        """
        Get current network statistics
        
        Returns:
            Dictionary with network statistics
        """
        try:
            net_io = psutil.net_io_counters()
            connections = psutil.net_connections(kind='inet')
            
            # Count connection states
            conn_states = defaultdict(int)
            for conn in connections:
                conn_states[conn.status] += 1
            
            return {
                'bytes_sent': net_io.bytes_sent,
                'bytes_recv': net_io.bytes_recv,
                'packets_sent': net_io.packets_sent,
                'packets_recv': net_io.packets_recv,
                'errors_in': net_io.errin,
                'errors_out': net_io.errout,
                'drops_in': net_io.dropin,
                'drops_out': net_io.dropout,
                'active_connections': len(connections),
                'connection_states': dict(conn_states),
                'timestamp': datetime.now(timezone.utc).isoformat()
            }
        except Exception as e:
            logger.error(f"Error getting network stats: {e}")
            return {}
    
    def get_live_network_stats(self) -> Dict:
        """
        Get live network statistics with real-time speed calculation.
        
        Returns:
            Dictionary with live network stats including upload/download speed
        """
        with self._lock:
            try:
                now = time.time()
                net_io = psutil.net_io_counters()
                connections = psutil.net_connections(kind='inet')
                
                # Count connection states
                conn_states = defaultdict(int)
                for conn in connections:
                    conn_states[conn.status] += 1
                
                # Calculate speeds
                upload_speed = 0.0
                download_speed = 0.0
                packets_in_speed = 0.0
                packets_out_speed = 0.0
                
                if self._last_stats and self._last_stats_time:
                    delta_time = now - self._last_stats_time
                    if delta_time > 0:
                        upload_speed = (net_io.bytes_sent - self._last_stats.bytes_sent) / delta_time
                        download_speed = (net_io.bytes_recv - self._last_stats.bytes_recv) / delta_time
                        packets_in_speed = (net_io.packets_recv - self._last_stats.packets_recv) / delta_time
                        packets_out_speed = (net_io.packets_sent - self._last_stats.packets_sent) / delta_time
                
                # Update last stats
                self._last_stats = net_io
                self._last_stats_time = now
                
                # Current data point for history
                data_point = {
                    'timestamp': datetime.now(timezone.utc).isoformat(),
                    'upload_speed': round(upload_speed, 2),
                    'download_speed': round(download_speed, 2)
                }
                
                # Add to history (for charts)
                self._speed_history.append(data_point)
                if len(self._speed_history) > self._max_history_points:
                    self._speed_history = self._speed_history[-self._max_history_points:]
                
                return {
                    # Live speeds (bytes per second)
                    'upload_speed': round(upload_speed, 2),
                    'download_speed': round(download_speed, 2),
                    'packets_in_speed': round(packets_in_speed, 2),
                    'packets_out_speed': round(packets_out_speed, 2),
                    
                    # Total counts (since system start)
                    'total_bytes_sent': net_io.bytes_sent,
                    'total_bytes_recv': net_io.bytes_recv,
                    'total_packets_sent': net_io.packets_sent,
                    'total_packets_recv': net_io.packets_recv,
                    
                    # Error counts
                    'errors_in': net_io.errin,
                    'errors_out': net_io.errout,
                    'drops_in': net_io.dropin,
                    'drops_out': net_io.dropout,
                    
                    # Connection info
                    'active_connections': len(connections),
                    'connection_states': dict(conn_states),
                    
                    # History for charts
                    'speed_history': self._speed_history[-30:],  # Last 30 points
                    
                    'timestamp': datetime.now(timezone.utc).isoformat()
                }
                
            except Exception as e:
                logger.error(f"Error getting live network stats: {e}")
                return {
                    'upload_speed': 0,
                    'download_speed': 0,
                    'active_connections': 0,
                    'error': str(e),
                    'timestamp': datetime.now(timezone.utc).isoformat()
                }

    # ===================================================================
    # Scapy Real Packet Capture — Expert approach (thepythoncode.com)
    # ===================================================================

    def start_packet_capture(self):
        """
        Start real packet capture using Scapy in background threads.
        Thread 1: scapy.sniff() captures every packet with real size, IPs, timestamp
        Thread 2: psutil.net_connections() maps ports → PIDs every 1 second
        """
        if self._capture_running:
            logger.info("Packet capture already running")
            return

        self._capture_running = True
        self._packet_log.clear()
        logger.info("Starting real packet capture with Scapy...")

        # Thread 1: Connection → PID mapping (using psutil)
        self._conn_map_thread = threading.Thread(
            target=self._update_connection_map, daemon=True
        )
        self._conn_map_thread.start()

        # Thread 2: Scapy packet sniffer
        if SCAPY_AVAILABLE:
            self._sniffer_thread = threading.Thread(
                target=self._run_sniffer, daemon=True
            )
            self._sniffer_thread.start()
            logger.info("Scapy sniffer thread started")
        else:
            logger.warning("Scapy not available — using psutil fallback")

    def stop_packet_capture(self):
        """Stop packet capture threads."""
        self._capture_running = False
        logger.info("Packet capture stopped")

    def _run_sniffer(self):
        """Background thread: run Scapy sniff() to capture real packets."""
        try:
            sniff(
                prn=self._process_packet,
                store=0,  # Don't store in memory (we use our own deque)
                stop_filter=lambda _: not self._capture_running,
                timeout=None
            )
        except Exception as e:
            logger.error(f"Scapy sniffer error: {e}")
            self._capture_running = False

    def _process_packet(self, packet):
        """
        Scapy callback — called for EVERY captured packet.
        Extracts REAL data: source/dest IP, packet size, timestamp, protocol.
        Maps packet to PID via connection2pid dict.
        """
        try:
            if not packet.haslayer(IP):
                return  # Skip non-IP packets (ARP, etc.)

            ip_layer = packet[IP]
            source_ip = ip_layer.src
            dest_ip = ip_layer.dst
            packet_size = len(packet)  # REAL packet size in bytes
            packet_time = datetime.fromtimestamp(float(packet.time), tz=timezone.utc)
            timestamp = packet_time.strftime('%Y-%m-%dT%H:%M:%S.') + \
                        f"{packet_time.microsecond // 1000:03d}Z"

            # Determine protocol and ports
            protocol = 'TCP'
            source_port = 0
            dest_port = 0
            if packet.haslayer(TCP):
                source_port = packet[TCP].sport
                dest_port = packet[TCP].dport
                protocol = 'TCP'
            elif packet.haslayer(UDP):
                source_port = packet[UDP].sport
                dest_port = packet[UDP].dport
                protocol = 'UDP'
            else:
                protocol = str(ip_layer.proto)

            # Find owning process via port → PID mapping
            pid = self._connection2pid.get((source_port, dest_port)) or \
                  self._connection2pid.get((dest_port, source_port))
            process_name = self._pid_name_cache.get(pid, 'System') if pid else 'System'

            # Determine direction (upload vs download)
            is_outgoing = packet.src in self._local_macs if hasattr(packet, 'src') else False

            # Build packet log entry with ALL real data
            entry = {
                'timestamp': timestamp,
                'source_ip': source_ip,
                'source_port': source_port,
                'dest_ip': dest_ip,
                'dest_port': dest_port,
                'size': packet_size,
                'protocol': protocol,
                'type': protocol,
                'pid': pid,
                'process_name': process_name,
                'direction': 'upload' if is_outgoing else 'download',
                # Backward-compatible fields
                'local_address': f"{source_ip}:{source_port}",
                'remote_address': f"{dest_ip}:{dest_port}",
                'status': 'CAPTURED',
            }

            # Quick security check (port-based, no heavy lookups)
            security_status = 'Normal'
            if dest_port in self.suspicious_ports or source_port in self.suspicious_ports:
                security_status = 'Suspicious'
            entry['security_status'] = security_status
            entry['risk_score'] = 30 if security_status == 'Suspicious' else 0

            # Thread-safe append to packet log
            with self._lock:
                self._packet_log.append(entry)
                self.packet_count += 1

        except Exception:
            pass  # Silently skip malformed packets

    def _update_connection_map(self):
        """
        Background thread: continuously maps (sport, dport) → PID
        using psutil.net_connections(). Runs every 1 second.
        """
        while self._capture_running:
            try:
                for c in psutil.net_connections(kind='inet'):
                    if c.laddr and c.raddr and c.pid:
                        key1 = (c.laddr.port, c.raddr.port)
                        key2 = (c.raddr.port, c.laddr.port)
                        self._connection2pid[key1] = c.pid
                        self._connection2pid[key2] = c.pid
                        # Cache process name
                        if c.pid not in self._pid_name_cache:
                            try:
                                self._pid_name_cache[c.pid] = psutil.Process(c.pid).name()
                            except (psutil.NoSuchProcess, psutil.AccessDenied):
                                self._pid_name_cache[c.pid] = 'Unknown'
            except Exception as e:
                logger.debug(f"Connection map update error: {e}")
            time.sleep(1)

    def get_active_connections(self) -> List[Dict]:
        """
        Get packet log for display in the Packet Log table.
        
        If Scapy capture is active: returns REAL captured packets
        with actual size (len(packet)), real IPs, real timestamps.
        
        If capture is running but no packets yet: returns empty list
        (avoids falling into slow psutil fallback on Windows).
        
        If monitoring not started: falls back to psutil with timeout.
        
        Returns:
            List of packet/connection dicts for the frontend
        """
        # === Primary: Real Scapy packets ===
        if self._capture_running:
            with self._lock:
                return list(self._packet_log)  # may be empty if just started

        # === Fallback: psutil connections (with timeout to prevent hanging) ===
        return self._get_psutil_connections_safe()

    def _get_psutil_connections_safe(self) -> List[Dict]:
        """Fallback with timeout: prevents hanging on Windows without Admin."""
        result = []
        def _fetch():
            nonlocal result
            result = self._get_psutil_connections()

        t = threading.Thread(target=_fetch, daemon=True)
        t.start()
        t.join(timeout=5)  # Max 5 seconds, then return whatever we have
        return result

    def _get_psutil_connections(self) -> List[Dict]:
        """Fallback: get connections from psutil when Scapy is not capturing."""
        connections = []
        capture_time = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.') + \
                       f"{datetime.now(timezone.utc).microsecond // 1000:03d}Z"
        try:
            net_io = psutil.net_io_counters()
            total_bytes = net_io.bytes_sent + net_io.bytes_recv
            raw = psutil.net_connections(kind='inet')
            est_per_conn = total_bytes // max(len(raw), 1)
            pid_cache: Dict[int, str] = {}

            for conn in raw[:50]:  # Limit to 50 connections max
                src_ip = conn.laddr.ip if conn.laddr else None
                src_port = conn.laddr.port if conn.laddr else None
                dst_ip = conn.raddr.ip if conn.raddr else None
                dst_port = conn.raddr.port if conn.raddr else None
                proto = 'TCP' if conn.type == 1 else 'UDP'

                pname = 'System'
                if conn.pid:
                    if conn.pid in pid_cache:
                        pname = pid_cache[conn.pid]
                    else:
                        try:
                            pname = psutil.Process(conn.pid).name()
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            pname = 'Unknown'
                        pid_cache[conn.pid] = pname

                size = est_per_conn if conn.status == 'ESTABLISHED' and dst_ip else 0

                info = {
                    'timestamp': capture_time,
                    'source_ip': src_ip,
                    'source_port': src_port,
                    'dest_ip': dst_ip,
                    'dest_port': dst_port,
                    'size': size,
                    'protocol': proto,
                    'type': proto,
                    'local_address': f"{src_ip}:{src_port}" if src_ip else None,
                    'remote_address': f"{dst_ip}:{dst_port}" if dst_ip else None,
                    'status': conn.status,
                    'pid': conn.pid,
                    'process_name': pname,
                }
                analysis = self.analyze_connection(info)
                info['security_status'] = 'Suspicious' if analysis['is_suspicious'] else 'Normal'
                info['risk_score'] = analysis['risk_score']
                connections.append(info)
        except Exception as e:
            logger.error(f"psutil fallback error: {e}")
        return connections
    
    def analyze_connection(self, connection: Dict) -> Dict:
        """
        Analyze a single connection for suspicious activity
        
        Args:
            connection: Connection information
            
        Returns:
            Analysis result
        """
        risk_score = 0
        warnings = []
        
        if connection.get('remote_address'):
            remote = connection['remote_address']
            
            # Check for suspicious ports
            try:
                port = int(remote.split(':')[1])
                if port in self.suspicious_ports:
                    risk_score += 30
                    warnings.append(f"Suspicious port detected: {port}")
            except:
                pass
        
        # Check connection status
        if connection.get('status') == 'SYN_SENT':
            # Many SYN_SENT could indicate port scanning
            risk_score += 5
        
        # Determine severity
        if risk_score >= 50:
            severity = 'High'
        elif risk_score >= 25:
            severity = 'Medium'
        else:
            severity = 'Low'
        
        return {
            'connection': connection,
            'risk_score': risk_score,
            'severity': severity,
            'warnings': warnings,
            'is_suspicious': risk_score >= 25
        }
    
    def analyze_traffic_pattern(self, stats: Dict) -> Dict:
        """
        Analyze traffic patterns for anomalies
        Uses both rule-based and K-Means clustering detection
        
        Args:
            stats: Network statistics
            
        Returns:
            Analysis result with anomaly detection
        """
        anomalies = []
        risk_score = 0
        
        # Rule-based detection
        # Check for high packet rate
        if stats.get('packets_recv', 0) > self.rate_thresholds['packets_per_second']:
            anomalies.append("High incoming packet rate detected")
            risk_score += 20
        
        # Check for many active connections
        if stats.get('active_connections', 0) > self.rate_thresholds['connections_per_minute']:
            anomalies.append("Unusually high number of active connections")
            risk_score += 15
        
        # Check for errors
        if stats.get('errors_in', 0) > 100 or stats.get('errors_out', 0) > 100:
            anomalies.append("High network error rate")
            risk_score += 10
        
        # Check for packet drops
        if stats.get('drops_in', 0) > 50 or stats.get('drops_out', 0) > 50:
            anomalies.append("Packet drops detected")
            risk_score += 10
        
        # K-Means anomaly detection
        kmeans_result = self.detect_anomaly_kmeans(stats)
        
        if kmeans_result.get('anomaly_detected', False):
            anomalies.append(f"K-Means detected anomalous traffic pattern (cluster {kmeans_result['cluster']})")
            risk_score += 25
        
        # Determine severity
        if risk_score >= 40:
            severity = 'High'
        elif risk_score >= 20:
            severity = 'Medium'
        else:
            severity = 'Low'
        
        return {
            'stats': stats,
            'anomalies': anomalies,
            'risk_score': risk_score,
            'severity': severity,
            'is_anomalous': len(anomalies) > 0,
            'kmeans_detection': kmeans_result,
            'baseline_established': self.baseline_established,
            'timestamp': datetime.now(timezone.utc).isoformat()
        }
    
    def detect_port_scan(self, connections: List[Dict]) -> Dict:
        """
        Detect potential port scanning activity
        
        Args:
            connections: List of connections
            
        Returns:
            Port scan detection result
        """
        # Group connections by remote IP
        ip_ports = defaultdict(set)
        
        for conn in connections:
            if conn.get('remote_address'):
                try:
                    ip, port = conn['remote_address'].rsplit(':', 1)
                    ip_ports[ip].add(int(port))
                except:
                    pass
        
        # Check for IPs connecting to many ports
        suspicious_ips = []
        for ip, ports in ip_ports.items():
            if len(ports) > 10:  # More than 10 different ports
                suspicious_ips.append({
                    'ip': ip,
                    'port_count': len(ports),
                    'ports': list(ports)[:20]  # Limit to 20
                })
        
        is_scan_detected = len(suspicious_ips) > 0
        
        return {
            'scan_detected': is_scan_detected,
            'suspicious_ips': suspicious_ips,
            'severity': 'High' if is_scan_detected else 'Low',
            'message': f"Potential port scan from {len(suspicious_ips)} IP(s)" if is_scan_detected else "No port scan detected"
        }
    
    def create_alert(self, alert_type: str, severity: str, description: str, data: Dict = None) -> Dict:
        """
        Create a network alert
        
        Args:
            alert_type: Type of alert
            severity: Severity level
            description: Alert description
            data: Additional data
            
        Returns:
            Alert dictionary
        """
        alert = {
            'alert_id': len(self.alerts) + 1,
            'alert_type': alert_type,
            'severity': severity,
            'description': description,
            'data': data or {},
            'created_at': datetime.now(timezone.utc).isoformat(),
            'resolved': False
        }
        
        self.alerts.append(alert)
        self.alert_count += 1
        
        logger.warning(f"Network Alert: [{severity}] {alert_type} - {description}")
        
        return alert
    
    def get_alerts(self, limit: int = 50, unresolved_only: bool = False) -> List[Dict]:
        """
        Get network alerts
        
        Args:
            limit: Maximum number of alerts
            unresolved_only: Only return unresolved alerts
            
        Returns:
            List of alerts
        """
        alerts = self.alerts
        
        if unresolved_only:
            alerts = [a for a in alerts if not a['resolved']]
        
        return alerts[-limit:]
    
    def resolve_alert(self, alert_id: int) -> bool:
        """
        Mark an alert as resolved
        
        Args:
            alert_id: Alert ID
            
        Returns:
            True if resolved successfully
        """
        for alert in self.alerts:
            if alert['alert_id'] == alert_id:
                alert['resolved'] = True
                alert['resolved_at'] = datetime.now(timezone.utc).isoformat()
                return True
        return False
    
    def run_security_scan(self, language: str = 'en') -> Dict:
        """
        Run a comprehensive security scan
        
        Args:
            language: 'en' or 'ar' for localized recommendations
            
        Returns:
            Scan results
        """
        results = {
            'scan_time': datetime.now(timezone.utc).isoformat(),
            'network_stats': {},
            'connections_analysis': {},
            'port_scan_detection': {},
            'traffic_analysis': {},
            'overall_risk': 'Low',
            'alerts_generated': 0,
            'recommendations': []
        }
        
        try:
            # Get network stats
            stats = self.get_network_stats()
            results['network_stats'] = stats
            
            # Analyze traffic patterns
            traffic_analysis = self.analyze_traffic_pattern(stats)
            results['traffic_analysis'] = traffic_analysis
            
            if traffic_analysis['is_anomalous']:
                self.create_alert(
                    'Traffic Anomaly',
                    traffic_analysis['severity'],
                    ', '.join(traffic_analysis['anomalies']),
                    traffic_analysis
                )
                results['alerts_generated'] += 1
            
            # Get and analyze connections
            connections = self.get_active_connections()
            suspicious_connections = []
            
            for conn in connections[:100]:  # Limit to 100
                analysis = self.analyze_connection(conn)
                if analysis['is_suspicious']:
                    suspicious_connections.append(analysis)
            
            results['connections_analysis'] = {
                'total_connections': len(connections),
                'suspicious_count': len(suspicious_connections),
                'suspicious_connections': suspicious_connections[:10]
            }
            
            if suspicious_connections:
                self.create_alert(
                    'Suspicious Connection',
                    'Medium',
                    f"Found {len(suspicious_connections)} suspicious connections",
                    {'connections': suspicious_connections[:5]}
                )
                results['alerts_generated'] += 1
            
            # Detect port scanning
            port_scan = self.detect_port_scan(connections)
            results['port_scan_detection'] = port_scan
            
            if port_scan['scan_detected']:
                self.create_alert(
                    'Port Scan Detected',
                    'High',
                    port_scan['message'],
                    port_scan
                )
                results['alerts_generated'] += 1
            
            # Calculate overall risk
            risk_scores = [
                traffic_analysis['risk_score'],
                len(suspicious_connections) * 10,
                50 if port_scan['scan_detected'] else 0
            ]
            
            avg_risk = sum(risk_scores) / len(risk_scores)
            
            if avg_risk >= 40:
                results['overall_risk'] = 'High'
            elif avg_risk >= 20:
                results['overall_risk'] = 'Medium'
            else:
                results['overall_risk'] = 'Low'
            
            # Generate localized recommendations
            if results['overall_risk'] != 'Low':
                if language == 'ar':
                    results['recommendations'] = [
                        "راجع الاتصالات المشبوهة واحظرها إذا لزم الأمر",
                        "تحقق من قواعد جدار الحماية وحدّثها",
                        "راقب حركة الشبكة للأنماط غير العادية",
                        "فكر في تشغيل فحص مضاد الفيروسات"
                    ]
                else:
                    results['recommendations'] = [
                        "Review suspicious connections and block if necessary",
                        "Check firewall rules and update if needed",
                        "Monitor network traffic for unusual patterns",
                        "Consider running antivirus/antimalware scan"
                    ]
            else:
                if language == 'ar':
                    results['recommendations'] = [
                        "الشبكة تبدو سليمة",
                        "استمر في المراقبة الدورية",
                        "حافظ على تحديث برامج الأمان"
                    ]
                else:
                    results['recommendations'] = [
                        "Network appears healthy",
                        "Continue regular monitoring",
                        "Keep security software updated"
                    ]
            
        except Exception as e:
            logger.error(f"Security scan error: {e}")
            results['error'] = str(e)
        
        return results
    
    def get_status(self) -> Dict:
        """
        Get monitor status
        
        Returns:
            Status dictionary
        """
        return {
            'is_monitoring': self.is_monitoring,
            'scapy_available': SCAPY_AVAILABLE,
            'packet_count': self.packet_count,
            'alert_count': self.alert_count,
            'start_time': self.start_time.isoformat() if self.start_time else None,
            'uptime_seconds': (datetime.now(timezone.utc) - self.start_time).total_seconds() if self.start_time else 0,
            'kmeans_enabled': self.baseline_established,
            'kmeans_clusters': self.kmeans_clusters if self.kmeans else 0,
            'baseline_samples': len(self.baseline_data)
        }
    
    def get_alert_explanation(self, alert_type: str, severity: str, data: Dict = None, language: str = 'en') -> str:
        """
        Generate contextual explanation for network alert
        
        Args:
            alert_type: Type of alert (e.g., 'Port Scan Detected')
            severity: Alert severity (High/Medium/Low)
            data: Additional context data
            language: 'en' for English, 'ar' for Arabic
            
        Returns:
            Human-readable explanation
        """
        data = data or {}
        
        explanations = {
            'Port Scan Detected': {
                'en': f"Someone is scanning your device for open ports (checking {data.get('port_count', 'multiple')} ports). This could be a reconnaissance attempt before an attack.",
                'ar': f"شخص ما يفحص جهازك بحثاً عن المنافذ المفتوحة (فحص {data.get('port_count', 'عدة')} منافذ). قد تكون محاولة استطلاع قبل هجوم."
            },
            'Traffic Anomaly': {
                'en': f"Unusual network traffic pattern detected. Data transfer rate is {data.get('deviation', 'significantly')} different from normal.",
                'ar': f"تم اكتشاف نمط غير عادي في حركة الشبكة. معدل نقل البيانات مختلف {data.get('deviation', 'بشكل ملحوظ')} عن المعتاد."
            },
            'Suspicious Connection': {
                'en': f"Your device connected to suspicious destination: {data.get('destination', 'unknown address')}. This may indicate malware communication.",
                'ar': f"جهازك متصل بوجهة مشبوهة: {data.get('destination', 'عنوان غير معروف')}. قد يشير هذا إلى اتصال برمجية خبيثة."
            },
            'High Traffic': {
                'en': f"Unusually high data transfer: {data.get('bytes', 'significant')} bytes. Check for large downloads or suspicious uploads.",
                'ar': f"نقل بيانات مرتفع بشكل غير عادي: {data.get('bytes', 'كمية كبيرة')} بايت. تحقق من التحميلات الكبيرة أو الرفع المشبوه."
            },
            'Suspicious Port': {
                'en': f"Connection detected on suspicious port {data.get('port', '')}. This port is commonly used by malware.",
                'ar': f"تم اكتشاف اتصال على المنفذ المشبوه {data.get('port', '')}. هذا المنفذ يُستخدم عادة بواسطة البرمجيات الخبيثة."
            }
        }
        
        if alert_type in explanations:
            return explanations[alert_type].get(language, explanations[alert_type]['en'])
        return "Unusual network activity detected." if language == 'en' else "تم اكتشاف نشاط غير عادي على الشبكة."
    
    def get_alert_recommendations(self, alert_type: str, severity: str, language: str = 'en') -> List[str]:
        """
        Generate actionable recommendations for network alert
        
        Args:
            alert_type: Type of alert
            severity: Alert severity
            language: 'en' or 'ar'
            
        Returns:
            List of recommendations
        """
        recommendations = {
            'High': {
                'en': [
                    "🔴 Disconnect from internet immediately if you suspect a breach",
                    "🛡️ Enable firewall and block suspicious connections",
                    "🔍 Run a full antivirus/antimalware scan",
                    "📞 Contact IT support or your ISP if attack persists",
                    "💾 Backup important data immediately"
                ],
                'ar': [
                    "🔴 افصل الإنترنت فوراً إذا كنت تشك في اختراق",
                    "🛡️ فعّل جدار الحماية واحظر الاتصالات المشبوهة",
                    "🔍 افحص جهازك بشكل كامل بمضاد الفيروسات",
                    "📞 اتصل بالدعم الفني أو مزود الإنترنت إذا استمر الهجوم",
                    "💾 احفظ نسخة احتياطية من بياناتك فوراً"
                ]
            },
            'Medium': {
                'en': [
                    "⚠️ Monitor network activity for 10-15 minutes",
                    "📊 Check Task Manager for unusual processes",
                    "🔄 Restart your router if issue persists",
                    "✅ If downloading large files, this may be normal"
                ],
                'ar': [
                    "⚠️ راقب نشاط الشبكة لمدة 10-15 دقيقة",
                    "📊 افتح مدير المهام وتحقق من العمليات غير العادية",
                    "🔄 أعد تشغيل الراوتر إذا استمرت المشكلة",
                    "✅ إذا كنت تحمّل ملفات كبيرة، هذا قد يكون طبيعي"
                ]
            },
            'Low': {
                'en': [
                    "✅ No immediate action required",
                    "👀 Keep monitoring the situation",
                    "📱 Make sure you recognize all active programs"
                ],
                'ar': [
                    "✅ لا يتطلب الأمر تصرف فوري",
                    "👀 استمر في مراقبة الوضع",
                    "📱 تأكد من أنك تعرف جميع البرامج النشطة"
                ]
            }
        }
        
        if severity in recommendations:
            return recommendations[severity].get(language, recommendations[severity]['en'])
        return recommendations['Low'].get(language, recommendations['Low']['en'])


# Singleton instance
_network_monitor = None

def get_network_monitor() -> NetworkMonitor:
    """Get or create NetworkMonitor singleton"""
    global _network_monitor
    if _network_monitor is None:
        _network_monitor = NetworkMonitor()
    return _network_monitor
