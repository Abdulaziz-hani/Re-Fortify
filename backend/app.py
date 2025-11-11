# app.py - Complete Backend with ML Model Integration (NO MOCK DEVICES)

from flask import Flask, jsonify, request
from flask_cors import CORS
from flask_socketio import SocketIO
import subprocess
import json
import threading
import time
import netifaces
import platform
from datetime import datetime
import os
import joblib
import numpy as np

# ============================================
# LOAD ML MODELS
# ============================================
try:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
    SCALER_PATH = os.path.join(BASE_DIR, "robust_scaler_multi_et1.pkl")
    MODEL_PATH = os.path.join(BASE_DIR, "xgboost_model_multi_et1.pkl")
    
    scaler = joblib.load(SCALER_PATH)
    xgb_model = joblib.load(MODEL_PATH)
    print("✅ ML Models loaded successfully")
except Exception as e:
    print(f"⚠️ Warning: Could not load ML models: {e}")
    scaler = None
    xgb_model = None

app = Flask(__name__)
CORS(app)
socketio = SocketIO(app, cors_allowed_origins="*")

# ============================================
# FEATURE EXTRACTION FOR ML MODEL
# ============================================
def extract_features_from_device(device):
    """
    Extract features from device for ML model prediction.
    Adjust these features to match your training data!
    """
    try:
        # Example features - ADJUST TO YOUR MODEL'S TRAINING FEATURES
        features = [
            # Network features
            len(device.get('ip', '').split('.')),  # IP segments
            int(device.get('ip', '0.0.0.0').split('.')[-1]),  # Last octet
            
            # Device identification
            len(device.get('mac', '')),  # MAC address length
            len(device.get('hostname', '')),  # Hostname length
            len(device.get('manufacturer', '')),  # Manufacturer name length
            
            # Status indicators
            1 if device.get('status', '') == 'online' else 0,
            
            # Response metrics
            hash(device.get('mac', 'unknown')) % 1000,  # Simple hash for variety
            
            # Port information (if available)
            len(device.get('open_ports', [])),
            
            # Additional features (add more based on your training data)
            1 if 'Unknown' in device.get('manufacturer', '') else 0,
            1 if device.get('hostname', '').startswith('device-') else 0,
        ]
        
        return np.array(features)
    except Exception as e:
        print(f"Error extracting features: {e}")
        # Return default features if extraction fails
        return np.zeros(10)

def predict_anomaly(device):
    """
    Use ML model to predict if device is anomalous.
    Returns: (is_anomaly: bool, confidence: float, anomaly_type: str)
    """
    if scaler is None or xgb_model is None:
        return False, 0.0, None
    
    try:
        # Extract and scale features
        features = extract_features_from_device(device).reshape(1, -1)
        features_scaled = scaler.transform(features)
        
        # Predict
        prediction = xgb_model.predict(features_scaled)[0]
        probabilities = xgb_model.predict_proba(features_scaled)[0]
        confidence = float(np.max(probabilities))
        
        # Map prediction to anomaly type
        anomaly_types = {
            0: None,  # Normal
            1: "DDoS Attack",
            2: "Port Scan",
            3: "Malware",
            4: "Suspicious Activity"
        }
        
        is_anomaly = int(prediction) != 0
        anomaly_type = anomaly_types.get(int(prediction), "Unknown Anomaly")
        
        return is_anomaly, confidence, anomaly_type if is_anomaly else None
        
    except Exception as e:
        print(f"Error in prediction: {e}")
        return False, 0.0, None

# ============================================
# NETWORK SCANNER CLASS
# ============================================
class NetworkScanner:
    def __init__(self):
        self.active_scans = {}
        self.device_cache = {}
    
    def get_network_interfaces(self):
        """Get available network interfaces"""
        interfaces = {}
        try:
            for interface in netifaces.interfaces():
                addrs = netifaces.ifaddresses(interface)
                if netifaces.AF_INET in addrs:
                    for addr in addrs[netifaces.AF_INET]:
                        if 'addr' in addr and addr['addr'] != '127.0.0.1':
                            interfaces[interface] = {
                                'ip': addr['addr'],
                                'netmask': addr.get('netmask', '255.255.255.0')
                            }
        except Exception as e:
            print(f"Error getting interfaces: {e}")
        return interfaces
    
    def calculate_network_range(self, ip, netmask):
        """Calculate network range from IP and netmask"""
        try:
            ip_parts = list(map(int, ip.split('.')))
            mask_parts = list(map(int, netmask.split('.')))
            network_parts = [ip_parts[i] & mask_parts[i] for i in range(4)]
            return f"{'.'.join(map(str, network_parts))}/24"
        except:
            return '192.168.1.0/24'
    
    def is_tool_available(self, name):
        """Check if command-line tool is available"""
        try:
            devnull = open(os.devnull, 'w')
            subprocess.Popen([name, '--version'], stdout=devnull, stderr=devnull).communicate()
            return True
        except (OSError, subprocess.SubprocessError):
            return False
    
    def scan_with_nmap(self, network_range):
        """Scan network using nmap"""
        devices = []
        try:
            print(f"🔍 Scanning with nmap: {network_range}")
            result = subprocess.run(
                ['nmap', '-sn', network_range, '-oG', '-'],
                capture_output=True,
                text=True,
                timeout=120
            )
            devices = self.parse_nmap_output(result.stdout)
            print(f"✅ Found {len(devices)} devices with nmap")
        except Exception as e:
            print(f"❌ Nmap scan failed: {e}")
        return devices
    
    def parse_nmap_output(self, output):
        """Parse nmap output"""
        devices = []
        for line in output.split('\n'):
            if 'Host:' in line and 'Status: Up' in line:
                parts = line.split()
                if len(parts) >= 2:
                    ip = parts[1]
                    mac = 'Unknown'
                    hostname = f'Device-{ip.split(".")[-1]}'
                    manufacturer = 'Unknown'
                    
                    # Extract MAC and manufacturer
                    for i, part in enumerate(parts):
                        if 'MAC' in part and i + 1 < len(parts):
                            mac = parts[i + 1]
                            if i + 2 < len(parts):
                                manufacturer = ' '.join(parts[i+2:]).strip('()')
                    
                    devices.append({
                        'ip': ip,
                        'mac': mac,
                        'hostname': hostname,
                        'manufacturer': manufacturer,
                        'status': 'online',
                        'last_seen': datetime.now().isoformat(),
                        'response_time': 'Fast'
                    })
        return devices
    
    def scan_with_ping(self, network_range):
        """Fallback: scan using ping"""
        devices = []
        base_ip = network_range.split('/')[0]
        base_parts = base_ip.split('.')
        base = '.'.join(base_parts[:3])
        
        print(f"🔍 Scanning with ping: {base}.1-254")
        
        def ping_ip(ip):
            try:
                param = '-n' if platform.system().lower() == 'windows' else '-c'
                result = subprocess.run(
                    ['ping', param, '1', '-W', '1', ip],
                    capture_output=True,
                    timeout=2
                )
                return result.returncode == 0
            except:
                return False
        
        # Scan common IP range
        for i in range(1, 255):
            ip = f"{base}.{i}"
            if ping_ip(ip):
                devices.append({
                    'ip': ip,
                    'mac': 'Unknown',
                    'hostname': f'Device-{i}',
                    'manufacturer': 'Unknown',
                    'status': 'online',
                    'last_seen': datetime.now().isoformat(),
                    'response_time': 'Unknown'
                })
        
        print(f"✅ Found {len(devices)} devices with ping")
        return devices
    
    def scan_network_sync(self, network_range, scan_id):
        """Main scanning function"""
        print(f"\n🚀 Starting network scan: {network_range}")
        devices = []
        
        try:
            # Try nmap first, fallback to ping
            if self.is_tool_available('nmap'):
                devices = self.scan_with_nmap(network_range)
            else:
                print("⚠️ nmap not available, using ping")
                devices = self.scan_with_ping(network_range)
            
            # Apply ML predictions to each device
            print(f"\n🤖 Running ML predictions on {len(devices)} devices...")
            for device in devices:
                is_anomaly, confidence, anomaly_type = predict_anomaly(device)
                
                if is_anomaly:
                    device['anomaly'] = {
                        'type': anomaly_type,
                        'confidence': confidence,
                        'detected_at': datetime.now().isoformat(),
                        'autoResolve': True,
                        'resolveDuration': 492  # 8:12 minutes
                    }
                    print(f"  ⚠️ ANOMALY: {device['ip']} - {anomaly_type} ({confidence:.2%})")
                else:
                    device['anomaly'] = None
                    print(f"  ✅ SAFE: {device['ip']} ({confidence:.2%})")
            
            # Emit results via WebSocket
            socketio.emit('scan_complete', {
                'scan_id': scan_id,
                'devices': devices,
                'total_found': len(devices),
                'timestamp': datetime.now().isoformat()
            })
            
        except Exception as e:
            print(f"❌ Scan error: {e}")
            socketio.emit('scan_error', {
                'scan_id': scan_id,
                'error': str(e)
            })
        
        return devices

scanner = NetworkScanner()

# ============================================
# API ROUTES
# ============================================

@app.route('/api/network/interfaces', methods=['GET'])
def get_network_interfaces():
    """Get available network interfaces"""
    interfaces = scanner.get_network_interfaces()
    return jsonify(interfaces)

@app.route('/api/network/scan-single', methods=['POST'])
def scan_network_single():
    """Scan network and return devices with ML predictions"""
    try:
        data = request.json
        network_range = data.get('network_range', '192.168.1.0/24')
        scan_id = f"scan_{int(time.time())}"
        
        # Perform scan in thread to not block
        def scan_thread():
            scanner.scan_network_sync(network_range, scan_id)
        
        thread = threading.Thread(target=scan_thread)
        thread.daemon = True
        thread.start()
        
        # Return immediately with scan_id
        return jsonify({
            'success': True,
            'scan_id': scan_id,
            'message': 'Scan started'
        })
        
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/device/<ip>/ping', methods=['GET'])
def ping_device(ip):
    """Ping specific device"""
    try:
        param = '-n' if platform.system().lower() == 'windows' else '-c'
        result = subprocess.run(
            ['ping', param, '1', '-W', '2', ip],
            capture_output=True,
            timeout=5
        )
        success = result.returncode == 0
        return jsonify({
            'success': success,
            'ip': ip,
            'message': 'Device is reachable' if success else 'Device not reachable'
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/device/<ip>/ports', methods=['GET'])
def scan_device_ports(ip):
    """Scan ports on specific device"""
    try:
        if scanner.is_tool_available('nmap'):
            result = subprocess.run(
                ['nmap', '-p', '1-1000', ip],
                capture_output=True,
                text=True,
                timeout=60
            )
            # Parse port scan results
            open_ports = []
            for line in result.stdout.split('\n'):
                if '/tcp' in line and 'open' in line:
                    parts = line.split()
                    port = parts[0].split('/')[0]
                    service = parts[2] if len(parts) > 2 else 'unknown'
                    open_ports.append({'port': port, 'service': service})
            
            return jsonify({
                'success': True,
                'ip': ip,
                'open_ports': open_ports
            })
        else:
            return jsonify({
                'success': False,
                'message': 'nmap not available'
            }), 503
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'ml_models_loaded': scaler is not None and xgb_model is not None,
        'timestamp': datetime.now().isoformat()
    })

# ============================================
# WEBSOCKET EVENTS
# ============================================

@socketio.on('connect')
def handle_connect():
    print('✅ Client connected')

@socketio.on('disconnect')
def handle_disconnect():
    print('❌ Client disconnected')

# ============================================
# RUN APP
# ============================================

if __name__ == '__main__':
    print("\n" + "="*60)
    print("🚀 IoT Anomaly Detection System Starting...")
    print("="*60)
    print(f"✅ ML Models: {'Loaded' if scaler and xgb_model else '⚠️ Not Loaded'}")
    print(f"✅ Backend API: http://localhost:5000")
    print("="*60 + "\n")
    
    socketio.run(app, host='0.0.0.0', port=5000, debug=True, allow_unsafe_werkzeug=True)
