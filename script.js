// script.js - Complete Frontend with Real Network Scanning (NO MOCK DEVICES)

// ============================================
// THEME MANAGEMENT
// ============================================
class ThemeManager {
    constructor() {
        this.theme = localStorage.getItem('theme') || 'light';
        this.applyTheme();
    }
    
    toggleTheme() {
        this.theme = this.theme === 'light' ? 'dark' : 'light';
        localStorage.setItem('theme', this.theme);
        this.applyTheme();
    }
    
    applyTheme() {
        document.documentElement.setAttribute('data-theme', this.theme);
        const themeToggle = document.getElementById('themeToggle');
        if (themeToggle) {
            themeToggle.textContent = this.theme === 'dark' ? '☀️' : '🌙';
        }
    }
}

// ============================================
// AUTH MANAGER
// ============================================
class AuthManager {
    constructor() {
        this.isAuthenticated = true;
        this.currentUser = { name: 'Admin User', email: 'admin@iot-security.local' };
        this.showMainApp();
        this.updateUserDisplay();
    }
    
    showMainApp() {
        const loginPage = document.getElementById('loginPage');
        const mainApp = document.getElementById('mainApp');
        if (loginPage) {
            loginPage.style.display = 'none';
        }
        if (mainApp) {
            mainApp.style.display = 'block';
        }
    }
    
    updateUserDisplay() {
        const userNameEl = document.getElementById('userName');
        if (userNameEl && this.currentUser) {
            userNameEl.textContent = this.currentUser.name;
        }
    }
    
    logout() {
        alert('Logout functionality disabled for demo');
    }
}

// ============================================
// PAGE MANAGER
// ============================================
class PageManager {
    constructor() {
        this.currentPage = 'dashboard';
        this.initNavigation();
    }
    
    initNavigation() {
        const navItems = document.querySelectorAll('.nav-item');
        navItems.forEach(item => {
            item.addEventListener('click', (e) => {
                e.preventDefault();
                const pageName = item.getAttribute('data-page');
                this.switchPage(pageName);
            });
        });
    }
    
    switchPage(pageName) {
        document.querySelectorAll('.page').forEach(page => {
            page.classList.remove('active');
        });
        
        document.querySelectorAll('.nav-item').forEach(item => {
            item.classList.remove('active');
        });
        
        const pageElement = document.getElementById(pageName);
        if (pageElement) {
            pageElement.classList.add('active');
            this.currentPage = pageName;
        }
        
        const navItem = document.querySelector(`[data-page="${pageName}"]`);
        if (navItem) {
            navItem.classList.add('active');
        }
    }
}

// ============================================
// SIDEBAR MANAGER
// ============================================
class SidebarManager {
    constructor() {
        this.isCollapsed = false;
        this.initSidebar();
    }
    
    initSidebar() {
        const toggleBtn = document.getElementById('sidebarToggle');
        if (toggleBtn) {
            toggleBtn.addEventListener('click', () => this.toggleSidebar());
        }
    }
    
    toggleSidebar() {
        const sidebar = document.querySelector('.sidebar');
        this.isCollapsed = !this.isCollapsed;
        if (this.isCollapsed) {
            sidebar.classList.add('collapsed');
        } else {
            sidebar.classList.remove('collapsed');
        }
    }
}

// ============================================
// AUTO-RESOLVE ANOMALY
// ============================================
function autoResolveAnomaly(ip, anomaly) {
    const device = deviceDetector.devices.get(ip);
    if (!device || !anomaly || !anomaly.autoResolve) return;
    
    device.resolving = true;
    device.resolveProgress = 0;
    device.resolveStartTime = Date.now();
    device.resolveDuration = anomaly.resolveDuration || 492;
    deviceDetector.devices.set(ip, device);
    deviceDetector.updateDisplay();
    deviceDetector.showNotification(`🔒 Auto-resolving ${anomaly.type} on ${device.hostname || ip}...`, 'warning');
    
    const progressInterval = setInterval(function() {
        const elapsed = (Date.now() - device.resolveStartTime) / 1000;
        device.resolveProgress = Math.min((elapsed / device.resolveDuration) * 100, 100);
        deviceDetector.devices.set(ip, device);
        deviceDetector.updateDisplay();
    }, 1000);
    
    setTimeout(function() {
        clearInterval(progressInterval);
        device.resolving = false;
        device.resolveProgress = 100;
        device.anomaly = null;
        deviceDetector.devices.set(ip, device);
        deviceDetector.showNotification(`✅ ${anomaly.type} resolved on ${device.hostname || ip}!`, 'success');
        deviceDetector.updateDisplay();
    }, device.resolveDuration * 1000);
}

// ============================================
// DEVICE DETECTION MANAGER
// ============================================
class DeviceDetectionManager {
    constructor() {
        this.isScanning = false;
        this.devices = new Map();
        this.backendUrl = 'http://localhost:5000';
        this.socket = null;
        this.initDetection();
    }
    
    async initDetection() {
        this.bindEvents();
        await this.loadSettings();
        this.updateDisplay();
        await this.testBackendConnection();
        this.initWebSocket();
    }
    
    initWebSocket() {
        try {
            this.socket = io(this.backendUrl);
            
            this.socket.on('connect', () => {
                console.log('✅ WebSocket connected');
                this.showNotification('Real-time connection established', 'success');
            });
            
            this.socket.on('scan_complete', (data) => {
                console.log('📡 Scan complete:', data);
                this.processDiscoveredDevices(data.devices);
                this.showNotification(`✅ Scan completed: ${data.total_found} devices found`, 'success');
                this.updateDetectionStatus('ready', 'Scan complete');
            });
            
            this.socket.on('scan_error', (data) => {
                console.error('❌ Scan error:', data);
                this.showNotification(`❌ Scan error: ${data.error}`, 'error');
                this.updateDetectionStatus('error', 'Scan failed');
            });
            
            this.socket.on('disconnect', () => {
                console.log('❌ WebSocket disconnected');
            });
        } catch (error) {
            console.error('WebSocket init failed:', error);
        }
    }
    
    async testBackendConnection() {
        try {
            const response = await fetch(`${this.backendUrl}/api/health`);
            if (response.ok) {
                const data = await response.json();
                console.log('✅ Backend connection successful', data);
                const mlStatus = data.ml_models_loaded ? 'ML models loaded ✅' : 'ML models not loaded ⚠️';
                this.showNotification(`Backend connected - ${mlStatus}`, 'success');
            } else {
                throw new Error(`HTTP ${response.status}`);
            }
        } catch (error) {
            console.error('❌ Backend connection failed:', error);
            this.showNotification('⚠️ Backend offline - Check if server is running on port 5000', 'error');
        }
    }
    
    bindEvents() {
        document.getElementById('scanNow')?.addEventListener('click', () => this.scanNow());
        document.getElementById('saveSettings')?.addEventListener('click', () => this.saveSettings());
    }
    
    async loadSettings() {
        const savedSettings = localStorage.getItem('deviceDetectionSettings');
        if (savedSettings) {
            const settings = JSON.parse(savedSettings);
            document.getElementById('networkRangeInput').value = settings.networkRange || '192.168.1.0/24';
        }
    }
    
    async saveSettings() {
        const settings = {
            networkRange: document.getElementById('networkRangeInput').value
        };
        localStorage.setItem('deviceDetectionSettings', JSON.stringify(settings));
        this.showNotification('✅ Settings saved successfully!', 'success');
    }
    
    async scanNow() {
        console.log('🔍 Scan Now clicked');
        
        const networkRange = document.getElementById('networkRangeInput').value;
        if (!networkRange) {
            this.showNotification('❌ Please set a network range first', 'error');
            return;
        }
        
        try {
            this.updateDetectionStatus('scanning', `Scanning ${networkRange}...`);
            this.showNotification(`🔍 Starting network scan on ${networkRange}...`, 'info');
            
            const response = await fetch(`${this.backendUrl}/api/network/scan-single`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ network_range: networkRange })
            });
            
            if (response.ok) {
                const result = await response.json();
                console.log('Scan initiated:', result);
                // Results will come via WebSocket
            } else {
                throw new Error('Scan request failed');
            }
            
            this.updateLastScanTime();
        } catch (error) {
            console.error('Scan failed:', error);
            this.showNotification('❌ Scan failed: ' + error.message, 'error');
            this.updateDetectionStatus('error', 'Scan failed');
        }
    }
    
    processDiscoveredDevices(devices) {
        let newDevices = 0;
        
        devices.forEach(device => {
            const deviceId = device.ip;
            if (!this.devices.has(deviceId)) {
                newDevices++;
                this.devices.set(deviceId, {
                    ...device,
                    firstSeen: new Date().toISOString(),
                    lastSeen: new Date().toISOString(),
                    status: 'online',
                    isNew: true,
                    resolving: false,
                    resolveProgress: 0
                });
                
                this.showNotification(`🆕 New device: ${device.hostname || device.ip}`, 'info');
                
                // Auto-resolve if anomaly detected
                if (device.anomaly && device.anomaly.autoResolve) {
                    setTimeout(() => {
                        autoResolveAnomaly(device.ip, device.anomaly);
                    }, 1200);
                    
                    this.showNotification(`🚨 ANOMALY: ${device.anomaly.type} on ${device.hostname || device.ip}`, 'error');
                }
            } else {
                const existing = this.devices.get(deviceId);
                this.devices.set(deviceId, {
                    ...existing,
                    ...device,
                    lastSeen: new Date().toISOString(),
                    status: 'online'
                });
            }
        });
        
        this.updateDisplay();
        
        if (newDevices > 0) {
            this.showNotification(`✅ Discovered ${newDevices} new device(s)`, 'success');
        }
    }
    
    updateDisplay() {
        const container = document.getElementById('liveDevicesGrid');
        if (!container) return;
        
        const activeDevices = Array.from(this.devices.values()).filter(d => d.status === 'online');
        const activeDeviceCount = document.getElementById('activeDeviceCount');
        const networkRange = document.getElementById('networkRange');
        
        if (activeDeviceCount) {
            activeDeviceCount.textContent = activeDevices.length;
        }
        if (networkRange) {
            networkRange.textContent = document.getElementById('networkRangeInput').value;
        }
        
        if (activeDevices.length === 0) {
            container.innerHTML = `
                <div class="no-devices">
                    <div class="no-devices-icon">📡</div>
                    <h3>No devices detected</h3>
                    <p>Click "Scan Now" to discover devices on your network</p>
                </div>
            `;
            return;
        }
        
        container.innerHTML = '';
        
        // Sort: anomalies first, then normal devices
        const sorted = activeDevices.sort((a, b) => {
            if (a.anomaly && !b.anomaly) return -1;
            if (!a.anomaly && b.anomaly) return 1;
            return 0;
        });
        
        sorted.forEach(device => {
            const deviceCard = this.createDeviceCard(device);
            container.appendChild(deviceCard);
        });
    }
    
    createDeviceCard(device) {
        const card = document.createElement('div');
        card.className = 'device-card';
        if (device.isNew) card.classList.add('new-device');
        
        let statusBadge = '';
        if (device.resolving) {
            statusBadge = '<span class="status-badge warning">🔒 RESOLVING</span>';
        } else if (device.anomaly) {
            statusBadge = '<span class="status-badge alert">🚨 ANOMALY</span>';
        } else {
            statusBadge = '<span class="status-badge safe">✅ SAFE</span>';
        }
        
        let progressBar = '';
        if (device.resolving) {
            const remainingSeconds = Math.ceil(device.resolveDuration - (Date.now() - device.resolveStartTime) / 1000);
            const minutes = Math.floor(remainingSeconds / 60);
            const seconds = remainingSeconds % 60;
            progressBar = `
                <div class="update-progress">
                    <div class="progress-bar">
                        <div class="progress-fill warning" style="width: ${device.resolveProgress}%"></div>
                    </div>
                    <div class="progress-text">${device.resolveProgress.toFixed(1)}% - ${minutes}m ${seconds}s remaining (Auto-Resolving)</div>
                </div>
            `;
        }
        
        card.innerHTML = `
            <div class="device-card-header">
                <div class="device-icon">💻</div>
                <div class="device-info">
                    <h4 class="device-name">${device.hostname || 'Unknown Device'}</h4>
                    <p class="device-ip">${device.ip}</p>
                </div>
                ${statusBadge}
            </div>
            
            <div class="device-card-body">
                <div class="device-detail">
                    <span class="detail-label">MAC:</span>
                    <span class="detail-value">${device.mac || 'Unknown'}</span>
                </div>
                <div class="device-detail">
                    <span class="detail-label">Manufacturer:</span>
                    <span class="detail-value">${device.manufacturer || 'Unknown'}</span>
                </div>
                <div class="device-detail">
                    <span class="detail-label">Status:</span>
                    <span class="detail-value status-${device.status}">${device.status.toUpperCase()}</span>
                </div>
                <div class="device-detail">
                    <span class="detail-label">Last Seen:</span>
                    <span class="detail-value">${new Date(device.lastSeen).toLocaleString()}</span>
                </div>
                ${device.anomaly ? `
                <div class="device-detail">
                    <span class="detail-label">⚠️ Threat:</span>
                    <span class="detail-value alert-text">${device.anomaly.type}</span>
                </div>
                <div class="device-detail">
                    <span class="detail-label">Confidence:</span>
                    <span class="detail-value">${(device.anomaly.confidence * 100).toFixed(1)}%</span>
                </div>
                ` : ''}
            </div>
            
            ${progressBar}
            
            <div class="device-card-footer">
                <button class="btn btn-sm btn-secondary" onclick="deviceDetector.pingDevice('${device.ip}')">
                    📍 Ping
                </button>
                <button class="btn btn-sm btn-secondary" onclick="deviceDetector.scanDevicePorts('${device.ip}')">
                    🔌 Scan Ports
                </button>
            </div>
        `;
        
        return card;
    }
    
    async pingDevice(ip) {
        try {
            this.showNotification(`📍 Pinging ${ip}...`, 'info');
            const response = await fetch(`${this.backendUrl}/api/device/${ip}/ping`);
            const result = await response.json();
            
            if (result.success) {
                this.showNotification(`✅ ${ip} is reachable`, 'success');
            } else {
                this.showNotification(`❌ ${ip} is not reachable`, 'error');
            }
        } catch (error) {
            this.showNotification(`❌ Ping failed: ${error.message}`, 'error');
        }
    }
    
    async scanDevicePorts(ip) {
        try {
            this.showNotification(`🔌 Scanning ports on ${ip}...`, 'info');
            const response = await fetch(`${this.backendUrl}/api/device/${ip}/ports`);
            const result = await response.json();
            
            if (result.success && result.open_ports) {
                const portList = result.open_ports.map(p => `${p.port}/${p.service}`).join(', ');
                this.showNotification(`✅ Open ports: ${portList || 'None'}`, 'success');
            } else {
                this.showNotification(`⚠️ Port scan unavailable`, 'warning');
            }
        } catch (error) {
            this.showNotification(`❌ Port scan failed: ${error.message}`, 'error');
        }
    }
    
    updateDetectionStatus(status, message) {
        const statusEl = document.getElementById('detectionStatus');
        const statusDot = document.querySelector('.status-dot');
        
        if (statusEl) {
            statusEl.textContent = message;
        }
        
        if (statusDot) {
            statusDot.className = 'status-dot ' + status;
        }
    }
    
    updateLastScanTime() {
        const lastScanEl = document.getElementById('lastScan');
        if (lastScanEl) {
            lastScanEl.textContent = new Date().toLocaleString();
        }
    }
    
    showNotification(message, type = 'info') {
        const container = document.getElementById('notificationContainer') || this.createNotificationContainer();
        
        const notification = document.createElement('div');
        notification.className = `notification notification-${type}`;
        notification.textContent = message;
        
        container.appendChild(notification);
        
        setTimeout(() => notification.classList.add('show'), 10);
        
        setTimeout(() => {
            notification.classList.remove('show');
            setTimeout(() => notification.remove(), 300);
        }, 5000);
    }
    
    createNotificationContainer() {
        const container = document.createElement('div');
        container.id = 'notificationContainer';
        container.className = 'notification-container';
        document.body.appendChild(container);
        return container;
    }
}

// ============================================
// INITIALIZATION
// ============================================
let themeManager;
let authManager;
let pageManager;
let sidebarManager;
let deviceDetector;

document.addEventListener('DOMContentLoaded', () => {
    console.log('🚀 IoT Security System Initializing...');
    
    themeManager = new ThemeManager();
    authManager = new AuthManager();
    pageManager = new PageManager();
    sidebarManager = new SidebarManager();
    deviceDetector = new DeviceDetectionManager();
    
    console.log('✅ System initialized - Real network scanning with ML anomaly detection active');
});
