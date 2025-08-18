// Custom JavaScript for Device Location Tracker

// Global variables
let scanInterval = null;
let autoRefreshInterval = null;

// Utility functions
function showToast(message, type = 'info') {
    const toastContainer = document.getElementById('toast-container') || createToastContainer();
    const toast = createToast(message, type);
    toastContainer.appendChild(toast);
    
    const bsToast = new bootstrap.Toast(toast);
    bsToast.show();
    
    // Remove toast after it's hidden
    toast.addEventListener('hidden.bs.toast', () => {
        toast.remove();
    });
}

function createToastContainer() {
    const container = document.createElement('div');
    container.id = 'toast-container';
    container.className = 'position-fixed bottom-0 end-0 p-3';
    container.style.zIndex = '1055';
    document.body.appendChild(container);
    return container;
}

function createToast(message, type) {
    const toast = document.createElement('div');
    toast.className = 'toast';
    toast.setAttribute('role', 'alert');
    toast.setAttribute('aria-live', 'assertive');
    toast.setAttribute('aria-atomic', 'true');
    
    const iconMap = {
        'success': 'bi-check-circle-fill text-success',
        'error': 'bi-exclamation-triangle-fill text-danger',
        'warning': 'bi-exclamation-circle-fill text-warning',
        'info': 'bi-info-circle-fill text-info'
    };
    
    const icon = iconMap[type] || iconMap.info;
    
    toast.innerHTML = `
        <div class="toast-header">
            <i class="bi ${icon} me-2"></i>
            <strong class="me-auto">Device Tracker</strong>
            <button type="button" class="btn-close" data-bs-dismiss="toast"></button>
        </div>
        <div class="toast-body">
            ${message}
        </div>
    `;
    
    return toast;
}

function formatTime(timestamp) {
    if (!timestamp) return 'Never';
    
    const date = new Date(timestamp);
    const now = new Date();
    const diff = now - date;
    
    // Less than a minute ago
    if (diff < 60000) {
        return 'Just now';
    }
    
    // Less than an hour ago
    if (diff < 3600000) {
        const minutes = Math.floor(diff / 60000);
        return `${minutes} minute${minutes > 1 ? 's' : ''} ago`;
    }
    
    // Less than a day ago
    if (diff < 86400000) {
        const hours = Math.floor(diff / 3600000);
        return `${hours} hour${hours > 1 ? 's' : ''} ago`;
    }
    
    // More than a day ago
    return date.toLocaleDateString() + ' ' + date.toLocaleTimeString();
}

function formatDistance(distance) {
    if (!distance || distance <= 0) return '-';
    
    if (distance < 1) {
        return `${(distance * 100).toFixed(0)}cm`;
    } else if (distance < 1000) {
        return `${distance.toFixed(1)}m`;
    } else {
        return `${(distance / 1000).toFixed(2)}km`;
    }
}

function formatSignalStrength(rssi) {
    if (!rssi) return '-';
    
    const strength = parseInt(rssi);
    let quality = 'Unknown';
    let className = 'secondary';
    
    if (strength >= -50) {
        quality = 'Excellent';
        className = 'success';
    } else if (strength >= -60) {
        quality = 'Very Good';
        className = 'success';
    } else if (strength >= -70) {
        quality = 'Good';
        className = 'warning';
    } else if (strength >= -80) {
        quality = 'Fair';
        className = 'warning';
    } else {
        quality = 'Poor';
        className = 'danger';
    }
    
    return `<span class="badge bg-${className}">${strength} dBm</span><br><small>${quality}</small>`;
}

// Device management functions
function updateDeviceStatus(macAddress, status) {
    return fetch(`/api/devices/${macAddress}/status`, {
        method: 'PUT',
        headers: {
            'Content-Type': 'application/json',
        },
        body: JSON.stringify({ status: status })
    })
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            showToast(`Device status updated to ${status}`, 'success');
            return true;
        } else {
            showToast(`Failed to update device status: ${data.error}`, 'error');
            return false;
        }
    })
    .catch(error => {
        console.error('Error updating device status:', error);
        showToast('Network error while updating device status', 'error');
        return false;
    });
}

function triggerNetworkScan() {
    return fetch('/api/scan', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
        }
    })
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            showToast('Network scan completed successfully', 'success');
            return data.results;
        } else {
            showToast(`Scan failed: ${data.error}`, 'error');
            return null;
        }
    })
    .catch(error => {
        console.error('Error during network scan:', error);
        showToast('Network error during scan', 'error');
        return null;
    });
}

// Auto-refresh functionality
function startAutoRefresh(intervalSeconds = 30) {
    if (autoRefreshInterval) {
        clearInterval(autoRefreshInterval);
    }
    
    autoRefreshInterval = setInterval(() => {
        // Only refresh if user is still on the page
        if (!document.hidden) {
            location.reload();
        }
    }, intervalSeconds * 1000);
}

function stopAutoRefresh() {
    if (autoRefreshInterval) {
        clearInterval(autoRefreshInterval);
        autoRefreshInterval = null;
    }
}

// Search functionality for tables
function addTableSearch(tableId, searchInputId = null) {
    const table = document.getElementById(tableId);
    if (!table) return;
    
    let searchInput;
    if (searchInputId) {
        searchInput = document.getElementById(searchInputId);
    } else {
        // Create search input
        searchInput = document.createElement('input');
        searchInput.type = 'text';
        searchInput.className = 'form-control mb-3';
        searchInput.placeholder = 'Search...';
        table.parentNode.insertBefore(searchInput, table);
    }
    
    searchInput.addEventListener('input', function() {
        const searchTerm = this.value.toLowerCase();
        const rows = table.querySelectorAll('tbody tr');
        
        rows.forEach(row => {
            const text = row.textContent.toLowerCase();
            row.style.display = text.includes(searchTerm) ? '' : 'none';
        });
    });
}

// MAC address formatting
function formatMacAddress(input) {
    let value = input.value.replace(/[^a-fA-F0-9]/g, '');
    if (value.length > 12) {
        value = value.substring(0, 12);
    }
    
    // Format as aa:bb:cc:dd:ee:ff
    let formatted = '';
    for (let i = 0; i < value.length; i += 2) {
        if (i > 0) formatted += ':';
        formatted += value.substring(i, i + 2);
    }
    
    input.value = formatted.toLowerCase();
}

// Initialize page-specific functionality
function initializePage() {
    const currentPage = window.location.pathname;
    
    // Initialize common functionality
    initializeTooltips();
    initializePopovers();
    
    // Page-specific initialization
    if (currentPage === '/' || currentPage.includes('dashboard')) {
        initializeDashboard();
    } else if (currentPage.includes('devices')) {
        initializeDevicesPage();
    } else if (currentPage.includes('scan')) {
        initializeScanPage();
    } else if (currentPage.includes('map')) {
        initializeMapPage();
    }
}

function initializeTooltips() {
    const tooltipTriggerList = [].slice.call(document.querySelectorAll('[data-bs-toggle="tooltip"]'));
    tooltipTriggerList.map(function (tooltipTriggerEl) {
        return new bootstrap.Tooltip(tooltipTriggerEl);
    });
}

function initializePopovers() {
    const popoverTriggerList = [].slice.call(document.querySelectorAll('[data-bs-toggle="popover"]'));
    popoverTriggerList.map(function (popoverTriggerEl) {
        return new bootstrap.Popover(popoverTriggerEl);
    });
}

function initializeDashboard() {
    // Auto-refresh dashboard every 30 seconds
    startAutoRefresh(30);
    
    // Update time display
    const updateCurrentTime = () => {
        const timeElement = document.getElementById('current-time');
        if (timeElement) {
            timeElement.textContent = new Date().toLocaleTimeString();
        }
    };
    
    updateCurrentTime();
    setInterval(updateCurrentTime, 1000);
}

function initializeDevicesPage() {
    // Add search functionality to devices table
    addTableSearch('devicesTable');
    
    // Initialize status update modals
    const statusButtons = document.querySelectorAll('.status-update-btn');
    statusButtons.forEach(button => {
        button.addEventListener('click', function() {
            const macAddress = this.dataset.mac;
            const status = this.dataset.status;
            
            if (confirm(`Are you sure you want to mark this device as ${status}?`)) {
                updateDeviceStatus(macAddress, status).then(success => {
                    if (success) {
                        setTimeout(() => location.reload(), 1000);
                    }
                });
            }
        });
    });
}

function initializeScanPage() {
    // Scan page initialization is handled in the template's script section
    console.log('Scan page initialized');
}

function initializeMapPage() {
    // Initialize map functionality
    console.log('Map page initialized');
}

// MAC address validation
function validateMacAddress(macAddress) {
    const macPattern = /^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$/;
    return macPattern.test(macAddress);
}

// Copy to clipboard functionality
function copyToClipboard(text) {
    navigator.clipboard.writeText(text).then(() => {
        showToast('Copied to clipboard', 'success');
    }).catch(() => {
        showToast('Failed to copy to clipboard', 'error');
    });
}

// Export functionality
function exportTableToCSV(tableId, filename = 'export.csv') {
    const table = document.getElementById(tableId);
    if (!table) return;
    
    const rows = table.querySelectorAll('tr');
    const csvContent = Array.from(rows).map(row => {
        const cells = row.querySelectorAll('th, td');
        return Array.from(cells).map(cell => {
            // Clean cell content and escape quotes
            const content = cell.textContent.trim().replace(/"/g, '""');
            return `"${content}"`;
        }).join(',');
    }).join('\n');
    
    const blob = new Blob([csvContent], { type: 'text/csv' });
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    window.URL.revokeObjectURL(url);
}

// Keyboard shortcuts
document.addEventListener('keydown', function(event) {
    // Ctrl+Shift+S: Trigger scan
    if (event.ctrlKey && event.shiftKey && event.key === 'S') {
        event.preventDefault();
        if (typeof startScan === 'function') {
            startScan();
        } else {
            triggerNetworkScan();
        }
    }
    
    // Ctrl+Shift+R: Refresh page
    if (event.ctrlKey && event.shiftKey && event.key === 'R') {
        event.preventDefault();
        location.reload();
    }
});

// Initialize when DOM is loaded
document.addEventListener('DOMContentLoaded', initializePage);

// Cleanup when page is unloaded
window.addEventListener('beforeunload', function() {
    stopAutoRefresh();
    if (scanInterval) {
        clearInterval(scanInterval);
    }
});

// Handle visibility change to pause/resume auto-refresh
document.addEventListener('visibilitychange', function() {
    if (document.hidden) {
        stopAutoRefresh();
    } else {
        // Resume auto-refresh when page becomes visible again
        if (window.location.pathname === '/' || window.location.pathname.includes('dashboard')) {
            startAutoRefresh(30);
        }
    }
});

// Global error handler
window.addEventListener('error', function(event) {
    console.error('JavaScript error:', event.error);
    showToast('An unexpected error occurred', 'error');
});

// Service worker registration (for future PWA features)
if ('serviceWorker' in navigator) {
    window.addEventListener('load', function() {
        // Register service worker when available
        // navigator.serviceWorker.register('/service-worker.js');
    });
}