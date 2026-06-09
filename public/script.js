// DOM Elements
const apiStatus = document.getElementById('apiStatus');
const viewHistoryBtn = document.getElementById('viewHistory');
const closeHistoryBtn = document.getElementById('closeHistory');
const historySection = document.getElementById('historySection');
const resultsSection = document.getElementById('resultsSection');
const downloadPdfBtn = document.getElementById('downloadPdfBtn');
const downloadWordBtn = document.getElementById('downloadWordBtn');
const apiConfigBtn = document.getElementById('apiConfigBtn');
const apiModal = document.querySelector('.modal');
const modalClose = document.querySelector('.modal-close');
const closeModalBtn = document.getElementById('closeModalBtn');

// Email Scanner Elements
const scanEmailBtn = document.getElementById('scanEmailBtn');
const clearEmailBtn = document.getElementById('clearEmailBtn');
const emailBody = document.getElementById('emailBody');
const bodyCharCount = document.getElementById('bodyCharCount');

// Loading Overlay
const loadingOverlay = document.getElementById('loadingOverlay');
const scanningDetails = document.getElementById('scanningDetails');

// Stats Elements
const totalScans = document.getElementById('totalScans');
const maliciousCount = document.getElementById('maliciousCount');
const suspiciousCount = document.getElementById('suspiciousCount');
const cleanCount = document.getElementById('cleanCount');

// State
let currentReport = null;
let currentReportId = null;

// Initialize
document.addEventListener('DOMContentLoaded', () => {
    checkAPIStatus();
    loadStats();
    loadHistory();
    setupEventListeners();
});

function setupEventListeners() {
    // Email body character count
    emailBody.addEventListener('input', updateCharCount);
    
    // Scan email
    scanEmailBtn.addEventListener('click', scanEmail);
    clearEmailBtn.addEventListener('click', clearEmailForm);
    
    // History
    viewHistoryBtn.addEventListener('click', showHistory);
    closeHistoryBtn.addEventListener('click', hideHistory);
    
    // Report downloads
    downloadPdfBtn.addEventListener('click', () => downloadReport('pdf'));
    downloadWordBtn.addEventListener('click', () => downloadReport('word'));
    
    // Modal
    apiConfigBtn.addEventListener('click', () => apiModal.classList.add('show'));
    modalClose.addEventListener('click', () => apiModal.classList.remove('show'));
    closeModalBtn.addEventListener('click', () => apiModal.classList.remove('show'));
    apiModal.addEventListener('click', (e) => {
        if (e.target === apiModal) apiModal.classList.remove('show');
    });
}

async function checkAPIStatus() {
    try {
        const response = await fetch('/api/health');
        const data = await response.json();
        
        if (data.apiKeyConfigured) {
            apiStatus.innerHTML = '<i class="fas fa-circle"></i><span>API: Connected</span>';
            apiStatus.classList.add('connected');
            apiStatus.classList.remove('disconnected');
        } else {
            apiStatus.innerHTML = '<i class="fas fa-circle"></i><span>API: Not Configured</span>';
            apiStatus.classList.add('disconnected');
            apiStatus.classList.remove('connected');
            showNotification('VirusTotal API key not configured. Add it to .env file.', 'warning');
        }
    } catch (error) {
        apiStatus.innerHTML = '<i class="fas fa-circle"></i><span>API: Server Error</span>';
        apiStatus.classList.add('disconnected');
        apiStatus.classList.remove('connected');
    }
}

function updateCharCount() {
    const count = emailBody.value.length;
    bodyCharCount.textContent = `${count} characters`;
}

async function scanEmail() {
    const sender = document.getElementById('senderEmail').value;
    const subject = document.getElementById('emailSubject').value;
    const recipients = document.getElementById('emailRecipients').value;
    const body = emailBody.value.trim();
    
    if (!body) {
        showNotification('Please enter email content to scan', 'warning');
        return;
    }
    
    showLoading('Analyzing email content for threats...');
    
    try {
        scanningDetails.textContent = 'Checking for malicious URLs and suspicious patterns...';
        
        const response = await fetch('/api/scan/email', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                subject,
                body,
                sender,
                recipients: recipients ? recipients.split(',').map(r => r.trim()) : []
            })
        });
        
        const data = await response.json();
        
        if (data.success) {
            currentReport = data.report;
            currentReportId = data.reportId;
            displayResults(data.report);
            loadStats();
            loadHistory();
            showNotification('Scan completed successfully!', 'success');
            
            // Test download endpoints
            testDownloadEndpoints(data.reportId);
        } else {
            showNotification(data.error || 'Scan failed', 'error');
        }
    } catch (error) {
        showNotification('Error scanning email: ' + error.message, 'error');
    } finally {
        hideLoading();
    }
}

async function testDownloadEndpoints(reportId) {
    try {
        // Test if PDF endpoint is accessible
        const pdfTest = await fetch(`/api/report/pdf/${reportId}`, { method: 'HEAD' });
        console.log('PDF endpoint status:', pdfTest.status);
        
        // Test if Word endpoint is accessible
        const wordTest = await fetch(`/api/report/word/${reportId}`, { method: 'HEAD' });
        console.log('Word endpoint status:', wordTest.status);
    } catch (error) {
        console.error('Download endpoint test failed:', error);
    }
}

function displayResults(report) {
    hideHistory();
    resultsSection.style.display = 'block';
    
    const threatLevel = report.contentAnalysis.overallThreat;
    const threatColor = threatLevel === 'malicious' ? '#f72585' :
                       threatLevel === 'suspicious' ? '#f8961e' : '#4cc9f0';
    
    // Build URL analysis HTML
    let urlAnalysisHTML = '';
    if (report.urlAnalysis.length > 0) {
        urlAnalysisHTML = `
            <div class="result-item">
                <h4><i class="fas fa-link"></i> URL Analysis</h4>
                <p>Found ${report.urlAnalysis.length} URLs in the email:</p>
                ${report.urlAnalysis.map((url, index) => `
                    <div style="margin: 10px 0; padding: 15px; background: rgba(255,255,255,0.7); border-radius: 8px; border-left: 4px solid ${url.threatLevel === 'malicious' ? '#f72585' : url.threatLevel === 'suspicious' ? '#f8961e' : '#4cc9f0'};">
                        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
                            <div>
                                <strong style="color: #333; font-size: 0.95em;">URL ${index + 1}:</strong>
                                <div style="color: #666; font-size: 0.9em; margin-top: 3px; word-break: break-all;">${url.url}</div>
                            </div>
                            <span class="threat-badge ${url.threatLevel}">${url.threatLevel.toUpperCase()}</span>
                        </div>
                        <div style="display: flex; gap: 15px; font-size: 0.85em; color: #666;">
                            <div><strong style="color: #f72585;">Malicious:</strong> ${url.stats.malicious || 0}</div>
                            <div><strong style="color: #f8961e;">Suspicious:</strong> ${url.stats.suspicious || 0}</div>
                            <div><strong style="color: #4cc9f0;">Clean:</strong> ${url.stats.harmless || 0}</div>
                        </div>
                    </div>
                `).join('')}
            </div>
        `;
    }
    
    // Build suspicious patterns HTML
    let patternsHTML = '';
    if (report.contentAnalysis.suspiciousPatterns.length > 0) {
        patternsHTML = `
            <div class="result-item">
                <h4><i class="fas fa-exclamation-triangle"></i> Suspicious Patterns</h4>
                <p>Found ${report.contentAnalysis.suspiciousPatterns.length} suspicious patterns:</p>
                <div style="display: grid; grid-template-columns: repeat(auto-fill, minmax(250px, 1fr)); gap: 12px; margin-top: 15px;">
                    ${report.contentAnalysis.suspiciousPatterns.map(pattern => `
                        <div style="padding: 12px 15px; background: linear-gradient(135deg, rgba(248, 150, 30, 0.1), rgba(248, 150, 30, 0.05)); border-radius: 8px; border: 1px solid rgba(248, 150, 30, 0.2); display: flex; align-items: center; gap: 10px;">
                            <i class="fas fa-exclamation-circle" style="color: var(--warning); font-size: 1.1em;"></i>
                            <div>
                                <div style="font-weight: 500; color: #333;">${pattern.description}</div>
                                <div style="font-size: 0.85em; color: #666;">Risk score: ${pattern.score}/3</div>
                            </div>
                        </div>
                    `).join('')}
                </div>
            </div>
        `;
    }
    
    // Build recommendations HTML
    const recommendationsHTML = `
        <div class="result-item">
            <h4><i class="fas fa-lightbulb"></i> Security Recommendations</h4>
            <div style="margin: 15px 0; padding: 25px; background: linear-gradient(135deg, rgba(255,255,255,0.9), rgba(248,249,250,0.9)); border-radius: 12px; border-left: 6px solid ${threatColor}; box-shadow: 0 5px 15px rgba(0,0,0,0.05);">
                <div style="font-size: 1.3em; font-weight: 600; color: ${threatColor}; margin-bottom: 20px; display: flex; align-items: center; gap: 12px;">
                    <i class="fas fa-${threatLevel === 'malicious' ? 'skull-crossbones' : 
                                     threatLevel === 'suspicious' ? 'exclamation-triangle' : 'shield-check'}"></i>
                    <span>${report.recommendations.summary}</span>
                </div>
                <div style="color: #555; line-height: 1.6;">
                    ${report.recommendations.actions.map((action, index) => `
                        <div style="margin: 12px 0; padding: 12px 0; border-bottom: 1px solid rgba(0,0,0,0.08); display: flex; align-items: flex-start; gap: 12px; transition: all 0.3s ease;">
                            <div style="background: ${threatColor}; color: white; width: 24px; height: 24px; border-radius: 50%; display: flex; align-items: center; justify-content: center; font-size: 0.9em; font-weight: 600; flex-shrink: 0;">${index + 1}</div>
                            <div style="flex: 1;">${action}</div>
                        </div>
                    `).join('')}
                </div>
            </div>
        </div>
    `;
    
    resultsCard.innerHTML = `
        <div style="text-align: center; margin-bottom: 30px;">
            <div class="score-display ${threatLevel === 'malicious' ? 'high' : threatLevel === 'suspicious' ? 'medium' : 'low'}" style="display: inline-block; padding: 25px 40px;">
                <div style="font-size: 1.1em; color: #666; margin-bottom: 8px; font-weight: 500;">THREAT SCORE</div>
                <div style="font-size: 3.5em; font-weight: 700; line-height: 1;">${report.contentAnalysis.threatScore}</div>
                <div style="font-size: 1.2em; color: #999; margin-top: 5px;">out of 100</div>
            </div>
        </div>
        
        <div style="text-align: center; margin-bottom: 40px;">
            <div style="font-size: 1.8em; font-weight: 700; color: ${threatColor}; display: inline-flex; align-items: center; gap: 15px; padding: 20px 40px; background: linear-gradient(135deg, rgba(255,255,255,0.9), rgba(248,249,250,0.9)); border-radius: 15px; box-shadow: 0 10px 30px rgba(0,0,0,0.1); border: 2px solid ${threatColor}20;">
                <i class="fas fa-${threatLevel === 'malicious' ? 'skull-crossbones' : 
                                 threatLevel === 'suspicious' ? 'exclamation-triangle' : 'shield-check'} fa-2x"></i>
                <span>${threatLevel.toUpperCase()} THREAT LEVEL</span>
            </div>
        </div>
        
        <div class="result-item">
            <h4><i class="fas fa-envelope"></i> Email Information</h4>
            <div style="display: grid; grid-template-columns: repeat(auto-fill, minmax(250px, 1fr)); gap: 20px; margin-top: 15px;">
                <div style="padding: 15px; background: rgba(255,255,255,0.7); border-radius: 8px; border-left: 4px solid var(--primary);">
                    <div style="font-size: 0.9em; color: #666; margin-bottom: 5px;">Subject</div>
                    <div style="font-weight: 600; color: #333;">${report.emailInfo.subject}</div>
                </div>
                <div style="padding: 15px; background: rgba(255,255,255,0.7); border-radius: 8px; border-left: 4px solid var(--primary);">
                    <div style="font-size: 0.9em; color: #666; margin-bottom: 5px;">Sender</div>
                    <div style="font-weight: 600; color: #333;">${report.emailInfo.sender}</div>
                </div>
                <div style="padding: 15px; background: rgba(255,255,255,0.7); border-radius: 8px; border-left: 4px solid var(--primary);">
                    <div style="font-size: 0.9em; color: #666; margin-bottom: 5px;">Scan Time</div>
                    <div style="font-weight: 600; color: #333;">${new Date(report.emailInfo.scanTime).toLocaleString()}</div>
                </div>
            </div>
        </div>
        
        ${urlAnalysisHTML}
        
        ${patternsHTML}
        
        ${recommendationsHTML}
        
        <div style="margin-top: 40px; padding: 25px; background: linear-gradient(135deg, rgba(67, 97, 238, 0.08), rgba(67, 97, 238, 0.04)); border-radius: 12px; text-align: center;">
            <div style="display: flex; justify-content: center; align-items: center; gap: 15px; margin-bottom: 15px;">
                <i class="fas fa-info-circle" style="color: var(--primary); font-size: 1.2em;"></i>
                <div style="text-align: left;">
                    <div style="font-weight: 600; color: #333; margin-bottom: 5px;">Report Information</div>
                    <div style="color: #666; font-size: 0.95em;">Report ID: ${report.id}</div>
                    <div style="color: #666; font-size: 0.95em;">Generated by Email Security Scanner</div>
                </div>
            </div>
            <div style="display: flex; justify-content: center; gap: 15px; margin-top: 20px;">
                <button class="btn btn-primary" onclick="downloadReport('pdf')" style="padding: 12px 25px;">
                    <i class="fas fa-file-pdf"></i> Download PDF Report
                </button>
                <button class="btn btn-success" onclick="downloadReport('word')" style="padding: 12px 25px;">
                    <i class="fas fa-file-word"></i> Download Word Report
                </button>
            </div>
        </div>
    `;
    
    resultsSection.scrollIntoView({ behavior: 'smooth' });
}

function downloadReport(type) {
    if (!currentReportId) {
        showNotification('No report available to download', 'warning');
        return;
    }
    
    // Show loading for download
    showLoading(`Preparing ${type.toUpperCase()} report download...`);
    
    const url = `/api/report/${type}/${currentReportId}`;
    
    // Create hidden iframe for download
    const iframe = document.createElement('iframe');
    iframe.style.display = 'none';
    iframe.src = url;
    document.body.appendChild(iframe);
    
    // Remove iframe after download starts
    setTimeout(() => {
        document.body.removeChild(iframe);
        hideLoading();
        showNotification(`${type.toUpperCase()} report download started`, 'success');
    }, 1000);
    
    // Also try direct download as backup
    setTimeout(() => {
        const link = document.createElement('a');
        link.href = url;
        link.download = `email-security-report-${currentReportId}.${type === 'pdf' ? 'pdf' : 'docx'}`;
        link.click();
    }, 500);
}

function clearEmailForm() {
    document.getElementById('senderEmail').value = '';
    document.getElementById('emailSubject').value = '';
    document.getElementById('emailRecipients').value = '';
    emailBody.value = '';
    updateCharCount();
    resultsSection.style.display = 'none';
    historySection.style.display = 'none';
}

async function loadStats() {
    try {
        const response = await fetch('/api/stats');
        const data = await response.json();
        
        if (data.success) {
            const stats = data.stats;
            
            totalScans.textContent = stats.totalScans;
            maliciousCount.textContent = stats.malicious;
            suspiciousCount.textContent = stats.suspicious;
            cleanCount.textContent = stats.clean;
        }
    } catch (error) {
        console.error('Failed to load stats:', error);
    }
}

async function loadHistory() {
    try {
        const response = await fetch('/api/reports');
        const data = await response.json();
        
        if (data.success) {
            const reports = data.reports;
            const tbody = document.getElementById('historyTableBody');
            
            if (reports.length === 0) {
                tbody.innerHTML = `
                    <tr>
                        <td colspan="6" style="text-align: center; padding: 50px;">
                            <i class="fas fa-history" style="font-size: 3.5rem; color: #ddd; margin-bottom: 20px; display: block;"></i>
                            <p style="color: #999; font-size: 1.1em;">No scan history found</p>
                            <p style="color: #ccc; font-size: 0.9em; margin-top: 10px;">Start by scanning your first email</p>
                        </td>
                    </tr>
                `;
                return;
            }
            
            tbody.innerHTML = reports.map(report => {
                const threatLevel = report.contentAnalysis.overallThreat;
                const threatClass = `threat-badge ${threatLevel}`;
                const subject = report.emailInfo.subject || 'No Subject';
                const sender = report.emailInfo.sender || 'Unknown';
                
                return `
                    <tr>
                        <td title="${subject}">
                            <div style="display: flex; align-items: center; gap: 10px;">
                                <i class="fas fa-envelope" style="color: var(--primary);"></i>
                                <div>
                                    <div style="font-weight: 500; color: #333;">${subject.length > 25 ? subject.substring(0, 25) + '...' : subject}</div>
                                    <div style="font-size: 0.85em; color: #999;">${subject.length > 25 ? subject.substring(0, 25) + '...' : subject}</div>
                                </div>
                            </div>
                        </td>
                        <td title="${sender}">
                            <div style="color: #666; font-size: 0.9em;">${sender.length > 20 ? sender.substring(0, 20) + '...' : sender}</div>
                        </td>
                        <td>
                            <div style="color: #666; font-size: 0.9em;">${new Date(report.emailInfo.scanTime).toLocaleDateString()}</div>
                            <div style="color: #999; font-size: 0.85em;">${new Date(report.emailInfo.scanTime).toLocaleTimeString([], {hour: '2-digit', minute:'2-digit'})}</div>
                        </td>
                        <td><span class="${threatClass}">${threatLevel.toUpperCase()}</span></td>
                        <td>
                            <div style="font-weight: 700; font-size: 1.1em; color: ${threatLevel === 'malicious' ? '#f72585' : threatLevel === 'suspicious' ? '#f8961e' : '#4cc9f0'};">${report.contentAnalysis.threatScore}</div>
                            <div style="font-size: 0.85em; color: #999;">/100</div>
                        </td>
                        <td>
                            <div style="display: flex; gap: 8px;">
                                <button class="btn btn-secondary" style="padding: 8px 15px; font-size: 0.85em;" onclick="viewHistoryReport('${report.id}')" title="View Report">
                                    <i class="fas fa-eye"></i>
                                </button>
                                <button class="btn btn-primary" style="padding: 8px 15px; font-size: 0.85em;" onclick="downloadHistoryReport('${report.id}', 'pdf')" title="Download PDF">
                                    <i class="fas fa-file-pdf"></i>
                                </button>
                                <button class="btn btn-success" style="padding: 8px 15px; font-size: 0.85em;" onclick="downloadHistoryReport('${report.id}', 'word')" title="Download Word">
                                    <i class="fas fa-file-word"></i>
                                </button>
                            </div>
                        </td>
                    </tr>
                `;
            }).join('');
        }
    } catch (error) {
        console.error('Failed to load history:', error);
        showNotification('Failed to load scan history', 'error');
    }
}

async function viewHistoryReport(reportId) {
    try {
        showLoading('Loading report...');
        const response = await fetch(`/api/report/${reportId}`);
        const data = await response.json();
        
        if (data.success) {
            currentReport = data.report;
            currentReportId = reportId;
            displayResults(data.report);
            hideHistory();
            showNotification('Report loaded successfully', 'success');
        } else {
            showNotification('Failed to load report', 'error');
        }
    } catch (error) {
        showNotification('Failed to load report: ' + error.message, 'error');
    } finally {
        hideLoading();
    }
}

function downloadHistoryReport(reportId, type) {
    // Show loading for download
    showLoading(`Preparing ${type.toUpperCase()} report download...`);
    
    const url = `/api/report/${type}/${reportId}`;
    
    // Create hidden iframe for download
    const iframe = document.createElement('iframe');
    iframe.style.display = 'none';
    iframe.src = url;
    document.body.appendChild(iframe);
    
    // Remove iframe after download starts
    setTimeout(() => {
        document.body.removeChild(iframe);
        hideLoading();
        showNotification(`${type.toUpperCase()} report download started`, 'success');
    }, 1000);
    
    // Also try direct download as backup
    setTimeout(() => {
        const link = document.createElement('a');
        link.href = url;
        link.download = `email-security-report-${reportId}.${type === 'pdf' ? 'pdf' : 'docx'}`;
        link.click();
    }, 500);
}

function showHistory() {
    historySection.style.display = 'block';
    resultsSection.style.display = 'none';
    historySection.scrollIntoView({ behavior: 'smooth' });
    loadHistory();
}

function hideHistory() {
    historySection.style.display = 'none';
}

function showLoading(message = 'Processing...') {
    scanningDetails.textContent = message;
    loadingOverlay.classList.add('show');
}

function hideLoading() {
    loadingOverlay.classList.remove('show');
}

function showNotification(message, type = 'info') {
    // Remove existing notifications
    document.querySelectorAll('.notification').forEach(n => n.remove());
    
    // Create notification element
    const notification = document.createElement('div');
    notification.className = `notification ${type}`;
    notification.innerHTML = `
        <i class="fas fa-${type === 'success' ? 'check-circle' : 
                          type === 'error' ? 'times-circle' : 
                          type === 'warning' ? 'exclamation-triangle' : 'info-circle'}"></i>
        <span>${message}</span>
        <button class="notification-close" onclick="this.parentElement.remove()">
            <i class="fas fa-times"></i>
        </button>
    `;
    
    // Add to container
    document.body.appendChild(notification);
    
    // Auto-remove after 5 seconds
    setTimeout(() => {
        if (notification.parentElement) {
            notification.style.opacity = '0';
            notification.style.transform = 'translateX(100%)';
            setTimeout(() => notification.remove(), 300);
        }
    }, 5000);
}

// Add CSS for notifications with close button
const style = document.createElement('style');
style.textContent = `
    .notification {
        position: fixed;
        top: 20px;
        right: 20px;
        padding: 15px 20px;
        border-radius: 10px;
        color: white;
        display: flex;
        align-items: center;
        gap: 12px;
        z-index: 3000;
        animation: slideIn 0.3s ease;
        max-width: 400px;
        box-shadow: 0 10px 30px rgba(0, 0, 0, 0.2);
        backdrop-filter: blur(10px);
        border: 1px solid rgba(255, 255, 255, 0.2);
        transition: all 0.3s ease;
    }
    
    .notification.success {
        background: linear-gradient(135deg, rgba(76, 201, 240, 0.9), rgba(42, 157, 143, 0.9));
    }
    
    .notification.error {
        background: linear-gradient(135deg, rgba(247, 37, 133, 0.9), rgba(217, 4, 41, 0.9));
    }
    
    .notification.warning {
        background: linear-gradient(135deg, rgba(248, 150, 30, 0.9), rgba(231, 111, 81, 0.9));
    }
    
    .notification.info {
        background: linear-gradient(135deg, rgba(67, 97, 238, 0.9), rgba(58, 86, 212, 0.9));
    }
    
    @keyframes slideIn {
        from { transform: translateX(100%); opacity: 0; }
        to { transform: translateX(0); opacity: 1; }
    }
    
    .notification i:first-child {
        font-size: 1.2em;
    }
    
    .notification span {
        flex: 1;
    }
    
    .notification-close {
        background: none;
        border: none;
        color: rgba(255, 255, 255, 0.7);
        cursor: pointer;
        padding: 0;
        font-size: 0.9em;
        transition: color 0.2s;
        display: flex;
        align-items: center;
        justify-content: center;
        width: 24px;
        height: 24px;
        border-radius: 50%;
    }
    
    .notification-close:hover {
        color: white;
        background: rgba(255, 255, 255, 0.1);
    }
`;
document.head.appendChild(style);

// Add error handling for failed downloads
window.addEventListener('error', function(e) {
    if (e.target.tagName === 'IFRAME') {
        console.error('Download failed:', e);
        showNotification('Download failed. Please try again.', 'error');
    }
});