const express = require('express');
const multer = require('multer');
const axios = require('axios');
const fs = require('fs-extra');
const path = require('path');
const cors = require('cors');
const PDFDocument = require('pdfkit');
const { Document, Packer, Paragraph, TextRun, HeadingLevel } = require('docx');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3001;

// Middleware
app.use(cors());
app.use(express.json());
app.use(express.static('public'));

// Create directories
fs.ensureDirSync('reports');
fs.ensureDirSync('uploads');
fs.ensureDirSync('temp');

// VirusTotal API configuration
const VIRUSTOTAL_API_KEY = process.env.VIRUSTOTAL_API_KEY;
const VIRUSTOTAL_API_URL = 'https://www.virustotal.com/api/v3';

// Configure Multer for file uploads
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, 'uploads/');
  },
  filename: (req, file, cb) => {
    const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1E9);
    cb(null, uniqueSuffix + '-' + file.originalname);
  }
});

const upload = multer({
  storage: storage,
  limits: {
    fileSize: parseInt(process.env.MAX_FILE_SIZE) || 25000000
  }
});

// Helper function to sleep
const sleep = (ms) => new Promise(resolve => setTimeout(resolve, ms));

// VirusTotal API Functions
async function scanURL(url) {
  try {
    const response = await axios.post(
      `${VIRUSTOTAL_API_URL}/urls`,
      `url=${encodeURIComponent(url)}`,
      {
        headers: {
          'x-apikey': VIRUSTOTAL_API_KEY,
          'Content-Type': 'application/x-www-form-urlencoded'
        }
      }
    );

    const analysisId = response.data.data.id;
    
    // Wait for analysis
    await sleep(3000);
    
    const analysisResponse = await axios.get(
      `${VIRUSTOTAL_API_URL}/analyses/${analysisId}`,
      {
        headers: {
          'x-apikey': VIRUSTOTAL_API_KEY
        }
      }
    );

    return analysisResponse.data.data.attributes.stats;
  } catch (error) {
    console.error('URL scan error:', error.message);
    return {
      malicious: 0,
      suspicious: 0,
      harmless: 0,
      undetected: 0
    };
  }
}

async function scanDomain(domain) {
  try {
    const response = await axios.get(
      `${VIRUSTOTAL_API_URL}/domains/${domain}`,
      {
        headers: {
          'x-apikey': VIRUSTOTAL_API_KEY
        }
      }
    );

    const data = response.data.data.attributes;
    return {
      reputation: data.reputation || 0,
      categories: data.categories || [],
      lastAnalysisStats: data.last_analysis_stats || {},
      tags: data.tags || []
    };
  } catch (error) {
    console.error('Domain scan error:', error.message);
    return {
      reputation: 0,
      categories: [],
      lastAnalysisStats: {},
      tags: []
    };
  }
}

// Email Analysis Functions
function extractURLs(text) {
  const urlRegex = /(https?:\/\/[^\s]+)/g;
  return text.match(urlRegex) || [];
}

function extractDomains(text) {
  const domainRegex = /([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}/g;
  const domains = text.match(domainRegex) || [];
  return [...new Set(domains)]; // Remove duplicates
}

function extractIPs(text) {
  const ipRegex = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
  return text.match(ipRegex) || [];
}

// Routes

// Health Check
app.get('/api/health', (req, res) => {
  res.json({
    status: 'healthy',
    apiKeyConfigured: !!VIRUSTOTAL_API_KEY,
    timestamp: new Date().toISOString()
  });
});

// Scan Email Content
app.post('/api/scan/email', async (req, res) => {
  try {
    const { subject, body, sender, recipients, attachments = [] } = req.body;
    
    if (!body) {
      return res.status(400).json({ error: 'Email body required' });
    }

    const scanResults = {
      id: Date.now(),
      emailInfo: {
        subject: subject || 'No Subject',
        sender: sender || 'Unknown',
        recipients: recipients || [],
        scanTime: new Date().toISOString()
      },
      contentAnalysis: {},
      urlAnalysis: [],
      domainAnalysis: [],
      ipAnalysis: [],
      attachmentAnalysis: []
    };

    // Extract and scan URLs
    const allText = `${subject || ''} ${body}`;
    const urls = extractURLs(allText);
    
    // Limit to 3 URLs for performance
    const urlsToScan = urls.slice(0, 3);
    for (const url of urlsToScan) {
      const result = await scanURL(url);
      if (result) {
        scanResults.urlAnalysis.push({
          url,
          stats: result,
          threatLevel: result.malicious > 0 ? 'malicious' : 
                     result.suspicious > 0 ? 'suspicious' : 'clean'
        });
      }
    }

    // Extract and scan domains
    const domains = extractDomains(allText);
    const domainsToScan = domains.slice(0, 3);
    for (const domain of domainsToScan) {
      const result = await scanDomain(domain);
      if (result) {
        scanResults.domainAnalysis.push({
          domain,
          ...result,
          threatLevel: result.reputation < 0 ? 'suspicious' : 'clean'
        });
      }
    }

    // Analyze content for suspicious patterns
    const suspiciousPatterns = [
      { pattern: /urgent/i, description: 'Urgent language', score: 2 },
      { pattern: /password.*reset/i, description: 'Password reset request', score: 3 },
      { pattern: /verify.*account/i, description: 'Account verification request', score: 3 },
      { pattern: /click.*here/i, description: 'Call to action', score: 1 },
      { pattern: /\$\$\$/i, description: 'Money references', score: 2 },
      { pattern: /bitcoin|btc|crypto/i, description: 'Cryptocurrency mention', score: 2 },
      { pattern: /wire.*transfer/i, description: 'Wire transfer mention', score: 3 },
      { pattern: /dear.*customer/i, description: 'Generic greeting', score: 1 },
      { pattern: /suspended|locked/i, description: 'Account status threat', score: 2 },
      { pattern: /login.*required/i, description: 'Login required', score: 2 },
      { pattern: /confirm.*details/i, description: 'Details confirmation', score: 2 },
      { pattern: /security.*alert/i, description: 'Security alert', score: 2 },
      { pattern: /account.*compromised/i, description: 'Account compromised warning', score: 3 },
      { pattern: /win.*prize/i, description: 'Prize winning claim', score: 2 },
      { pattern: /limited.*time/i, description: 'Limited time offer', score: 2 }
    ];

    const foundPatterns = suspiciousPatterns
      .filter(p => p.pattern.test(allText))
      .map(p => ({
        description: p.description,
        score: p.score
      }));

    scanResults.contentAnalysis.suspiciousPatterns = foundPatterns;

    // Calculate overall threat score
    let threatScore = 0;
    
    // URL threats
    scanResults.urlAnalysis.forEach(url => {
      if (url.threatLevel === 'malicious') threatScore += 10;
      else if (url.threatLevel === 'suspicious') threatScore += 5;
    });
    
    // Domain threats
    scanResults.domainAnalysis.forEach(domain => {
      if (domain.threatLevel === 'suspicious') threatScore += 3;
    });
    
    // Content pattern threats
    threatScore += foundPatterns.reduce((sum, p) => sum + p.score, 0);
    
    // Normalize score to 0-100
    threatScore = Math.min(Math.max(threatScore, 0), 100);
    
    // Determine overall threat level
    let overallThreat = 'clean';
    if (threatScore >= 20) overallThreat = 'malicious';
    else if (threatScore >= 10) overallThreat = 'suspicious';
    
    scanResults.contentAnalysis.overallThreat = overallThreat;
    scanResults.contentAnalysis.threatScore = threatScore;

    // Generate recommendations
    scanResults.recommendations = generateRecommendations(overallThreat, threatScore);

    // Save report
    const reportPath = path.join('reports', `email-report-${scanResults.id}.json`);
    await fs.writeJson(reportPath, scanResults, { spaces: 2 });

    res.json({
      success: true,
      reportId: scanResults.id,
      report: scanResults,
      pdfUrl: `/api/report/pdf/${scanResults.id}`,
      wordUrl: `/api/report/word/${scanResults.id}`
    });

  } catch (error) {
    console.error('Email scan error:', error);
    res.status(500).json({ 
      error: 'Failed to scan email',
      message: error.message 
    });
  }
});

function generateRecommendations(threatLevel, score) {
  const recommendations = {
    malicious: [
      '🚫 DO NOT OPEN this email. Mark it as spam immediately.',
      '🚫 Do not click any links in this email.',
      '🚫 Do not reply or provide any personal information.',
      '🚫 Delete this email from your inbox.',
      '⚠️ Run a full antivirus scan on your system.',
      '🔒 Consider changing passwords if you interacted with this email.',
      '📧 Report this email as phishing to your email provider.',
      '🛡️ Enable two-factor authentication on your accounts.',
      '🔍 Check your account statements for suspicious activity.',
      '📱 Be cautious of similar emails in the future.'
    ],
    suspicious: [
      '⚠️ Exercise extreme caution with this email.',
      '⚠️ Verify the sender\'s identity before taking any action.',
      '⚠️ Check URLs by hovering over them before clicking.',
      '⚠️ Do not download any attachments.',
      '⚠️ Consider moving this email to junk folder.',
      '✅ Contact the supposed sender through a different channel to verify.',
      '📋 Review email headers for suspicious information.',
      '🔗 Check if the links actually go to legitimate websites.',
      '📧 Look for spelling and grammar errors in the email.',
      '🕵️ Research the sender if you don\'t recognize them.'
    ],
    clean: [
      '✅ This email appears to be safe.',
      '✅ Continue to practice good email security habits.',
      '✅ Keep your antivirus software updated.',
      '✅ Be cautious of unexpected attachments even from known senders.',
      '✅ Use two-factor authentication for important accounts.',
      '🔍 Regularly review and clean your email inbox.',
      '📚 Stay informed about common phishing techniques.',
      '🔗 Always verify links before clicking.',
      '📧 Use email filters to automatically sort messages.',
      '🛡️ Regularly update your passwords and security settings.'
    ]
  };

  return {
    level: threatLevel,
    score: score,
    actions: recommendations[threatLevel] || recommendations.clean,
    summary: threatLevel === 'malicious' ? 
      'This email shows strong indicators of being malicious. Immediate action is required.' :
      threatLevel === 'suspicious' ?
      'This email contains suspicious elements. Proceed with caution.' :
      'No significant threats detected. This email appears to be legitimate.'
  };
}

// Get report by ID
app.get('/api/report/:id', async (req, res) => {
  try {
    const reportId = req.params.id;
    const reportPath = path.join('reports', `email-report-${reportId}.json`);
    
    if (!(await fs.pathExists(reportPath))) {
      return res.status(404).json({ error: 'Report not found' });
    }

    const report = await fs.readJson(reportPath);
    res.json({ success: true, report });
  } catch (error) {
    console.error('Report fetch error:', error);
    res.status(500).json({ error: 'Failed to load report' });
  }
});

// Generate and Download PDF Report
app.get('/api/report/pdf/:id', async (req, res) => {
  try {
    const reportId = req.params.id;
    const reportPath = path.join('reports', `email-report-${reportId}.json`);
    
    if (!(await fs.pathExists(reportPath))) {
      return res.status(404).json({ error: 'Report not found' });
    }

    const report = await fs.readJson(reportPath);
    
    // Create PDF document
    const doc = new PDFDocument({
      margin: 50,
      size: 'A4',
      info: {
        Title: `Email Security Report - ${report.emailInfo.subject}`,
        Author: 'Email Security Scanner',
        Subject: 'Email Security Analysis Report',
        Keywords: 'email, security, scan, phishing, malware',
        CreationDate: new Date()
      }
    });

    // Set response headers for PDF download
    const filename = `email-security-report-${reportId}.pdf`;
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);

    // Pipe PDF to response
    doc.pipe(res);

    // Add content to PDF
    addPDFContent(doc, report);

    // Finalize PDF
    doc.end();

  } catch (error) {
    console.error('PDF generation error:', error);
    if (!res.headersSent) {
      res.status(500).json({ error: 'Failed to generate PDF report' });
    }
  }
});

function addPDFContent(doc, report) {
  const threatLevel = report.contentAnalysis.overallThreat;
  const threatColor = threatLevel === 'malicious' ? '#f72585' :
                     threatLevel === 'suspicious' ? '#f8961e' : '#4cc9f0';
  
  // Title
  doc.fontSize(24)
     .font('Helvetica-Bold')
     .fillColor('#4361ee')
     .text('EMAIL SECURITY ANALYSIS REPORT', { align: 'center' })
     .moveDown(0.5);
  
  doc.fontSize(12)
     .font('Helvetica')
     .fillColor('#666666')
     .text(`Report ID: ${report.id}`, { align: 'right' })
     .text(`Generated: ${new Date().toLocaleString()}`, { align: 'right' })
     .moveDown(2);
  
  // Threat Summary
  doc.fontSize(18)
     .font('Helvetica-Bold')
     .fillColor('#16213e')
     .text('1. THREAT SUMMARY', { underline: true })
     .moveDown(1);
  
  doc.fontSize(16)
     .font('Helvetica-Bold')
     .fillColor(threatColor)
     .text(`Overall Threat Level: ${threatLevel.toUpperCase()}`, { indent: 20 })
     .moveDown(0.5);
  
  doc.fontSize(14)
     .font('Helvetica')
     .fillColor('#000000')
     .text(`Threat Score: ${report.contentAnalysis.threatScore}/100`, { indent: 20 })
     .moveDown(2);
  
  // Email Information
  doc.fontSize(18)
     .font('Helvetica-Bold')
     .fillColor('#16213e')
     .text('2. EMAIL INFORMATION', { underline: true })
     .moveDown(1);
  
  doc.fontSize(12)
     .font('Helvetica')
     .fillColor('#000000')
     .text(`Subject: ${report.emailInfo.subject}`, { indent: 20 })
     .moveDown(0.5)
     .text(`Sender: ${report.emailInfo.sender}`, { indent: 20 })
     .moveDown(0.5)
     .text(`Recipients: ${Array.isArray(report.emailInfo.recipients) ? 
       report.emailInfo.recipients.join(', ') : report.emailInfo.recipients || 'Not specified'}`, { indent: 20 })
     .moveDown(0.5)
     .text(`Scan Time: ${new Date(report.emailInfo.scanTime).toLocaleString()}`, { indent: 20 })
     .moveDown(2);
  
  // URL Analysis
  if (report.urlAnalysis.length > 0) {
    doc.addPage();
    doc.fontSize(18)
       .font('Helvetica-Bold')
       .fillColor('#16213e')
       .text('3. URL ANALYSIS', { underline: true })
       .moveDown(1);
    
    report.urlAnalysis.forEach((urlAnalysis, index) => {
      doc.fontSize(12)
         .font('Helvetica-Bold')
         .fillColor('#000000')
         .text(`URL ${index + 1}: ${urlAnalysis.url}`, { indent: 20 })
         .moveDown(0.3);
      
      const statusColor = urlAnalysis.threatLevel === 'malicious' ? '#f72585' :
                         urlAnalysis.threatLevel === 'suspicious' ? '#f8961e' : '#4cc9f0';
      
      doc.fontSize(11)
         .font('Helvetica')
         .fillColor(statusColor)
         .text(`Status: ${urlAnalysis.threatLevel.toUpperCase()}`, { indent: 40 })
         .moveDown(0.3);
      
      const stats = urlAnalysis.stats;
      doc.fillColor('#000000')
         .text(`Malicious: ${stats.malicious || 0}`, { indent: 40, continued: true })
         .text(` | Suspicious: ${stats.suspicious || 0}`, { continued: true })
         .text(` | Clean: ${stats.harmless || 0}`)
         .moveDown(1);
    });
  }
  
  // Suspicious Patterns
  if (report.contentAnalysis.suspiciousPatterns.length > 0) {
    if (doc.y > 600) doc.addPage();
    doc.fontSize(18)
       .font('Helvetica-Bold')
       .fillColor('#16213e')
       .text('4. SUSPICIOUS PATTERNS DETECTED', { underline: true })
       .moveDown(1);
    
    doc.fontSize(12)
       .font('Helvetica')
       .fillColor('#000000');
    
    report.contentAnalysis.suspiciousPatterns.forEach(pattern => {
      doc.text(`• ${pattern.description}`, { indent: 20 })
         .moveDown(0.5);
    });
    doc.moveDown(1);
  }
  
  // Recommendations
  if (doc.y > 500) doc.addPage();
  doc.fontSize(18)
     .font('Helvetica-Bold')
     .fillColor('#16213e')
     .text('5. SECURITY RECOMMENDATIONS', { underline: true })
     .moveDown(1);
  
  doc.fontSize(14)
     .font('Helvetica-Bold')
     .fillColor(threatColor)
     .text(report.recommendations.summary)
     .moveDown(1);
  
  doc.fontSize(12)
     .font('Helvetica')
     .fillColor('#000000');
  
  report.recommendations.actions.forEach((action, index) => {
    doc.text(`${index + 1}. ${action}`, { indent: 20 })
       .moveDown(0.5);
  });
  
  // Footer on all pages
  const totalPages = doc.bufferedPageRange().count;
  for (let i = 0; i < totalPages; i++) {
    doc.switchToPage(i);
    
    doc.fontSize(8)
       .fillColor('#666666')
       .text(
         'Generated by Email Security Scanner • For security analysis purposes only',
         50,
         doc.page.height - 30,
         { align: 'center', width: doc.page.width - 100 }
       );
  }
}

// Generate and Download Word Report
app.get('/api/report/word/:id', async (req, res) => {
  try {
    const reportId = req.params.id;
    const reportPath = path.join('reports', `email-report-${reportId}.json`);
    
    if (!(await fs.pathExists(reportPath))) {
      return res.status(404).json({ error: 'Report not found' });
    }

    const report = await fs.readJson(reportPath);
    
    // Create Word document
    const doc = createWordDocument(report);
    
    // Generate the document
    const buffer = await Packer.toBuffer(doc);
    
    // Set response headers for Word download
    const filename = `email-security-report-${reportId}.docx`;
    res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document');
    res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
    
    res.send(buffer);

  } catch (error) {
    console.error('Word document generation error:', error);
    if (!res.headersSent) {
      res.status(500).json({ error: 'Failed to generate Word report' });
    }
  }
});

function createWordDocument(report) {
  const threatLevel = report.contentAnalysis.overallThreat;
  const threatColor = threatLevel === 'malicious' ? 'ff0000' :
                     threatLevel === 'suspicious' ? 'ff9900' : '00cc00';
  
  // Create document sections
  const sections = [];
  
  // Title section
  sections.push(
    new Paragraph({
      text: "EMAIL SECURITY ANALYSIS REPORT",
      heading: HeadingLevel.TITLE,
      alignment: "center",
      spacing: { after: 400 }
    })
  );
  
  // Report info
  sections.push(
    new Paragraph({
      children: [
        new TextRun({
          text: `Report ID: ${report.id}`,
          bold: true,
          size: 22
        })
      ],
      alignment: "right",
      spacing: { after: 200 }
    })
  );
  
  sections.push(
    new Paragraph({
      text: `Generated: ${new Date().toLocaleString()}`,
      alignment: "right",
      spacing: { after: 400 }
    })
  );
  
  // Threat Summary
  sections.push(
    new Paragraph({
      text: "1. THREAT SUMMARY",
      heading: HeadingLevel.HEADING_1,
      spacing: { after: 200 }
    })
  );
  
  sections.push(
    new Paragraph({
      children: [
        new TextRun({
          text: `Overall Threat Level: ${threatLevel.toUpperCase()}`,
          bold: true,
          color: threatColor,
          size: 24
        })
      ],
      spacing: { after: 100 }
    })
  );
  
  sections.push(
    new Paragraph({
      text: `Threat Score: ${report.contentAnalysis.threatScore}/100`,
      spacing: { after: 400 }
    })
  );
  
  // Email Information
  sections.push(
    new Paragraph({
      text: "2. EMAIL INFORMATION",
      heading: HeadingLevel.HEADING_1,
      spacing: { after: 200 }
    })
  );
  
  sections.push(
    new Paragraph({
      text: `Subject: ${report.emailInfo.subject}`,
      spacing: { after: 100 }
    })
  );
  
  sections.push(
    new Paragraph({
      text: `Sender: ${report.emailInfo.sender}`,
      spacing: { after: 100 }
    })
  );
  
  sections.push(
    new Paragraph({
      text: `Recipients: ${Array.isArray(report.emailInfo.recipients) ? 
        report.emailInfo.recipients.join(', ') : report.emailInfo.recipients || 'Not specified'}`,
      spacing: { after: 100 }
    })
  );
  
  sections.push(
    new Paragraph({
      text: `Scan Time: ${new Date(report.emailInfo.scanTime).toLocaleString()}`,
      spacing: { after: 400 }
    })
  );
  
  // URL Analysis
  if (report.urlAnalysis.length > 0) {
    sections.push(
      new Paragraph({
        text: "3. URL ANALYSIS",
        heading: HeadingLevel.HEADING_1,
        spacing: { after: 200 }
      })
    );
    
    report.urlAnalysis.forEach((url, index) => {
      sections.push(
        new Paragraph({
          text: `URL ${index + 1}: ${url.url}`,
          spacing: { after: 100 }
        })
      );
      
      sections.push(
        new Paragraph({
          text: `Status: ${url.threatLevel.toUpperCase()}`,
          spacing: { after: 100 }
        })
      );
      
      sections.push(
        new Paragraph({
          text: `Malicious: ${url.stats.malicious || 0} | Suspicious: ${url.stats.suspicious || 0} | Clean: ${url.stats.harmless || 0}`,
          spacing: { after: 200 }
        })
      );
    });
  }
  
  // Suspicious Patterns
  if (report.contentAnalysis.suspiciousPatterns.length > 0) {
    sections.push(
      new Paragraph({
        text: "4. SUSPICIOUS PATTERNS DETECTED",
        heading: HeadingLevel.HEADING_1,
        spacing: { after: 200 }
      })
    );
    
    report.contentAnalysis.suspiciousPatterns.forEach(pattern => {
      sections.push(
        new Paragraph({
          text: `• ${pattern.description}`,
          bullet: { level: 0 },
          spacing: { after: 100 }
        })
      );
    });
    
    sections.push(
      new Paragraph({
        text: "",
        spacing: { after: 200 }
      })
    );
  }
  
  // Recommendations
  sections.push(
    new Paragraph({
      text: "5. SECURITY RECOMMENDATIONS",
      heading: HeadingLevel.HEADING_1,
      spacing: { after: 200 }
    })
  );
  
  sections.push(
    new Paragraph({
      text: report.recommendations.summary,
      spacing: { after: 200 }
    })
  );
  
  report.recommendations.actions.forEach((action, index) => {
    sections.push(
      new Paragraph({
        text: `${index + 1}. ${action}`,
        spacing: { after: 100 }
      })
    );
  });
  
  // Footer
  sections.push(
    new Paragraph({
      text: "\n\n",
      spacing: { after: 400 }
    })
  );
  
  sections.push(
    new Paragraph({
      text: "Generated by Email Security Scanner",
      alignment: "center",
      size: 20,
      color: "666666"
    })
  );
  
  sections.push(
    new Paragraph({
      text: "For security analysis purposes only",
      alignment: "center",
      size: 20,
      color: "666666"
    })
  );
  
  const doc = new Document({
    sections: [{
      properties: {},
      children: sections
    }]
  });

  return doc;
}

// Get all reports
app.get('/api/reports', async (req, res) => {
  try {
    const files = await fs.readdir('reports');
    const reports = [];
    
    for (const file of files) {
      if (file.endsWith('.json')) {
        try {
          const report = await fs.readJson(path.join('reports', file));
          const reportId = file.replace('email-report-', '').replace('.json', '');
          reports.push({
            id: reportId,
            ...report
          });
        } catch (error) {
          console.error(`Error reading report file ${file}:`, error);
        }
      }
    }
    
    // Sort by scan time (newest first)
    reports.sort((a, b) => new Date(b.emailInfo.scanTime) - new Date(a.emailInfo.scanTime));
    
    res.json({ success: true, reports });
  } catch (error) {
    console.error('Error loading reports:', error);
    res.status(500).json({ error: 'Failed to load reports' });
  }
});

// Delete a report
app.delete('/api/report/:id', async (req, res) => {
  try {
    const reportId = req.params.id;
    const reportPath = path.join('reports', `email-report-${reportId}.json`);
    
    if (await fs.pathExists(reportPath)) {
      await fs.remove(reportPath);
      res.json({ success: true, message: 'Report deleted successfully' });
    } else {
      res.status(404).json({ error: 'Report not found' });
    }
  } catch (error) {
    console.error('Error deleting report:', error);
    res.status(500).json({ error: 'Failed to delete report' });
  }
});

// Get statistics
app.get('/api/stats', async (req, res) => {
  try {
    const files = await fs.readdir('reports');
    const reports = [];
    
    for (const file of files) {
      if (file.endsWith('.json')) {
        try {
          const report = await fs.readJson(path.join('reports', file));
          reports.push(report);
        } catch (error) {
          console.error(`Error reading stats from ${file}:`, error);
        }
      }
    }
    
    const stats = {
      totalScans: reports.length,
      malicious: reports.filter(r => r.contentAnalysis.overallThreat === 'malicious').length,
      suspicious: reports.filter(r => r.contentAnalysis.overallThreat === 'suspicious').length,
      clean: reports.filter(r => r.contentAnalysis.overallThreat === 'clean').length,
      averageScore: reports.length > 0 ? 
        Math.round(reports.reduce((sum, r) => sum + r.contentAnalysis.threatScore, 0) / reports.length) : 0
    };
    
    res.json({ success: true, stats });
  } catch (error) {
    console.error('Error loading stats:', error);
    res.status(500).json({ error: 'Failed to load statistics' });
  }
});

// Test endpoint for download
app.get('/api/test/download', (req, res) => {
  res.json({
    success: true,
    message: 'Download endpoints are working',
    endpoints: {
      pdf: '/api/report/pdf/:id',
      word: '/api/report/word/:id',
      json: '/api/report/:id'
    }
  });
});

// Start server
app.listen(PORT, () => {
  console.log(`🚀 Email Security Scanner running on port ${PORT}`);
  console.log(`🌐 Open http://localhost:${PORT} in your browser`);
  console.log(`📄 Test download endpoint: http://localhost:${PORT}/api/test/download`);
  
  if (!VIRUSTOTAL_API_KEY) {
    console.warn('⚠️  WARNING: VirusTotal API key is not configured!');
    console.warn('   Get your API key from: https://www.virustotal.com/gui/my-apikey');
    console.warn('   Add it to the .env file as: VIRUSTOTAL_API_KEY=your_api_key_here');
  }
});