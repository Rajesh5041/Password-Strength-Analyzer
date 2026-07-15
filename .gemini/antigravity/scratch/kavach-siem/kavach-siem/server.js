const express = require('express');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = 5001;

app.use(express.json());

// Serve primary template and static files
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'templates', 'index.html'));
});
app.use('/static', express.static(path.join(__dirname, 'static')));

// Path to log file
const LOG_DATA_PATH = path.join(__dirname, 'mock_logs.json');

// Helper to read current log file
function readLogs() {
    try {
        if (!fs.existsSync(LOG_DATA_PATH)) {
            return [];
        }
        const data = fs.readFileSync(LOG_DATA_PATH, 'utf-8');
        return JSON.parse(data);
    } catch (e) {
        return [];
    }
}

// Helper to write log file
function writeLogs(logs) {
    try {
        fs.writeFileSync(LOG_DATA_PATH, JSON.stringify(logs, null, 2), 'utf-8');
    } catch (e) {}
}

// Rules-based correlation engine (Drishti Rules Engine)
function runLogCorrelation(logs) {
    const incidents = [];
    const sshFailures = {}; // Map of IP -> list of timestamps

    // Sort logs by timestamp to run stateful rules properly
    const sortedLogs = [...logs].sort((a, b) => new Date(a.timestamp) - new Date(b.timestamp));

    sortedLogs.forEach((log) => {
        const msg = log.message;
        const msgDecoded = decodeURIComponent(msg);
        const ip = log.source_ip;
        const time = new Date(log.timestamp);

        // 1. Stateful SSH Brute Force correlation detector (Drishti-1)
        if (log.log_type === 'SSH') {
            if (msg.includes('Failed password')) {
                if (!sshFailures[ip]) {
                    sshFailures[ip] = [];
                }
                sshFailures[ip].push(time);

                // Filter occurrences within the 15-second window
                const recentFailures = sshFailures[ip].filter(t => (time - t) <= 15000);
                sshFailures[ip] = recentFailures;

                if (recentFailures.length >= 5) {
                    // Check if we already registered an active brute force incident for this IP recently
                    const alreadyFlagged = incidents.some(inc => 
                        inc.type === 'Brute Force SSH Attack' && 
                        inc.source_ip === ip && 
                        (time - new Date(inc.timestamp)) <= 30000
                    );

                    if (!alreadyFlagged) {
                        incidents.push({
                            id: `INC-${Math.floor(1000 + Math.random() * 9000)}`,
                            rule_id: "DRISHTI-1",
                            timestamp: log.timestamp,
                            server: log.server,
                            source_ip: ip,
                            user: log.user,
                            type: 'Brute Force SSH Attack',
                            severity: 'Critical',
                            evidence: `Detected ${recentFailures.length} failed login attempts from ${ip} within 15 seconds.`,
                            description: "Attackers are attempting to guess account passwords using automated login scripts targeting open SSH ports.",
                            mitigation: generateMitigation(ip)
                        });
                    }
                }
            } else if (msg.includes('Accepted password')) {
                // Clear failure states on successful authentication
                sshFailures[ip] = [];
            }
        }

        // 2. SQL Injection Attempt (Drishti-2)
        const sqliRegex = /(union\s+select|select\s+.*\s+from|insert\s+into|update\s+.*\s+set|delete\s+from|--|' OR '1'='1|"\s+or\s+"1"="1)/i;
        if (sqliRegex.test(msgDecoded)) {
            incidents.push({
                id: `INC-${Math.floor(1000 + Math.random() * 9000)}`,
                rule_id: "DRISHTI-2",
                timestamp: log.timestamp,
                server: log.server,
                source_ip: ip,
                user: log.user,
                type: 'SQL Injection Attempt',
                severity: 'Critical',
                evidence: `Matching pattern in query: "${msg.substring(0, 100)}"`,
                description: "SQL statements are being injected into HTTP requests to extract unauthorized database records or bypass controls.",
                mitigation: generateMitigation(ip)
            });
        }

        // 3. Cross-Site Scripting (XSS) Injection (Drishti-3)
        const xssRegex = /(<script|script>|javascript:|onerror=|onload=|alert\(|confirm\()|%3Cscript/i;
        if (xssRegex.test(msgDecoded)) {
            incidents.push({
                id: `INC-${Math.floor(1000 + Math.random() * 9000)}`,
                rule_id: "DRISHTI-3",
                timestamp: log.timestamp,
                server: log.server,
                source_ip: ip,
                user: log.user,
                type: 'Cross-Site Scripting (XSS) Attack',
                severity: 'High',
                evidence: `Script markup detected: "${msg.substring(0, 100)}"`,
                description: "Executable scripts are injected into web request parameters, targeting downstream clients executing the inputs.",
                mitigation: generateMitigation(ip)
            });
        }

        // 4. Reconnaissance & Path Traversal (Drishti-4)
        const traversalRegex = /(\.\.\/|\.\.\\|etc\/passwd|wp-login|wp-admin|nikto|nmap|sqlmap)/i;
        if (traversalRegex.test(msgDecoded)) {
            const isTraversal = /(\.\.\/|\.\.\\|etc\/passwd)/i.test(msgDecoded);
            incidents.push({
                id: `INC-${Math.floor(1000 + Math.random() * 9000)}`,
                rule_id: "DRISHTI-4",
                timestamp: log.timestamp,
                server: log.server,
                source_ip: ip,
                user: log.user,
                type: isTraversal ? 'Directory Traversal Probe' : 'Reconnaissance Scan / Security Probe',
                severity: isTraversal ? 'High' : 'Medium',
                evidence: `Scanner fingerprint or directory path pattern: "${msg.substring(0, 100)}"`,
                description: isTraversal 
                    ? "Directory traversal parameters were detected, attempting to browse system configuration files outside web root." 
                    : "Automated vulnerability scanners or administrative resource URLs were queried to map software vulnerabilities.",
                mitigation: generateMitigation(ip)
            });
        }
    });

    return incidents.reverse(); // Newest incidents first
}

// Astra Mitigation Rule Generator
function generateMitigation(ip) {
    return {
        ufw: `sudo ufw deny from ${ip}`,
        iptables: `sudo iptables -A INPUT -s ${ip} -j DROP`,
        netsh: `netsh advfirewall firewall add rule name="Kavach Block ${ip}" dir=in action=block remoteip=${ip}`
    };
}

// --- API ENDPOINTS ---

// Fetch raw logs
app.get('/api/logs', (req, res) => {
    res.json(readLogs());
});

// Fetch processed SIEM incidents
app.get('/api/incidents', (req, res) => {
    const logs = readLogs();
    const incidents = runLogCorrelation(logs);
    
    // Count stats
    const stats = {
        Critical: 0,
        High: 0,
        Medium: 0,
        Low: 0,
        Total: incidents.length
    };
    
    incidents.forEach(inc => {
        stats[inc.severity]++;
    });

    res.json({
        incidents: incidents,
        stats: stats
    });
});

// Ingest new logs interactively
app.post('/api/logs/ingest', (req, res) => {
    const { server, source_ip, user, log_type, message } = req.body;
    
    if (!server || !source_ip || !log_type || !message) {
        return res.status(400).json({ error: "Missing required fields (server, source_ip, log_type, message)." });
    }
    
    const logs = readLogs();
    
    // Create new log payload with current timestamp
    const newLog = {
        timestamp: new Date().toISOString(),
        server: server.trim(),
        source_ip: source_ip.trim(),
        user: (user || 'unknown').trim(),
        log_type: log_type.trim(),
        message: message.trim()
    };
    
    logs.push(newLog);
    writeLogs(logs);
    
    // Run correlation on updated dataset
    const incidents = runLogCorrelation(logs);
    
    // Check if this newly added log triggered a new incident immediately
    const triggeredIncident = incidents.find(inc => 
        inc.source_ip === newLog.source_ip && 
        inc.type !== 'Brute Force SSH Attack' // Brute force takes multiple log steps
    );

    res.status(201).json({
        message: "Log parsed and correlated successfully.",
        log: newLog,
        alert_triggered: !!triggeredIncident,
        incident: triggeredIncident || null
    });
});

// Reset log files back to seed log defaults
app.post('/api/logs/reset', (req, res) => {
    try {
        const seedPath = path.join(__dirname, 'mock_logs.json');
        // If file gets modified, we keep a default list here to rebuild
        const seedLogs = [
            { "timestamp": new Date(Date.now() - 3600000).toISOString(), "server": "mumbai-auth-prod", "source_ip": "103.45.12.90", "user": "aarav.sharma", "log_type": "SSH", "message": "Failed password for aarav.sharma from 103.45.12.90 port 49282 ssh2" },
            { "timestamp": new Date(Date.now() - 3500000).toISOString(), "server": "mumbai-auth-prod", "source_ip": "103.45.12.90", "user": "aarav.sharma", "log_type": "SSH", "message": "Accepted password for aarav.sharma from 103.45.12.90 port 49282 ssh2" },
            { "timestamp": new Date(Date.now() - 3400000).toISOString(), "server": "bengaluru-gateway-nginx", "source_ip": "115.110.45.21", "user": "guest", "log_type": "HTTP_ACCESS", "message": "GET /static/assets/logo.png HTTP/1.1 200 4502 Mozilla/5.0" },
            
            { "timestamp": new Date(Date.now() - 3000000).toISOString(), "server": "mumbai-auth-prod", "source_ip": "198.51.100.42", "user": "root", "log_type": "SSH", "message": "Failed password for root from 198.51.100.42 port 58921 ssh2" },
            { "timestamp": new Date(Date.now() - 2990000).toISOString(), "server": "mumbai-auth-prod", "source_ip": "198.51.100.42", "user": "admin", "log_type": "SSH", "message": "Failed password for admin from 198.51.100.42 port 58924 ssh2" },
            { "timestamp": new Date(Date.now() - 2980000).toISOString(), "server": "mumbai-auth-prod", "source_ip": "198.51.100.42", "user": "ubuntu", "log_type": "SSH", "message": "Failed password for ubuntu from 198.51.100.42 port 58926 ssh2" },
            { "timestamp": new Date(Date.now() - 2970000).toISOString(), "server": "mumbai-auth-prod", "source_ip": "198.51.100.42", "user": "support", "log_type": "SSH", "message": "Failed password for support from 198.51.100.42 port 58928 ssh2" },
            { "timestamp": new Date(Date.now() - 2960000).toISOString(), "server": "mumbai-auth-prod", "source_ip": "198.51.100.42", "user": "postgres", "log_type": "SSH", "message": "Failed password for postgres from 198.51.100.42 port 58930 ssh2" },
            
            { "timestamp": new Date(Date.now() - 2500000).toISOString(), "server": "delhi-edge-api", "source_ip": "203.0.113.111", "user": "priya.nair", "log_type": "HTTP_ACCESS", "message": "GET /api/v1/customer/profile?id=1025 HTTP/1.1 200 892 Mozilla/5.0" },
            { "timestamp": new Date(Date.now() - 2490000).toISOString(), "server": "delhi-edge-api", "source_ip": "203.0.113.111", "user": "priya.nair", "log_type": "HTTP_ACCESS", "message": "GET /api/v1/customer/profile?id=1025%20UNION%20SELECT%20NULL,username,password%20FROM%20users-- HTTP/1.1 500 244 Mozilla/5.0" },
            
            { "timestamp": new Date(Date.now() - 2000000).toISOString(), "server": "bengaluru-gateway-nginx", "source_ip": "198.51.100.77", "user": "unknown", "log_type": "HTTP_ACCESS", "message": "GET /wp-login.php HTTP/1.1 404 125 nikto-scanner" },
            
            { "timestamp": new Date(Date.now() - 1500000).toISOString(), "server": "delhi-edge-api", "source_ip": "203.0.113.150", "user": "unknown", "log_type": "HTTP_ACCESS", "message": "POST /api/v1/feedback HTTP/1.1 400 98 <script>alert(document.domain)</script>" },
            { "timestamp": new Date(Date.now() - 1000000).toISOString(), "server": "bengaluru-gateway-nginx", "source_ip": "198.51.100.89", "user": "unknown", "log_type": "HTTP_ACCESS", "message": "GET /../../../../etc/passwd HTTP/1.1 400 125 curl/7.68" }
        ];
        writeLogs(seedLogs);
        res.json({ message: "SIEM log base reset successful." });
    } catch(e) {
        res.status(500).json({ error: e.message });
    }
});

app.listen(PORT, () => {
    console.log(`Kavach SIEM Server running at http://localhost:${PORT}`);
    try {
        const start = (process.platform == 'darwin'? 'open': process.platform == 'win32'? 'start': 'xdg-open');
        require('child_process').exec(start + ' http://localhost:' + PORT);
    } catch(e) {}
});
