"""
Report Generator
Generates HTML and PDF reports from analysis results
"""
from typing import Dict, Optional
from pathlib import Path
from datetime import datetime
import json
import logging

logger = logging.getLogger(__name__)


class ReportGenerator:
    """Generates reports in various formats"""
    
    def __init__(self, output_dir: str = 'reports'):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True, parents=True)
    
    def generate_html_report(self, 
                            analysis_results: Dict, 
                            ai_summary: Optional[str] = None,
                            filename: Optional[str] = None) -> str:
        """Generate HTML report"""
        
        if not filename:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f'network_analysis_report_{timestamp}.html'
        
        report_path = self.output_dir / filename
        
        html_content = self._generate_html_content(analysis_results, ai_summary)
        
        with open(report_path, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        logger.info(f"HTML report generated: {report_path}")
        return str(report_path)
    
    def _generate_html_content(self, analysis_results: Dict, ai_summary: Optional[str]) -> str:
        """Generate HTML content"""
        
        html = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>WireSense AI - Network Analysis Report</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            color: #333;
            background: #f5f5f5;
        }
        
        .container {
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
        }
        
        header {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 30px;
            border-radius: 10px;
            margin-bottom: 30px;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
        }
        
        header h1 {
            font-size: 2.5em;
            margin-bottom: 10px;
        }
        
        .report-meta {
            font-size: 0.9em;
            opacity: 0.9;
        }
        
        .section {
            background: white;
            padding: 25px;
            margin-bottom: 20px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }
        
        .section h2 {
            color: #667eea;
            margin-bottom: 15px;
            padding-bottom: 10px;
            border-bottom: 2px solid #667eea;
        }
        
        .section h3 {
            color: #764ba2;
            margin-top: 20px;
            margin-bottom: 10px;
        }
        
        .summary-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin: 20px 0;
        }
        
        .stat-card {
            background: linear-gradient(135deg, #667eea15 0%, #764ba215 100%);
            padding: 20px;
            border-radius: 8px;
            text-align: center;
        }
        
        .stat-value {
            font-size: 2em;
            font-weight: bold;
            color: #667eea;
        }
        
        .stat-label {
            font-size: 0.9em;
            color: #666;
            margin-top: 5px;
        }
        
        .severity-critical {
            background: #fee;
            border-left: 4px solid #e53e3e;
            padding: 15px;
            margin: 10px 0;
            border-radius: 4px;
        }
        
        .severity-high {
            background: #fff3cd;
            border-left: 4px solid #ff9800;
            padding: 15px;
            margin: 10px 0;
            border-radius: 4px;
        }
        
        .severity-medium {
            background: #e3f2fd;
            border-left: 4px solid #2196f3;
            padding: 15px;
            margin: 10px 0;
            border-radius: 4px;
        }
        
        .severity-low {
            background: #f1f8e9;
            border-left: 4px solid #8bc34a;
            padding: 15px;
            margin: 10px 0;
            border-radius: 4px;
        }
        
        table {
            width: 100%;
            border-collapse: collapse;
            margin: 15px 0;
        }
        
        th, td {
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #ddd;
        }
        
        th {
            background: #667eea;
            color: white;
            font-weight: 600;
        }
        
        tr:hover {
            background: #f5f5f5;
        }
        
        .ai-summary {
            background: linear-gradient(135deg, #667eea10 0%, #764ba210 100%);
            border: 2px solid #667eea;
            padding: 25px;
            border-radius: 8px;
            margin: 20px 0;
            line-height: 1.8;
        }
        
        .ai-badge {
            display: inline-block;
            background: #667eea;
            color: white;
            padding: 5px 15px;
            border-radius: 20px;
            font-size: 0.8em;
            margin-bottom: 15px;
        }
        
        .recommendation {
            background: #f8f9fa;
            padding: 15px;
            margin: 10px 0;
            border-left: 4px solid #667eea;
            border-radius: 4px;
        }
        
        .code {
            background: #282c34;
            color: #abb2bf;
            padding: 15px;
            border-radius: 4px;
            font-family: 'Courier New', monospace;
            overflow-x: auto;
            margin: 10px 0;
        }
        
        footer {
            text-align: center;
            padding: 20px;
            color: #666;
            font-size: 0.9em;
        }
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>🔍 WireSense AI</h1>
            <div class="report-meta">
                Network Traffic Analysis Report
                <br>
                Generated: """ + datetime.now().strftime('%Y-%m-%d %H:%M:%S') + """
            </div>
        </header>
"""
        
        # AI Executive Summary
        if ai_summary:
            html += f"""
        <div class="section">
            <h2>🤖 AI Executive Summary</h2>
            <div class="ai-summary">
                <span class="ai-badge">AI-Generated Analysis</span>
                <p>{ai_summary.replace(chr(10), '</p><p>')}</p>
            </div>
        </div>
"""
        
        # Protocol Summary
        if 'protocol' in analysis_results:
            protocol_data = analysis_results['protocol']
            protocol_summary = protocol_data.get('protocol_summary', {})
            
            html += f"""
        <div class="section">
            <h2>📊 Protocol Distribution</h2>
            <div class="summary-grid">
                <div class="stat-card">
                    <div class="stat-value">{protocol_summary.get('total_packets', 0):,}</div>
                    <div class="stat-label">Total Packets</div>
                </div>
                <div class="stat-card">
                    <div class="stat-value">{protocol_summary.get('total_bytes', 0) / 1024 / 1024:.2f} MB</div>
                    <div class="stat-label">Total Data</div>
                </div>
                <div class="stat-card">
                    <div class="stat-value">{len(protocol_summary.get('protocols', {}))}</div>
                    <div class="stat-label">Protocols Detected</div>
                </div>
            </div>
            
            <h3>Protocol Breakdown</h3>
            <table>
                <tr>
                    <th>Protocol</th>
                    <th>Packet Count</th>
                    <th>Percentage</th>
                </tr>
"""
            
            protocols = protocol_summary.get('protocols', {})
            percentages = protocol_summary.get('protocol_percentages', {})
            
            for protocol, count in sorted(protocols.items(), key=lambda x: x[1], reverse=True):
                percentage = percentages.get(protocol, 0)
                html += f"""
                <tr>
                    <td><strong>{protocol}</strong></td>
                    <td>{count:,}</td>
                    <td>{percentage:.2f}%</td>
                </tr>
"""
            
            html += """
            </table>
        </div>
"""
        
        # Anomalies
        if 'anomalies' in analysis_results:
            anomalies = analysis_results['anomalies']
            by_severity = anomalies.get('by_severity', {})
            
            html += f"""
        <div class="section">
            <h2>⚠️ Detected Anomalies</h2>
            <div class="summary-grid">
                <div class="stat-card">
                    <div class="stat-value">{anomalies.get('total_anomalies', 0)}</div>
                    <div class="stat-label">Total Anomalies</div>
                </div>
                <div class="stat-card">
                    <div class="stat-value" style="color: #e53e3e;">{by_severity.get('critical', 0)}</div>
                    <div class="stat-label">Critical</div>
                </div>
                <div class="stat-card">
                    <div class="stat-value" style="color: #ff9800;">{by_severity.get('high', 0)}</div>
                    <div class="stat-label">High</div>
                </div>
                <div class="stat-card">
                    <div class="stat-value" style="color: #2196f3;">{by_severity.get('medium', 0)}</div>
                    <div class="stat-label">Medium</div>
                </div>
            </div>
"""
            
            # Show critical anomalies
            for severity in ['critical', 'high', 'medium']:
                severity_anomalies = anomalies.get('anomalies', {}).get(severity, [])
                if severity_anomalies:
                    html += f"<h3>{severity.upper()} Severity Issues</h3>"
                    for anomaly in severity_anomalies[:10]:  # Show top 10
                        html += f"""
            <div class="severity-{severity}">
                <strong>{anomaly.get('type', 'Unknown').replace('_', ' ').title()}</strong>
                <p>{anomaly.get('description', 'No description available')}</p>
                <p><em>Recommendation: {anomaly.get('recommendation', 'No recommendation available')}</em></p>
            </div>
"""
            
            html += """
        </div>
"""
        
        # TCP Analysis
        if 'tcp' in analysis_results:
            tcp_data = analysis_results['tcp']
            tcp_summary = tcp_data.get('summary', {})
            
            html += f"""
        <div class="section">
            <h2>🔌 TCP Analysis</h2>
            <div class="summary-grid">
                <div class="stat-card">
                    <div class="stat-value">{tcp_data.get('total_connections', 0)}</div>
                    <div class="stat-label">Total Connections</div>
                </div>
                <div class="stat-card">
                    <div class="stat-value">{tcp_summary.get('total_retransmissions', 0)}</div>
                    <div class="stat-label">Retransmissions</div>
                </div>
                <div class="stat-card">
                    <div class="stat-value">{tcp_summary.get('total_resets', 0)}</div>
                    <div class="stat-label">Connection Resets</div>
                </div>
                <div class="stat-card">
                    <div class="stat-value">{tcp_summary.get('connections_with_issues', 0)}</div>
                    <div class="stat-label">Problematic Connections</div>
                </div>
            </div>
        </div>
"""
        
        # DNS Analysis
        if 'dns' in analysis_results:
            dns_data = analysis_results['dns']
            dns_summary = dns_data.get('summary', {})
            
            html += f"""
        <div class="section">
            <h2>🌐 DNS Analysis</h2>
            <div class="summary-grid">
                <div class="stat-card">
                    <div class="stat-value">{dns_summary.get('total_queries', 0)}</div>
                    <div class="stat-label">Total Queries</div>
                </div>
                <div class="stat-card">
                    <div class="stat-value">{dns_summary.get('timeout_count', 0)}</div>
                    <div class="stat-label">Timeouts</div>
                </div>
                <div class="stat-card">
                    <div class="stat-value">{dns_summary.get('suspicious_domains_count', 0)}</div>
                    <div class="stat-label">Suspicious Domains</div>
                </div>
                <div class="stat-card">
                    <div class="stat-value">{dns_summary.get('average_response_time', 0):.3f}s</div>
                    <div class="stat-label">Avg Response Time</div>
                </div>
            </div>
        </div>
"""
        
        # HTTP Security
        if 'http' in analysis_results:
            http_data = analysis_results['http']
            http_summary = http_data.get('summary', {})
            security_issues = http_data.get('security_issues', {})
            
            html += f"""
        <div class="section">
            <h2>🔒 HTTP Security Analysis</h2>
            <div class="summary-grid">
                <div class="stat-card">
                    <div class="stat-value">{http_summary.get('total_requests', 0)}</div>
                    <div class="stat-label">HTTP Requests</div>
                </div>
                <div class="stat-card">
                    <div class="stat-value" style="color: #e53e3e;">{security_issues.get('credentials_found', 0)}</div>
                    <div class="stat-label">Exposed Credentials</div>
                </div>
            </div>
"""
            
            if security_issues.get('credentials_found', 0) > 0:
                html += """
            <div class="severity-critical">
                <strong>⚠️ Critical Security Issue</strong>
                <p>Credentials were transmitted over unencrypted HTTP. This is a serious security vulnerability.</p>
                <p><em>Recommendation: Immediately switch to HTTPS for all authentication traffic.</em></p>
            </div>
"""
            
            html += """
        </div>
"""
        
        # TLS Security
        if 'tls' in analysis_results:
            tls_data = analysis_results['tls']
            tls_summary = tls_data.get('summary', {})
            
            html += f"""
        <div class="section">
            <h2>🔐 TLS/SSL Security</h2>
            <div class="summary-grid">
                <div class="stat-card">
                    <div class="stat-value">{tls_summary.get('total_handshakes', 0)}</div>
                    <div class="stat-label">TLS Handshakes</div>
                </div>
                <div class="stat-card">
                    <div class="stat-value">{tls_summary.get('weak_ciphers', 0)}</div>
                    <div class="stat-label">Weak Ciphers</div>
                </div>
                <div class="stat-card">
                    <div class="stat-value">{tls_summary.get('outdated_tls', 0)}</div>
                    <div class="stat-label">Outdated TLS Versions</div>
                </div>
            </div>
        </div>
"""
        
        html += """
        <footer>
            <p>Generated by WireSense AI - Network Traffic Analysis with Artificial Intelligence</p>
            <p>© 2025 WireSense AI. All rights reserved.</p>
        </footer>
    </div>
</body>
</html>
"""
        
        return html
    
    def generate_json_report(self, 
                           analysis_results: Dict,
                           filename: Optional[str] = None) -> str:
        """Generate JSON report for programmatic access"""
        
        if not filename:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f'network_analysis_report_{timestamp}.json'
        
        report_path = self.output_dir / filename
        
        with open(report_path, 'w', encoding='utf-8') as f:
            json.dump(analysis_results, f, indent=2, default=str)
        
        logger.info(f"JSON report generated: {report_path}")
        return str(report_path)
