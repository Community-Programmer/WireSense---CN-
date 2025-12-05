"""
Module 8: Anomaly Detection Engine
Detects network anomalies using rule-based analysis
"""
from typing import Dict, List
import logging

logger = logging.getLogger(__name__)


class AnomalyDetector:
    """Detects network anomalies using rules"""
    
    def __init__(self):
        self.anomalies = []
        self.rules = {
            'high_dns_response_time': {'threshold': 1.0, 'severity': 'medium'},
            'many_retransmissions': {'threshold': 5, 'severity': 'high'},
            'slow_http_response': {'threshold': 3.0, 'severity': 'medium'},
            'weak_tls_version': {'versions': ['SSLv2', 'SSLv3', 'TLSv1.0'], 'severity': 'high'},
            'unencrypted_credentials': {'severity': 'critical'},
            'connection_timeout': {'severity': 'medium'},
            'port_scan': {'threshold': 20, 'severity': 'high'},
            'data_exfiltration': {'threshold': 100000000, 'severity': 'critical'},  # 100MB
        }
        
    def analyze_tcp_data(self, tcp_report: Dict):
        """Analyze TCP data for anomalies"""
        try:
            # Check for many retransmissions
            for conn in tcp_report.get('all_connections', []):
                retrans = conn.get('retransmissions', 0)
                
                if retrans >= self.rules['many_retransmissions']['threshold']:
                    self.anomalies.append({
                        'type': 'excessive_retransmissions',
                        'severity': self.rules['many_retransmissions']['severity'],
                        'connection': conn['connection'],
                        'count': retrans,
                        'description': f"Connection has {retrans} retransmissions, indicating network issues",
                        'recommendation': "Check network quality, router configuration, and MTU settings",
                    })
                
                # Check for connection resets
                if conn.get('resets', 0) > 0:
                    self.anomalies.append({
                        'type': 'connection_reset',
                        'severity': 'high',
                        'connection': conn['connection'],
                        'count': conn['resets'],
                        'description': "Connection was reset, indicating potential firewall or application issues",
                        'recommendation': "Check firewall rules and application logs",
                    })
                
                # Check for zero window
                if conn.get('zero_windows', 0) > 0:
                    self.anomalies.append({
                        'type': 'zero_window',
                        'severity': 'high',
                        'connection': conn['connection'],
                        'count': conn['zero_windows'],
                        'description': "Receiver buffer is full, causing performance degradation",
                        'recommendation': "Increase receive buffer size or optimize application processing",
                    })
                
                # Check for slow handshake
                handshake_time = conn.get('handshake_time')
                if handshake_time and handshake_time > 0.5:
                    self.anomalies.append({
                        'type': 'slow_handshake',
                        'severity': 'medium' if handshake_time < 1 else 'high',
                        'connection': conn['connection'],
                        'handshake_time': handshake_time,
                        'description': f"TCP handshake took {handshake_time:.3f}s, indicating high latency",
                        'recommendation': "Check network latency, routing, and geographic distance",
                    })
                
        except Exception as e:
            logger.warning(f"Error analyzing TCP data: {e}")
    
    def analyze_dns_data(self, dns_report: Dict):
        """Analyze DNS data for anomalies"""
        try:
            summary = dns_report.get('summary', {})
            
            # Check for DNS timeouts
            timeout_count = summary.get('timeout_count', 0)
            if timeout_count > 5:
                self.anomalies.append({
                    'type': 'dns_timeouts',
                    'severity': 'high',
                    'count': timeout_count,
                    'description': f"{timeout_count} DNS queries timed out",
                    'recommendation': "Check DNS server availability and network connectivity",
                })
            
            # Check for slow DNS queries
            slow_queries = dns_report.get('slow_queries', [])
            if len(slow_queries) > 3:
                self.anomalies.append({
                    'type': 'slow_dns_queries',
                    'severity': 'medium',
                    'count': len(slow_queries),
                    'average_time': summary.get('average_response_time', 0),
                    'description': f"{len(slow_queries)} DNS queries were slow",
                    'recommendation': "Consider using faster DNS servers or caching",
                })
            
            # Check for suspicious domains
            suspicious = dns_report.get('suspicious_domains', [])
            if suspicious:
                self.anomalies.append({
                    'type': 'suspicious_domains',
                    'severity': 'critical',
                    'count': len(suspicious),
                    'domains': [d['domain'] for d in suspicious[:5]],
                    'description': f"{len(suspicious)} suspicious domains detected",
                    'recommendation': "Investigate these domains for potential malware or phishing",
                })
            
        except Exception as e:
            logger.warning(f"Error analyzing DNS data: {e}")
    
    def analyze_http_data(self, http_report: Dict):
        """Analyze HTTP data for anomalies"""
        try:
            # Check for unencrypted credentials
            credentials = http_report.get('security_issues', {}).get('credentials', [])
            if credentials:
                self.anomalies.append({
                    'type': 'unencrypted_credentials',
                    'severity': self.rules['unencrypted_credentials']['severity'],
                    'count': len(credentials),
                    'description': f"{len(credentials)} credentials transmitted over unencrypted HTTP",
                    'recommendation': "Use HTTPS for all authentication traffic",
                })
            
            # Check for large payloads (potential data exfiltration)
            large_payloads = http_report.get('performance', {}).get('large_payloads', [])
            total_size = sum(p.get('size', 0) for p in large_payloads)
            
            if total_size > self.rules['data_exfiltration']['threshold']:
                self.anomalies.append({
                    'type': 'large_data_transfer',
                    'severity': 'high',
                    'total_size': total_size,
                    'count': len(large_payloads),
                    'description': f"Large data transfer detected ({total_size / 1000000:.2f} MB)",
                    'recommendation': "Verify if this is legitimate business traffic or potential data exfiltration",
                })
            
        except Exception as e:
            logger.warning(f"Error analyzing HTTP data: {e}")
    
    def analyze_tls_data(self, tls_report: Dict):
        """Analyze TLS data for anomalies"""
        try:
            # Check for weak TLS versions
            tls_versions = tls_report.get('tls_versions', {})
            for version, count in tls_versions.items():
                if any(weak in version for weak in self.rules['weak_tls_version']['versions']):
                    self.anomalies.append({
                        'type': 'weak_tls_version',
                        'severity': self.rules['weak_tls_version']['severity'],
                        'version': version,
                        'count': count,
                        'description': f"Outdated TLS version {version} detected ({count} connections)",
                        'recommendation': "Upgrade to TLS 1.2 or higher for better security",
                    })
            
            # Check for weak ciphers
            weak_ciphers = [issue for issue in tls_report.get('security_issues', {}).get('medium', [])
                          if issue.get('type') == 'weak_cipher']
            
            if weak_ciphers:
                self.anomalies.append({
                    'type': 'weak_ciphers',
                    'severity': 'medium',
                    'count': len(weak_ciphers),
                    'description': f"{len(weak_ciphers)} weak cipher suites detected",
                    'recommendation': "Configure servers to use strong cipher suites only",
                })
            
        except Exception as e:
            logger.warning(f"Error analyzing TLS data: {e}")
    
    def detect_port_scan(self, protocol_report: Dict):
        """Detect potential port scanning activity"""
        try:
            # Check for high number of connections to different ports from same source
            endpoints = protocol_report.get('top_endpoints', [])
            
            for endpoint in endpoints:
                if endpoint.get('packets_sent', 0) > 100 and endpoint.get('packets_received', 0) < 10:
                    self.anomalies.append({
                        'type': 'potential_port_scan',
                        'severity': 'high',
                        'source': endpoint['ip'],
                        'packets_sent': endpoint['packets_sent'],
                        'description': f"Suspicious activity from {endpoint['ip']} - many sent packets, few received",
                        'recommendation': "Investigate for potential port scanning or DoS attack",
                    })
            
        except Exception as e:
            logger.warning(f"Error detecting port scan: {e}")
    
    def analyze_all(self, analysis_results: Dict):
        """Run all anomaly detection rules"""
        if 'tcp' in analysis_results:
            self.analyze_tcp_data(analysis_results['tcp'])
        
        if 'dns' in analysis_results:
            self.analyze_dns_data(analysis_results['dns'])
        
        if 'http' in analysis_results:
            self.analyze_http_data(analysis_results['http'])
        
        if 'tls' in analysis_results:
            self.analyze_tls_data(analysis_results['tls'])
        
        if 'protocol' in analysis_results:
            self.detect_port_scan(analysis_results['protocol'])
    
    def get_report(self) -> Dict:
        """Generate anomaly detection report"""
        # Categorize by severity
        critical = [a for a in self.anomalies if a.get('severity') == 'critical']
        high = [a for a in self.anomalies if a.get('severity') == 'high']
        medium = [a for a in self.anomalies if a.get('severity') == 'medium']
        low = [a for a in self.anomalies if a.get('severity') == 'low']
        
        return {
            'total_anomalies': len(self.anomalies),
            'by_severity': {
                'critical': len(critical),
                'high': len(high),
                'medium': len(medium),
                'low': len(low),
            },
            'anomalies': {
                'critical': critical,
                'high': high,
                'medium': medium,
                'low': low,
            },
            'all_anomalies': self.anomalies,
        }
