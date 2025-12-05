"""
Module 6: TLS/HTTPS Analyzer
Analyzes TLS/SSL traffic for security issues
"""
from typing import Dict, List, Optional
from collections import defaultdict
import logging

logger = logging.getLogger(__name__)


class TLSAnalyzer:
    """Analyzes TLS/SSL traffic for security issues"""
    
    def __init__(self):
        self.handshakes = []
        self.certificates = []
        self.cipher_suites = defaultdict(int)
        self.tls_versions = defaultdict(int)
        self.issues = []
        self.stats = {
            'total_handshakes': 0,
            'weak_ciphers': 0,
            'outdated_tls': 0,
            'certificate_issues': 0,
        }
        
        # Weak cipher patterns
        self.weak_ciphers = ['RC4', 'DES', 'MD5', 'NULL', 'EXPORT', 'anon']
        
        # Outdated TLS versions
        self.outdated_versions = ['SSLv2', 'SSLv3', 'TLSv1.0', 'TLSv1.1']
        
    def analyze_packet(self, packet):
        """Analyze a single TLS/SSL packet"""
        try:
            tls_layer = None
            if hasattr(packet, 'tls'):
                tls_layer = packet.tls
            elif hasattr(packet, 'ssl'):
                tls_layer = packet.ssl
            
            if not tls_layer:
                return
            
            timestamp = float(packet.sniff_timestamp) if hasattr(packet, 'sniff_timestamp') else None
            src_ip = packet.ip.src if hasattr(packet, 'ip') else None
            dst_ip = packet.ip.dst if hasattr(packet, 'ip') else None
            
            # Analyze handshake messages
            if hasattr(tls_layer, 'handshake_type'):
                self._process_handshake(packet, tls_layer, timestamp, src_ip, dst_ip)
            
            # Extract TLS version
            if hasattr(tls_layer, 'record_version'):
                version = tls_layer.record_version
                self.tls_versions[version] += 1
                
                # Check for outdated versions
                if any(old_ver in version for old_ver in self.outdated_versions):
                    self.issues.append({
                        'type': 'outdated_tls_version',
                        'version': version,
                        'src_ip': src_ip,
                        'dst_ip': dst_ip,
                        'timestamp': timestamp,
                        'severity': 'high',
                    })
                    self.stats['outdated_tls'] += 1
            
        except Exception as e:
            logger.warning(f"Error analyzing TLS packet: {e}")
    
    def _process_handshake(self, packet, tls_layer, timestamp, src_ip, dst_ip):
        """Process TLS handshake messages"""
        try:
            handshake_type = tls_layer.handshake_type
            
            handshake_data = {
                'timestamp': timestamp,
                'type': handshake_type,
                'src_ip': src_ip,
                'dst_ip': dst_ip,
            }
            
            # Client Hello
            if handshake_type == '1':
                handshake_data['message'] = 'Client Hello'
                
                # Extract cipher suites
                if hasattr(tls_layer, 'handshake_ciphersuite'):
                    ciphers = tls_layer.handshake_ciphersuite
                    if not isinstance(ciphers, list):
                        ciphers = [ciphers]
                    
                    handshake_data['cipher_suites'] = ciphers
                    
                    # Check for weak ciphers
                    for cipher in ciphers:
                        cipher_str = str(cipher)
                        self.cipher_suites[cipher_str] += 1
                        
                        for weak in self.weak_ciphers:
                            if weak.lower() in cipher_str.lower():
                                self.issues.append({
                                    'type': 'weak_cipher',
                                    'cipher': cipher_str,
                                    'src_ip': src_ip,
                                    'dst_ip': dst_ip,
                                    'timestamp': timestamp,
                                    'severity': 'medium',
                                })
                                self.stats['weak_ciphers'] += 1
                
                # Extract SNI (Server Name Indication)
                if hasattr(tls_layer, 'handshake_extensions_server_name'):
                    handshake_data['sni'] = tls_layer.handshake_extensions_server_name
            
            # Server Hello
            elif handshake_type == '2':
                handshake_data['message'] = 'Server Hello'
                
                # Selected cipher suite
                if hasattr(tls_layer, 'handshake_ciphersuite'):
                    cipher = tls_layer.handshake_ciphersuite
                    handshake_data['selected_cipher'] = cipher
                    self.cipher_suites[str(cipher)] += 1
            
            # Certificate
            elif handshake_type == '11':
                handshake_data['message'] = 'Certificate'
                self._process_certificate(tls_layer, src_ip, dst_ip, timestamp)
            
            # Server Key Exchange
            elif handshake_type == '12':
                handshake_data['message'] = 'Server Key Exchange'
            
            # Server Hello Done
            elif handshake_type == '14':
                handshake_data['message'] = 'Server Hello Done'
            
            self.handshakes.append(handshake_data)
            self.stats['total_handshakes'] += 1
            
        except Exception as e:
            logger.debug(f"Error processing TLS handshake: {e}")
    
    def _process_certificate(self, tls_layer, src_ip, dst_ip, timestamp):
        """Process certificate information"""
        try:
            cert_data = {
                'timestamp': timestamp,
                'src_ip': src_ip,
                'dst_ip': dst_ip,
            }
            
            # Extract certificate details
            if hasattr(tls_layer, 'handshake_certificate_length'):
                cert_data['length'] = tls_layer.handshake_certificate_length
            
            # Check for self-signed (simplified check)
            # In real implementation, would parse certificate chain
            
            self.certificates.append(cert_data)
            
        except Exception as e:
            logger.debug(f"Error processing certificate: {e}")
    
    def get_analysis_report(self) -> Dict:
        """Generate comprehensive TLS analysis report"""
        # Get top cipher suites
        top_ciphers = sorted(self.cipher_suites.items(), 
                           key=lambda x: x[1], reverse=True)[:20]
        
        # Get TLS version distribution
        version_dist = dict(self.tls_versions)
        
        # Categorize issues by severity
        critical_issues = [i for i in self.issues if i.get('severity') == 'critical']
        high_issues = [i for i in self.issues if i.get('severity') == 'high']
        medium_issues = [i for i in self.issues if i.get('severity') == 'medium']
        
        return {
            'summary': self.stats,
            'tls_versions': version_dist,
            'cipher_suites': {
                'total_unique': len(self.cipher_suites),
                'top_ciphers': [{'cipher': c, 'count': cnt} for c, cnt in top_ciphers],
            },
            'handshakes': {
                'total': len(self.handshakes),
                'sample': self.handshakes[:20],
            },
            'certificates': {
                'total': len(self.certificates),
                'sample': self.certificates[:10],
            },
            'security_issues': {
                'critical': critical_issues,
                'high': high_issues,
                'medium': medium_issues,
                'total': len(self.issues),
            },
        }
