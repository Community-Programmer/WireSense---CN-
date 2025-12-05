"""
Module 5: HTTP Analyzer
Extracts and analyzes HTTP traffic for security and performance insights
"""
from typing import Dict, List, Optional
import base64
import logging
from urllib.parse import urlparse, parse_qs

logger = logging.getLogger(__name__)


class HTTPAnalyzer:
    """Analyzes HTTP traffic for security issues and extracts data"""
    
    def __init__(self):
        self.requests = []
        self.responses = []
        self.credentials = []
        self.large_payloads = []
        self.suspicious_requests = []
        self.stats = {
            'total_requests': 0,
            'total_responses': 0,
            'get_requests': 0,
            'post_requests': 0,
            'credentials_found': 0,
        }
        
    def analyze_packet(self, packet):
        """Analyze a single HTTP packet"""
        try:
            if not hasattr(packet, 'http'):
                return
            
            http_layer = packet.http
            timestamp = float(packet.sniff_timestamp) if hasattr(packet, 'sniff_timestamp') else None
            src_ip = packet.ip.src if hasattr(packet, 'ip') else None
            dst_ip = packet.ip.dst if hasattr(packet, 'ip') else None
            
            # Check if it's a request or response
            if hasattr(http_layer, 'request_method'):
                self._process_request(packet, http_layer, timestamp, src_ip, dst_ip)
            elif hasattr(http_layer, 'response_code'):
                self._process_response(packet, http_layer, timestamp, src_ip, dst_ip)
                
        except Exception as e:
            logger.warning(f"Error analyzing HTTP packet: {e}")
    
    def _process_request(self, packet, http_layer, timestamp, src_ip, dst_ip):
        """Process HTTP request"""
        try:
            method = http_layer.request_method if hasattr(http_layer, 'request_method') else 'UNKNOWN'
            uri = http_layer.request_uri if hasattr(http_layer, 'request_uri') else ''
            host = http_layer.host if hasattr(http_layer, 'host') else ''
            
            full_url = f"http://{host}{uri}" if host else uri
            
            request_data = {
                'timestamp': timestamp,
                'method': method,
                'url': full_url,
                'host': host,
                'uri': uri,
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'user_agent': http_layer.user_agent if hasattr(http_layer, 'user_agent') else None,
                'referer': http_layer.referer if hasattr(http_layer, 'referer') else None,
                'content_length': 0,
            }
            
            # Extract content length
            if hasattr(http_layer, 'content_length'):
                request_data['content_length'] = int(http_layer.content_length)
            
            # Check for credentials in Authorization header
            if hasattr(http_layer, 'authorization'):
                self._extract_credentials(http_layer.authorization, full_url, src_ip, timestamp)
            
            # Check for credentials in URL (bad practice)
            if '@' in uri or 'password' in uri.lower() or 'token' in uri.lower():
                self.suspicious_requests.append({
                    'type': 'credentials_in_url',
                    'url': full_url,
                    'src_ip': src_ip,
                    'timestamp': timestamp,
                })
            
            # Check for large payloads
            if request_data['content_length'] > 1000000:  # > 1MB
                self.large_payloads.append({
                    'type': 'request',
                    'url': full_url,
                    'size': request_data['content_length'],
                    'timestamp': timestamp,
                })
            
            self.requests.append(request_data)
            self.stats['total_requests'] += 1
            
            if method == 'GET':
                self.stats['get_requests'] += 1
            elif method == 'POST':
                self.stats['post_requests'] += 1
                
        except Exception as e:
            logger.debug(f"Error processing HTTP request: {e}")
    
    def _process_response(self, packet, http_layer, timestamp, src_ip, dst_ip):
        """Process HTTP response"""
        try:
            response_code = http_layer.response_code if hasattr(http_layer, 'response_code') else 'UNKNOWN'
            
            response_data = {
                'timestamp': timestamp,
                'status_code': response_code,
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'content_type': http_layer.content_type if hasattr(http_layer, 'content_type') else None,
                'content_length': 0,
                'server': http_layer.server if hasattr(http_layer, 'server') else None,
            }
            
            # Extract content length
            if hasattr(http_layer, 'content_length'):
                response_data['content_length'] = int(http_layer.content_length)
            
            # Check for large responses
            if response_data['content_length'] > 1000000:  # > 1MB
                self.large_payloads.append({
                    'type': 'response',
                    'status_code': response_code,
                    'size': response_data['content_length'],
                    'timestamp': timestamp,
                })
            
            self.responses.append(response_data)
            self.stats['total_responses'] += 1
            
        except Exception as e:
            logger.debug(f"Error processing HTTP response: {e}")
    
    def _extract_credentials(self, auth_header: str, url: str, src_ip: str, timestamp: float):
        """Extract credentials from Authorization header"""
        try:
            if auth_header.startswith('Basic '):
                # Decode Basic Auth
                encoded = auth_header[6:]
                decoded = base64.b64decode(encoded).decode('utf-8')
                
                if ':' in decoded:
                    username, password = decoded.split(':', 1)
                    self.credentials.append({
                        'type': 'http_basic_auth',
                        'url': url,
                        'username': username,
                        'password': password,
                        'src_ip': src_ip,
                        'timestamp': timestamp,
                        'severity': 'critical',
                    })
                    self.stats['credentials_found'] += 1
                    
            elif auth_header.startswith('Bearer '):
                # Bearer token
                token = auth_header[7:]
                self.credentials.append({
                    'type': 'bearer_token',
                    'url': url,
                    'token': token[:20] + '...' if len(token) > 20 else token,
                    'src_ip': src_ip,
                    'timestamp': timestamp,
                    'severity': 'high',
                })
                self.stats['credentials_found'] += 1
                
        except Exception as e:
            logger.debug(f"Error extracting credentials: {e}")
    
    def get_analysis_report(self) -> Dict:
        """Generate comprehensive HTTP analysis report"""
        # Group requests by domain
        domain_stats = {}
        for req in self.requests:
            host = req.get('host', 'unknown')
            if host not in domain_stats:
                domain_stats[host] = {'requests': 0, 'methods': {}}
            domain_stats[host]['requests'] += 1
            method = req.get('method', 'UNKNOWN')
            domain_stats[host]['methods'][method] = domain_stats[host]['methods'].get(method, 0) + 1
        
        # Sort domains by request count
        top_domains = sorted(domain_stats.items(), key=lambda x: x[1]['requests'], reverse=True)[:20]
        
        return {
            'summary': self.stats,
            'security_issues': {
                'credentials_found': len(self.credentials),
                'credentials': self.credentials,
                'suspicious_requests': self.suspicious_requests,
            },
            'performance': {
                'large_payloads': self.large_payloads,
            },
            'top_domains': [{'domain': d, 'stats': s} for d, s in top_domains],
            'sample_requests': self.requests[:50],  # First 50 requests
            'sample_responses': self.responses[:50],  # First 50 responses
        }
