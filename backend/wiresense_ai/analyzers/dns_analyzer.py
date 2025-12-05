"""
Module 4: DNS Analyzer
Analyzes DNS queries and responses for performance and security issues
"""
from typing import Dict, List, Optional
from collections import defaultdict
import logging

logger = logging.getLogger(__name__)


class DNSAnalyzer:
    """Analyzes DNS traffic for performance and security issues"""
    
    def __init__(self):
        self.queries = {}  # Query ID -> query data
        self.query_response_pairs = []
        self.timeouts = []
        self.slow_queries = []
        self.suspicious_domains = []
        self.stats = defaultdict(int)
        self.domain_frequency = defaultdict(int)
        
        # Suspicious TLDs and patterns
        self.suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.xyz', '.top', '.work']
        self.suspicious_patterns = ['dga-', 'malware', 'phishing', 'c2', 'cmd']
        
    def analyze_packet(self, packet):
        """Analyze a single DNS packet"""
        try:
            if not hasattr(packet, 'dns'):
                return
            
            dns_layer = packet.dns
            timestamp = float(packet.sniff_timestamp) if hasattr(packet, 'sniff_timestamp') else None
            
            # Get query/response flag
            is_query = False
            is_response = False
            
            if hasattr(dns_layer, 'flags_response'):
                is_response = dns_layer.flags_response == '1'
                is_query = not is_response
            
            # Parse query ID (can be hex or decimal)
            query_id = None
            if hasattr(dns_layer, 'id'):
                try:
                    id_str = str(dns_layer.id)
                    if id_str.startswith('0x'):
                        query_id = int(id_str, 16)
                    else:
                        query_id = int(id_str)
                except (ValueError, TypeError) as e:
                    logger.debug(f"Could not parse DNS query ID: {id_str}")
                    query_id = None
            
            if is_query:
                self._process_query(packet, dns_layer, query_id, timestamp)
            elif is_response:
                self._process_response(packet, dns_layer, query_id, timestamp)
                
        except Exception as e:
            logger.warning(f"Error analyzing DNS packet: {e}")
    
    def _process_query(self, packet, dns_layer, query_id, timestamp):
        """Process DNS query"""
        try:
            query_name = dns_layer.qry_name if hasattr(dns_layer, 'qry_name') else 'unknown'
            query_type = dns_layer.qry_type if hasattr(dns_layer, 'qry_type') else 'unknown'
            
            # Store query
            self.queries[query_id] = {
                'query_name': query_name,
                'query_type': query_type,
                'timestamp': timestamp,
                'src_ip': packet.ip.src if hasattr(packet, 'ip') else None,
                'dst_ip': packet.ip.dst if hasattr(packet, 'ip') else None,
            }
            
            self.stats['total_queries'] += 1
            self.domain_frequency[query_name] += 1
            
            # Check for suspicious domains
            if self._is_suspicious_domain(query_name):
                self.suspicious_domains.append({
                    'domain': query_name,
                    'timestamp': timestamp,
                    'query_type': query_type,
                    'src_ip': packet.ip.src if hasattr(packet, 'ip') else None,
                })
                
        except Exception as e:
            logger.debug(f"Error processing DNS query: {e}")
    
    def _process_response(self, packet, dns_layer, query_id, timestamp):
        """Process DNS response"""
        try:
            # Find matching query
            if query_id not in self.queries:
                return
            
            query_data = self.queries[query_id]
            response_time = timestamp - query_data['timestamp'] if timestamp and query_data['timestamp'] else None
            
            # Get response code
            rcode = dns_layer.flags_rcode if hasattr(dns_layer, 'flags_rcode') else None
            
            # Extract answers
            answers = []
            if hasattr(dns_layer, 'a'):
                answers.append(dns_layer.a)
            elif hasattr(dns_layer, 'aaaa'):
                answers.append(dns_layer.aaaa)
            elif hasattr(dns_layer, 'cname'):
                answers.append(dns_layer.cname)
            
            pair = {
                'query_name': query_data['query_name'],
                'query_type': query_data['query_type'],
                'response_time': response_time,
                'rcode': rcode,
                'answers': answers,
                'timestamp': timestamp,
            }
            
            self.query_response_pairs.append(pair)
            self.stats['total_responses'] += 1
            
            # Check for NXDOMAIN
            if rcode == '3':
                self.stats['nxdomain_count'] += 1
            
            # Check for slow queries
            if response_time and response_time > 0.5:  # 500ms threshold
                severity = 'high' if response_time > 2 else 'medium'
                self.slow_queries.append({
                    'query_name': query_data['query_name'],
                    'response_time': response_time,
                    'severity': severity,
                    'timestamp': timestamp,
                })
            
            # Remove processed query
            del self.queries[query_id]
            
        except Exception as e:
            logger.debug(f"Error processing DNS response: {e}")
    
    def _is_suspicious_domain(self, domain: str) -> bool:
        """Check if domain is suspicious"""
        domain_lower = domain.lower()
        
        # Check suspicious TLDs
        for tld in self.suspicious_tlds:
            if domain_lower.endswith(tld):
                return True
        
        # Check suspicious patterns
        for pattern in self.suspicious_patterns:
            if pattern in domain_lower:
                return True
        
        # Check for very long domain names (potential DGA)
        if len(domain) > 50:
            return True
        
        # Check for excessive subdomain levels
        if domain.count('.') > 5:
            return True
        
        return False
    
    def check_timeouts(self):
        """Check for queries without responses (timeouts)"""
        # Any remaining queries are timeouts
        for query_id, query_data in self.queries.items():
            self.timeouts.append({
                'query_name': query_data['query_name'],
                'query_type': query_data['query_type'],
                'timestamp': query_data['timestamp'],
                'src_ip': query_data['src_ip'],
            })
        
        self.stats['timeout_count'] = len(self.timeouts)
    
    def get_analysis_report(self) -> Dict:
        """Generate comprehensive DNS analysis report"""
        self.check_timeouts()
        
        # Calculate average response time
        response_times = [p['response_time'] for p in self.query_response_pairs 
                         if p['response_time'] is not None]
        avg_response_time = sum(response_times) / len(response_times) if response_times else 0
        
        # Get top queried domains
        top_domains = sorted(self.domain_frequency.items(), 
                           key=lambda x: x[1], reverse=True)[:20]
        
        return {
            'summary': {
                'total_queries': self.stats['total_queries'],
                'total_responses': self.stats['total_responses'],
                'timeout_count': self.stats['timeout_count'],
                'nxdomain_count': self.stats['nxdomain_count'],
                'slow_queries_count': len(self.slow_queries),
                'suspicious_domains_count': len(self.suspicious_domains),
                'average_response_time': round(avg_response_time, 3),
            },
            'slow_queries': self.slow_queries,
            'timeouts': self.timeouts,
            'suspicious_domains': self.suspicious_domains,
            'top_domains': [{'domain': d, 'count': c} for d, c in top_domains],
            'query_response_pairs': self.query_response_pairs[:100],  # Limit for report
        }
