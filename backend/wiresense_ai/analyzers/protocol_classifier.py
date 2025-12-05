"""
Module 2: Protocol Classification
Counts and classifies packets by protocol type
"""
from typing import Dict, List, Tuple
from collections import defaultdict
import logging

logger = logging.getLogger(__name__)


class ProtocolClassifier:
    """Classifies and counts network protocols"""
    
    def __init__(self):
        self.protocol_counts = defaultdict(int)
        self.endpoint_stats = defaultdict(lambda: {'sent': 0, 'received': 0, 'bytes_sent': 0, 'bytes_received': 0})
        self.conversations = defaultdict(lambda: {'packets': 0, 'bytes': 0, 'protocols': set()})
        self.total_packets = 0
        self.total_bytes = 0
        
    def classify_packet(self, packet_info: Dict):
        """Classify a single packet"""
        self.total_packets += 1
        packet_len = packet_info.get('length', 0)
        self.total_bytes += packet_len
        
        # Count protocol
        protocol = packet_info.get('protocol', 'Unknown')
        self.protocol_counts[protocol] += 1
        
        # Track endpoints
        src_ip = packet_info.get('src_ip')
        dst_ip = packet_info.get('dst_ip')
        
        if src_ip:
            self.endpoint_stats[src_ip]['sent'] += 1
            self.endpoint_stats[src_ip]['bytes_sent'] += packet_len
            
        if dst_ip:
            self.endpoint_stats[dst_ip]['received'] += 1
            self.endpoint_stats[dst_ip]['bytes_received'] += packet_len
        
        # Track conversations
        if src_ip and dst_ip:
            # Create bidirectional conversation key
            conv_key = tuple(sorted([src_ip, dst_ip]))
            self.conversations[conv_key]['packets'] += 1
            self.conversations[conv_key]['bytes'] += packet_len
            self.conversations[conv_key]['protocols'].add(protocol)
    
    def get_protocol_summary(self) -> Dict:
        """Get protocol distribution summary"""
        summary = {
            'total_packets': self.total_packets,
            'total_bytes': self.total_bytes,
            'protocols': dict(self.protocol_counts),
            'protocol_percentages': {}
        }
        
        # Calculate percentages
        if self.total_packets > 0:
            for protocol, count in self.protocol_counts.items():
                percentage = (count / self.total_packets) * 100
                summary['protocol_percentages'][protocol] = round(percentage, 2)
        
        return summary
    
    def get_endpoint_summary(self, top_n: int = 10) -> List[Dict]:
        """Get top N endpoints by traffic volume"""
        endpoints = []
        
        for ip, stats in self.endpoint_stats.items():
            total_packets = stats['sent'] + stats['received']
            total_bytes = stats['bytes_sent'] + stats['bytes_received']
            
            endpoints.append({
                'ip': ip,
                'packets_sent': stats['sent'],
                'packets_received': stats['received'],
                'total_packets': total_packets,
                'bytes_sent': stats['bytes_sent'],
                'bytes_received': stats['bytes_received'],
                'total_bytes': total_bytes,
            })
        
        # Sort by total bytes
        endpoints.sort(key=lambda x: x['total_bytes'], reverse=True)
        return endpoints[:top_n]
    
    def get_conversation_summary(self, top_n: int = 10) -> List[Dict]:
        """Get top N conversations by traffic volume"""
        conversations = []
        
        for conv_key, stats in self.conversations.items():
            conversations.append({
                'endpoint_a': conv_key[0],
                'endpoint_b': conv_key[1],
                'packets': stats['packets'],
                'bytes': stats['bytes'],
                'protocols': list(stats['protocols']),
            })
        
        # Sort by bytes
        conversations.sort(key=lambda x: x['bytes'], reverse=True)
        return conversations[:top_n]
    
    def get_full_report(self) -> Dict:
        """Get complete classification report"""
        return {
            'protocol_summary': self.get_protocol_summary(),
            'top_endpoints': self.get_endpoint_summary(top_n=20),
            'top_conversations': self.get_conversation_summary(top_n=20),
        }
