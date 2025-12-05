"""
Module 3: TCP Analyzer
Analyzes TCP connections for retransmissions, performance issues, and anomalies
"""
from typing import Dict, List, Tuple, Optional
from collections import defaultdict
import logging

logger = logging.getLogger(__name__)


class TCPAnalyzer:
    """Analyzes TCP traffic for performance and reliability issues"""
    
    def __init__(self):
        self.connections = defaultdict(lambda: {
            'syn_time': None,
            'syn_ack_time': None,
            'established_time': None,
            'packets': [],
            'seq_numbers': set(),
            'retransmissions': 0,
            'duplicate_acks': 0,
            'zero_window': 0,
            'resets': 0,
            'bytes_transferred': 0,
            'rtt_samples': [],
        })
        self.issues = []
        
    def _get_connection_key(self, packet) -> Optional[Tuple]:
        """Generate unique connection identifier"""
        try:
            if hasattr(packet, 'ip') and hasattr(packet, 'tcp'):
                src_ip = packet.ip.src
                dst_ip = packet.ip.dst
                src_port = int(packet.tcp.srcport)
                dst_port = int(packet.tcp.dstport)
                return (src_ip, src_port, dst_ip, dst_port)
        except Exception as e:
            logger.debug(f"Error getting connection key: {e}")
        return None
    
    def analyze_packet(self, packet):
        """Analyze a single TCP packet"""
        try:
            if not hasattr(packet, 'tcp'):
                return
            
            conn_key = self._get_connection_key(packet)
            if not conn_key:
                return
            
            conn = self.connections[conn_key]
            tcp_layer = packet.tcp
            
            # Track timestamp
            timestamp = float(packet.sniff_timestamp) if hasattr(packet, 'sniff_timestamp') else None
            
            # Detect SYN (connection start)
            if hasattr(tcp_layer, 'flags_syn') and tcp_layer.flags_syn == '1':
                if hasattr(tcp_layer, 'flags_ack') and tcp_layer.flags_ack == '1':
                    # SYN-ACK
                    conn['syn_ack_time'] = timestamp
                else:
                    # SYN
                    conn['syn_time'] = timestamp
            
            # Detect ACK (connection established)
            if hasattr(tcp_layer, 'flags_ack') and tcp_layer.flags_ack == '1':
                if conn['syn_ack_time'] and not conn['established_time']:
                    conn['established_time'] = timestamp
                    # Calculate handshake time
                    if conn['syn_time']:
                        handshake_time = timestamp - conn['syn_time']
                        if handshake_time > 0.5:  # Slow handshake
                            self.issues.append({
                                'type': 'slow_handshake',
                                'connection': conn_key,
                                'handshake_time': handshake_time,
                                'severity': 'medium' if handshake_time < 1 else 'high',
                            })
            
            # Detect RST (connection reset)
            if hasattr(tcp_layer, 'flags_reset') and tcp_layer.flags_reset == '1':
                conn['resets'] += 1
                self.issues.append({
                    'type': 'connection_reset',
                    'connection': conn_key,
                    'timestamp': timestamp,
                    'severity': 'high',
                })
            
            # Detect retransmissions
            if hasattr(tcp_layer, 'analysis_retransmission'):
                conn['retransmissions'] += 1
                self.issues.append({
                    'type': 'retransmission',
                    'connection': conn_key,
                    'timestamp': timestamp,
                    'severity': 'medium',
                })
            
            # Detect duplicate ACKs
            if hasattr(tcp_layer, 'analysis_duplicate_ack'):
                conn['duplicate_acks'] += 1
            
            # Detect zero window
            if hasattr(tcp_layer, 'window_size') and int(tcp_layer.window_size) == 0:
                conn['zero_window'] += 1
                self.issues.append({
                    'type': 'zero_window',
                    'connection': conn_key,
                    'timestamp': timestamp,
                    'severity': 'high',
                })
            
            # Track sequence numbers for analysis
            if hasattr(tcp_layer, 'seq'):
                seq_num = int(tcp_layer.seq)
                conn['seq_numbers'].add(seq_num)
            
            # Track bytes
            if hasattr(packet, 'length'):
                conn['bytes_transferred'] += int(packet.length)
            
            # Store packet info
            conn['packets'].append({
                'timestamp': timestamp,
                'seq': int(tcp_layer.seq) if hasattr(tcp_layer, 'seq') else None,
                'ack': int(tcp_layer.ack) if hasattr(tcp_layer, 'ack') else None,
                'window': int(tcp_layer.window_size) if hasattr(tcp_layer, 'window_size') else None,
            })
            
        except Exception as e:
            logger.warning(f"Error analyzing TCP packet: {e}")
    
    def calculate_connection_stats(self, conn_key: Tuple, conn_data: Dict) -> Dict:
        """Calculate statistics for a connection"""
        stats = {
            'connection': conn_key,
            'total_packets': len(conn_data['packets']),
            'bytes_transferred': conn_data['bytes_transferred'],
            'retransmissions': conn_data['retransmissions'],
            'duplicate_acks': conn_data['duplicate_acks'],
            'zero_windows': conn_data['zero_window'],
            'resets': conn_data['resets'],
            'handshake_time': None,
            'duration': None,
            'throughput': 0,
            'health_score': 100,
        }
        
        # Calculate handshake time
        if conn_data['syn_time'] and conn_data['established_time']:
            stats['handshake_time'] = conn_data['established_time'] - conn_data['syn_time']
        
        # Calculate duration and throughput
        if len(conn_data['packets']) > 1:
            first_packet = conn_data['packets'][0]['timestamp']
            last_packet = conn_data['packets'][-1]['timestamp']
            if first_packet and last_packet:
                stats['duration'] = last_packet - first_packet
                if stats['duration'] > 0:
                    stats['throughput'] = conn_data['bytes_transferred'] / stats['duration']
        
        # Calculate health score
        health_score = 100
        health_score -= conn_data['retransmissions'] * 5
        health_score -= conn_data['duplicate_acks'] * 2
        health_score -= conn_data['zero_window'] * 10
        health_score -= conn_data['resets'] * 20
        stats['health_score'] = max(0, health_score)
        
        return stats
    
    def get_analysis_report(self) -> Dict:
        """Generate comprehensive TCP analysis report"""
        connection_stats = []
        
        for conn_key, conn_data in self.connections.items():
            stats = self.calculate_connection_stats(conn_key, conn_data)
            connection_stats.append(stats)
        
        # Sort by health score
        connection_stats.sort(key=lambda x: x['health_score'])
        
        # Categorize issues by severity
        critical_issues = [i for i in self.issues if i['severity'] == 'high']
        moderate_issues = [i for i in self.issues if i['severity'] == 'medium']
        
        return {
            'total_connections': len(self.connections),
            'total_issues': len(self.issues),
            'critical_issues': len(critical_issues),
            'moderate_issues': len(moderate_issues),
            'problematic_connections': [c for c in connection_stats if c['health_score'] < 70],
            'all_connections': connection_stats,
            'issues': self.issues,
            'summary': self._generate_summary(),
        }
    
    def _generate_summary(self) -> Dict:
        """Generate summary statistics"""
        total_retrans = sum(c['retransmissions'] for c in self.connections.values())
        total_resets = sum(c['resets'] for c in self.connections.values())
        total_zero_windows = sum(c['zero_window'] for c in self.connections.values())
        
        return {
            'total_retransmissions': total_retrans,
            'total_resets': total_resets,
            'total_zero_windows': total_zero_windows,
            'connections_with_issues': len([c for c in self.connections.values() 
                                           if c['retransmissions'] > 0 or c['resets'] > 0]),
        }
