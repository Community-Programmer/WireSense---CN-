"""
Module 1: Packet Loader
Loads PCAP files and provides live capture functionality
"""
import pyshark
from typing import List, Dict, Optional
from pathlib import Path
import logging
import asyncio

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class PacketLoader:
    """Handles loading packets from PCAP files or live capture"""
    
    def __init__(self, pcap_file: Optional[str] = None, interface: Optional[str] = None):
        self.pcap_file = pcap_file
        self.interface = interface
        self.capture = None
        self.packets = []
        
    def load_pcap(self, pcap_file: Optional[str] = None) -> pyshark.FileCapture:
        """Load packets from a PCAP file"""
        file_path = pcap_file or self.pcap_file
        
        if not file_path:
            raise ValueError("No PCAP file specified")
        
        if not Path(file_path).exists():
            raise FileNotFoundError(f"PCAP file not found: {file_path}")
        
        logger.info(f"Loading PCAP file: {file_path}")
        
        # Create event loop if not exists (needed for Flask threads)
        try:
            loop = asyncio.get_event_loop()
        except RuntimeError:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
        
        self.capture = pyshark.FileCapture(file_path, keep_packets=False)
        return self.capture
    
    def start_live_capture(self, interface: Optional[str] = None, 
                          packet_count: Optional[int] = None) -> pyshark.LiveCapture:
        """Start live packet capture on network interface"""
        iface = interface or self.interface
        
        if not iface:
            raise ValueError("No interface specified for live capture")
        
        logger.info(f"Starting live capture on interface: {iface}")
        
        # Create event loop if not exists (needed for Flask threads)
        try:
            loop = asyncio.get_event_loop()
        except RuntimeError:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
        
        self.capture = pyshark.LiveCapture(interface=iface)
        
        if packet_count:
            self.capture.sniff(packet_count=packet_count)
        
        return self.capture
    
    def extract_packet_info(self, packet) -> Dict:
        """Extract key information from a packet"""
        info = {
            'timestamp': None,
            'length': 0,
            'protocol': 'Unknown',
            'src_ip': None,
            'dst_ip': None,
            'src_port': None,
            'dst_port': None,
            'highest_layer': None,
            'layers': [],
        }
        
        try:
            # Basic info
            info['timestamp'] = float(packet.sniff_timestamp) if hasattr(packet, 'sniff_timestamp') else None
            info['length'] = int(packet.length) if hasattr(packet, 'length') else 0
            info['highest_layer'] = packet.highest_layer if hasattr(packet, 'highest_layer') else None
            info['layers'] = [layer.layer_name for layer in packet.layers]
            
            # IP layer
            if hasattr(packet, 'ip'):
                info['src_ip'] = packet.ip.src
                info['dst_ip'] = packet.ip.dst
                info['protocol'] = packet.highest_layer
            elif hasattr(packet, 'ipv6'):
                info['src_ip'] = packet.ipv6.src
                info['dst_ip'] = packet.ipv6.dst
                info['protocol'] = packet.highest_layer
            
            # Transport layer (TCP/UDP)
            if hasattr(packet, 'tcp'):
                info['src_port'] = int(packet.tcp.srcport)
                info['dst_port'] = int(packet.tcp.dstport)
                info['protocol'] = 'TCP'
            elif hasattr(packet, 'udp'):
                info['src_port'] = int(packet.udp.srcport)
                info['dst_port'] = int(packet.udp.dstport)
                info['protocol'] = 'UDP'
            
            # Application layer protocols
            if hasattr(packet, 'http'):
                info['protocol'] = 'HTTP'
            elif hasattr(packet, 'dns'):
                info['protocol'] = 'DNS'
            elif hasattr(packet, 'tls'):
                info['protocol'] = 'TLS'
            elif hasattr(packet, 'ssl'):
                info['protocol'] = 'SSL'
                
        except Exception as e:
            logger.warning(f"Error extracting packet info: {e}")
        
        return info
    
    def get_packet_summary(self) -> Dict:
        """Get summary statistics of loaded packets"""
        if not self.capture:
            return {}
        
        summary = {
            'total_packets': 0,
            'protocols': {},
            'endpoints': set(),
            'conversations': set(),
        }
        
        return summary
    
    def close(self):
        """Close the capture"""
        if self.capture:
            try:
                self.capture.close()
                logger.info("Capture closed successfully")
            except Exception as e:
                logger.error(f"Error closing capture: {e}")


def load_pcap_file(pcap_path: str) -> PacketLoader:
    """Convenience function to load a PCAP file"""
    loader = PacketLoader(pcap_file=pcap_path)
    loader.load_pcap()
    return loader
