"""
Module 7: File Extractor
Reconstructs TCP streams and extracts files from network traffic
"""
from typing import Dict, List, Optional
from collections import defaultdict
from pathlib import Path
import logging
import hashlib
import mimetypes

logger = logging.getLogger(__name__)


class FileExtractor:
    """Extracts files from TCP streams"""
    
    def __init__(self, output_dir: str = 'extracted_files'):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True, parents=True)
        
        self.tcp_streams = defaultdict(lambda: {
            'packets': [],
            'data': bytearray(),
            'complete': False,
        })
        
        self.extracted_files = []
        self.http_objects = []
        
    def add_packet(self, packet):
        """Add packet to stream reconstruction"""
        try:
            if not hasattr(packet, 'tcp'):
                return
            
            # Get stream identifier
            stream_key = self._get_stream_key(packet)
            if not stream_key:
                return
            
            stream = self.tcp_streams[stream_key]
            
            # Check if packet has payload
            if hasattr(packet, 'tcp') and hasattr(packet.tcp, 'payload'):
                payload = bytes.fromhex(packet.tcp.payload.replace(':', ''))
                
                # Store packet info
                stream['packets'].append({
                    'seq': int(packet.tcp.seq) if hasattr(packet.tcp, 'seq') else 0,
                    'payload': payload,
                    'timestamp': float(packet.sniff_timestamp) if hasattr(packet, 'sniff_timestamp') else None,
                })
            
            # Check for HTTP objects
            if hasattr(packet, 'http'):
                self._extract_http_object(packet, stream_key)
                
        except Exception as e:
            logger.debug(f"Error adding packet to stream: {e}")
    
    def _get_stream_key(self, packet) -> Optional[tuple]:
        """Generate stream identifier"""
        try:
            if hasattr(packet, 'ip') and hasattr(packet, 'tcp'):
                src_ip = packet.ip.src
                dst_ip = packet.ip.dst
                src_port = int(packet.tcp.srcport)
                dst_port = int(packet.tcp.dstport)
                return (src_ip, src_port, dst_ip, dst_port)
        except Exception as e:
            logger.debug(f"Error getting stream key: {e}")
        return None
    
    def _extract_http_object(self, packet, stream_key):
        """Extract HTTP object (file, HTML, etc.)"""
        try:
            http_layer = packet.http
            
            # Check for response with content
            if hasattr(http_layer, 'response_code') and hasattr(http_layer, 'file_data'):
                file_data = bytes.fromhex(http_layer.file_data.replace(':', ''))
                
                # Get content type
                content_type = http_layer.content_type if hasattr(http_layer, 'content_type') else 'application/octet-stream'
                
                # Determine file extension
                extension = mimetypes.guess_extension(content_type.split(';')[0]) or '.bin'
                
                # Generate filename
                timestamp = packet.sniff_timestamp if hasattr(packet, 'sniff_timestamp') else '0'
                file_hash = hashlib.md5(file_data).hexdigest()[:8]
                filename = f"http_object_{timestamp}_{file_hash}{extension}"
                
                http_object = {
                    'stream_key': stream_key,
                    'content_type': content_type,
                    'size': len(file_data),
                    'filename': filename,
                    'status_code': http_layer.response_code if hasattr(http_layer, 'response_code') else None,
                }
                
                # Save file
                file_path = self.output_dir / filename
                with open(file_path, 'wb') as f:
                    f.write(file_data)
                
                http_object['path'] = str(file_path)
                self.http_objects.append(http_object)
                
                logger.info(f"Extracted HTTP object: {filename}")
                
        except Exception as e:
            logger.debug(f"Error extracting HTTP object: {e}")
    
    def reconstruct_stream(self, stream_key: tuple) -> bytes:
        """Reconstruct TCP stream data"""
        stream = self.tcp_streams.get(stream_key)
        if not stream:
            return b''
        
        # Sort packets by sequence number
        sorted_packets = sorted(stream['packets'], key=lambda x: x['seq'])
        
        # Reassemble data
        data = bytearray()
        for packet in sorted_packets:
            data.extend(packet['payload'])
        
        return bytes(data)
    
    def extract_stream_to_file(self, stream_key: tuple, filename: Optional[str] = None) -> Optional[str]:
        """Extract a specific stream to file"""
        try:
            data = self.reconstruct_stream(stream_key)
            
            if not data:
                return None
            
            # Generate filename if not provided
            if not filename:
                src_ip, src_port, dst_ip, dst_port = stream_key
                file_hash = hashlib.md5(data).hexdigest()[:8]
                filename = f"stream_{src_ip}_{src_port}_to_{dst_ip}_{dst_port}_{file_hash}.bin"
            
            # Save file
            file_path = self.output_dir / filename
            with open(file_path, 'wb') as f:
                f.write(data)
            
            self.extracted_files.append({
                'stream_key': stream_key,
                'filename': filename,
                'path': str(file_path),
                'size': len(data),
            })
            
            logger.info(f"Extracted stream to: {filename}")
            return str(file_path)
            
        except Exception as e:
            logger.error(f"Error extracting stream to file: {e}")
            return None
    
    def extract_all_large_streams(self, min_size: int = 10000) -> List[str]:
        """Extract all streams larger than min_size bytes"""
        extracted = []
        
        for stream_key, stream_data in self.tcp_streams.items():
            # Calculate total size
            total_size = sum(len(p['payload']) for p in stream_data['packets'])
            
            if total_size >= min_size:
                file_path = self.extract_stream_to_file(stream_key)
                if file_path:
                    extracted.append(file_path)
        
        return extracted
    
    def get_report(self) -> Dict:
        """Generate file extraction report"""
        # Calculate stream statistics
        stream_stats = []
        for stream_key, stream_data in self.tcp_streams.items():
            total_size = sum(len(p['payload']) for p in stream_data['packets'])
            stream_stats.append({
                'stream': stream_key,
                'packet_count': len(stream_data['packets']),
                'total_size': total_size,
            })
        
        # Sort by size
        stream_stats.sort(key=lambda x: x['total_size'], reverse=True)
        
        return {
            'total_streams': len(self.tcp_streams),
            'extracted_files': len(self.extracted_files),
            'http_objects': len(self.http_objects),
            'files': self.extracted_files,
            'http_objects_list': self.http_objects,
            'top_streams': stream_stats[:20],
        }
