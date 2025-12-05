"""
Network Traffic Analyzer
Main orchestrator that coordinates all analysis modules
"""
import pyshark
from typing import Dict, Optional
import logging
from pathlib import Path

from wiresense_ai.utils.packet_loader import PacketLoader
from wiresense_ai.analyzers.protocol_classifier import ProtocolClassifier
from wiresense_ai.analyzers.tcp_analyzer import TCPAnalyzer
from wiresense_ai.analyzers.dns_analyzer import DNSAnalyzer
from wiresense_ai.analyzers.http_analyzer import HTTPAnalyzer
from wiresense_ai.analyzers.tls_analyzer import TLSAnalyzer
from wiresense_ai.analyzers.anomaly_detector import AnomalyDetector
from wiresense_ai.utils.file_extractor import FileExtractor
from wiresense_ai.ai.ai_engine import AIEngine
from wiresense_ai.utils.report_generator import ReportGenerator

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class NetworkAnalyzer:
    """Main network traffic analyzer that orchestrates all analysis modules"""
    
    def __init__(self, 
                 output_dir: str = 'output',
                 enable_ai: bool = True,
                 groq_api_key: Optional[str] = None):
        """
        Initialize Network Analyzer
        
        Args:
            output_dir: Directory for output files
            enable_ai: Whether to enable AI-powered analysis
            groq_api_key: Groq API key for AI features
        """
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True, parents=True)
        
        # Initialize analyzers
        self.protocol_classifier = ProtocolClassifier()
        self.tcp_analyzer = TCPAnalyzer()
        self.dns_analyzer = DNSAnalyzer()
        self.http_analyzer = HTTPAnalyzer()
        self.tls_analyzer = TLSAnalyzer()
        self.anomaly_detector = AnomalyDetector()
        self.file_extractor = FileExtractor(output_dir=str(self.output_dir / 'extracted_files'))
        
        # Initialize AI engine
        self.enable_ai = enable_ai
        if enable_ai:
            self.ai_engine = AIEngine(api_key=groq_api_key)
        else:
            self.ai_engine = None
        
        # Report generator
        self.report_generator = ReportGenerator(output_dir=str(self.output_dir / 'reports'))
        
        self.analysis_results = {}
        
    def analyze_pcap(self, pcap_file: str, max_packets: Optional[int] = None) -> Dict:
        """
        Analyze a PCAP file
        
        Args:
            pcap_file: Path to PCAP file
            max_packets: Maximum number of packets to analyze (None = all)
        
        Returns:
            Dictionary containing all analysis results
        """
        logger.info(f"Starting analysis of {pcap_file}")
        
        # Load PCAP
        loader = PacketLoader(pcap_file=pcap_file)
        capture = loader.load_pcap()
        
        # Process packets
        packet_count = 0
        try:
            for packet in capture:
                try:
                    # Extract packet info
                    packet_info = loader.extract_packet_info(packet)
                    
                    # Run all analyzers
                    self.protocol_classifier.classify_packet(packet_info)
                    self.tcp_analyzer.analyze_packet(packet)
                    self.dns_analyzer.analyze_packet(packet)
                    self.http_analyzer.analyze_packet(packet)
                    self.tls_analyzer.analyze_packet(packet)
                    self.file_extractor.add_packet(packet)
                    
                    packet_count += 1
                    
                    # Progress logging
                    if packet_count % 1000 == 0:
                        logger.info(f"Processed {packet_count} packets...")
                    
                    # Stop if max_packets reached
                    if max_packets and packet_count >= max_packets:
                        logger.info(f"Reached maximum packet count: {max_packets}")
                        break
                        
                except Exception as e:
                    logger.debug(f"Error processing packet {packet_count}: {e}")
                    continue
                    
        except Exception as e:
            logger.error(f"Error during packet capture iteration: {e}")
        finally:
            loader.close()
        
        logger.info(f"Finished processing {packet_count} packets")
        
        # Generate reports from all analyzers
        self.analysis_results = {
            'metadata': {
                'pcap_file': pcap_file,
                'total_packets_analyzed': packet_count,
            },
            'protocol': self.protocol_classifier.get_full_report(),
            'tcp': self.tcp_analyzer.get_analysis_report(),
            'dns': self.dns_analyzer.get_analysis_report(),
            'http': self.http_analyzer.get_analysis_report(),
            'tls': self.tls_analyzer.get_analysis_report(),
            'files': self.file_extractor.get_report(),
        }
        
        # Run anomaly detection
        self.anomaly_detector.analyze_all(self.analysis_results)
        self.analysis_results['anomalies'] = self.anomaly_detector.get_report()
        
        # Generate AI insights
        if self.enable_ai and self.ai_engine:
            try:
                logger.info("Generating AI-powered insights...")
                self.analysis_results['ai'] = {
                    'executive_summary': self.ai_engine.generate_executive_summary(self.analysis_results),
                    'optimizations': self.ai_engine.suggest_optimizations(self.analysis_results),
                }
            except Exception as e:
                logger.error(f"Error generating AI insights: {e}")
                self.analysis_results['ai'] = {
                    'error': str(e),
                    'executive_summary': 'AI analysis not available',
                }
        
        logger.info("Analysis complete!")
        return self.analysis_results
    
    def generate_reports(self) -> Dict[str, str]:
        """Generate HTML and JSON reports"""
        if not self.analysis_results:
            raise ValueError("No analysis results available. Run analyze_pcap first.")
        
        ai_summary = None
        if 'ai' in self.analysis_results:
            ai_summary = self.analysis_results['ai'].get('executive_summary')
        
        html_report = self.report_generator.generate_html_report(
            self.analysis_results,
            ai_summary=ai_summary
        )
        
        json_report = self.report_generator.generate_json_report(self.analysis_results)
        
        return {
            'html': html_report,
            'json': json_report,
        }
    
    def ask_question(self, question: str) -> str:
        """Ask a question about the analysis using AI"""
        if not self.enable_ai or not self.ai_engine:
            return "AI chat is not enabled. Please enable AI features and provide an API key."
        
        if not self.analysis_results:
            return "No analysis results available. Please analyze a PCAP file first."
        
        return self.ai_engine.chat_query(question, self.analysis_results)
    
    def get_results(self) -> Dict:
        """Get the current analysis results"""
        return self.analysis_results
