"""
WireSense AI - Main Entry Point
AI-Powered Network Traffic Analyzer
"""
import sys
import argparse
import logging
from pathlib import Path
from dotenv import load_dotenv

from src.analyzer import NetworkAnalyzer

# Load environment variables
load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


def main():
    """Main entry point for CLI"""
    parser = argparse.ArgumentParser(
        description='WireSense AI - Network Traffic Analyzer with AI',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Analyze a PCAP file
  python main.py analyze sample.pcap
  
  # Analyze with AI features disabled
  python main.py analyze sample.pcap --no-ai
  
  # Analyze limited packets
  python main.py analyze sample.pcap --max-packets 10000
  
  # Start Flask API server
  python main.py serve
  
  # Ask questions about previous analysis
  python main.py chat "What are the main security issues?"
        """
    )
    
    subparsers = parser.add_subparsers(dest='command', help='Commands')
    
    # Analyze command
    analyze_parser = subparsers.add_parser('analyze', help='Analyze a PCAP file')
    analyze_parser.add_argument('pcap_file', help='Path to PCAP file')
    analyze_parser.add_argument('--max-packets', type=int, help='Maximum packets to analyze')
    analyze_parser.add_argument('--no-ai', action='store_true', help='Disable AI features')
    analyze_parser.add_argument('--output', '-o', help='Output directory', default='output')
    
    # Serve command
    serve_parser = subparsers.add_parser('serve', help='Start Flask API server')
    serve_parser.add_argument('--host', default='0.0.0.0', help='Host address')
    serve_parser.add_argument('--port', type=int, default=5000, help='Port number')
    serve_parser.add_argument('--debug', action='store_true', help='Enable debug mode')
    
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        return
    
    if args.command == 'analyze':
        analyze_command(args)
    elif args.command == 'serve':
        serve_command(args)


def analyze_command(args):
    """Execute analyze command"""
    pcap_file = Path(args.pcap_file)
    
    if not pcap_file.exists():
        logger.error(f"PCAP file not found: {pcap_file}")
        sys.exit(1)
    
    logger.info("=" * 70)
    logger.info("WireSense AI - Network Traffic Analyzer")
    logger.info("=" * 70)
    logger.info(f"Analyzing: {pcap_file}")
    
    # Initialize analyzer
    analyzer = NetworkAnalyzer(
        output_dir=args.output,
        enable_ai=not args.no_ai
    )
    
    # Run analysis
    try:
        results = analyzer.analyze_pcap(
            str(pcap_file),
            max_packets=args.max_packets
        )
        
        # Display summary
        logger.info("\n" + "=" * 70)
        logger.info("ANALYSIS COMPLETE")
        logger.info("=" * 70)
        
        metadata = results['metadata']
        protocol_summary = results['protocol']['protocol_summary']
        anomaly_summary = results['anomalies']['by_severity']
        
        print(f"\n📊 Packets Analyzed: {metadata['total_packets_analyzed']:,}")
        print(f"📦 Total Data: {protocol_summary.get('total_bytes', 0) / 1024 / 1024:.2f} MB")
        print(f"🔌 Protocols Detected: {len(protocol_summary.get('protocols', {}))}")
        
        print(f"\n⚠️  Anomalies Found:")
        print(f"   Critical: {anomaly_summary.get('critical', 0)}")
        print(f"   High: {anomaly_summary.get('high', 0)}")
        print(f"   Medium: {anomaly_summary.get('medium', 0)}")
        
        if not args.no_ai and 'ai' in results:
            print(f"\n🤖 AI Executive Summary:")
            print("-" * 70)
            print(results['ai'].get('executive_summary', 'Not available'))
            print("-" * 70)
        
        # Generate reports
        report_paths = analyzer.generate_reports()
        
        print(f"\n📄 Reports Generated:")
        print(f"   HTML: {report_paths['html']}")
        print(f"   JSON: {report_paths['json']}")
        
        logger.info("\n✅ Analysis completed successfully!")
        
    except Exception as e:
        logger.error(f"Analysis failed: {e}", exc_info=True)
        sys.exit(1)


def serve_command(args):
    """Execute serve command"""
    logger.info("=" * 70)
    logger.info("WireSense AI - Starting API Server")
    logger.info("=" * 70)
    logger.info(f"Host: {args.host}")
    logger.info(f"Port: {args.port}")
    logger.info(f"Debug: {args.debug}")
    logger.info("=" * 70)
    
    from src.api.app import app
    app.run(host=args.host, port=args.port, debug=args.debug)


if __name__ == '__main__':
    main()

