"""
Example script to demonstrate WireSense AI usage
"""
from src.analyzer import NetworkAnalyzer

def example_analysis():
    """Example PCAP analysis"""
    
    # Initialize analyzer
    analyzer = NetworkAnalyzer(
        output_dir='example_output',
        enable_ai=False,  # Set to True if you have OpenAI API key
    )
    
    print("WireSense AI - Example Usage")
    print("=" * 70)
    print("\nTo use this example:")
    print("1. Place a PCAP file in the current directory")
    print("2. Update the pcap_file variable below")
    print("3. Run: python example.py")
    print("\nNote: You can download sample PCAP files from:")
    print("- https://wiki.wireshark.org/SampleCaptures")
    print("- https://www.netresec.com/pcap/")
    print("=" * 70)
    
    # Example: Analyze a PCAP file
    # pcap_file = "sample.pcap"
    # results = analyzer.analyze_pcap(pcap_file, max_packets=1000)
    # 
    # # Generate reports
    # report_paths = analyzer.generate_reports()
    # print(f"\nReports generated:")
    # print(f"HTML: {report_paths['html']}")
    # print(f"JSON: {report_paths['json']}")
    # 
    # # Ask questions (if AI is enabled)
    # if analyzer.enable_ai:
    #     answer = analyzer.ask_question("What are the main issues in this traffic?")
    #     print(f"\nAI Answer: {answer}")

if __name__ == '__main__':
    example_analysis()
