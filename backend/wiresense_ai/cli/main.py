"""
WireSense AI - Command Line Interface

Main CLI entry point for the WireSense AI network traffic analyzer.
"""

import click
import os
from pathlib import Path
from rich.console import Console
from rich.table import Table
from rich import print as rprint

console = Console()


@click.group()
@click.version_option(version="0.1.0", prog_name="WireSense AI")
def cli():
    """
    🔍 WireSense AI - AI-Powered Network Traffic Analyzer
    
    Combine Wireshark-style packet analysis with GenAI intelligence.
    """
    pass


@cli.command()
@click.argument('pcap_file', type=click.Path(exists=True))
@click.option('--enable-ai', is_flag=True, help='Enable AI-powered analysis')
@click.option('--groq-api-key', help='Groq API key for AI features')
@click.option('--max-packets', type=int, help='Maximum number of packets to analyze')
@click.option('--output-dir', type=click.Path(), default='reports', help='Output directory for reports')
def analyze(pcap_file, enable_ai, groq_api_key, max_packets, output_dir):
    """
    Analyze a PCAP file for security issues and anomalies.
    
    Example:
        wiresense analyze capture.pcap --enable-ai --groq-api-key YOUR_KEY
    """
    from wiresense_ai.analyzer import NetworkAnalyzer
    
    console.print(f"\n[bold blue]🔍 WireSense AI - Network Traffic Analyzer[/bold blue]\n")
    console.print(f"📁 Analyzing: [cyan]{pcap_file}[/cyan]")
    
    if enable_ai:
        if not groq_api_key:
            groq_api_key = os.getenv('GROQ_API_KEY')
            if not groq_api_key:
                console.print("[bold red]❌ Error: Groq API key required for AI analysis[/bold red]")
                console.print("   Use --groq-api-key or set GROQ_API_KEY environment variable")
                return
        console.print("🤖 AI Analysis: [green]Enabled[/green]")
    else:
        console.print("🤖 AI Analysis: [yellow]Disabled[/yellow]")
    
    if max_packets:
        console.print(f"📊 Packet Limit: [cyan]{max_packets:,}[/cyan]")
    else:
        console.print("📊 Packet Limit: [cyan]None (all packets)[/cyan]")
    
    console.print(f"📂 Output Directory: [cyan]{output_dir}[/cyan]\n")
    
    try:
        # Create analyzer
        with console.status("[bold green]Loading packet capture...", spinner="dots"):
            analyzer = NetworkAnalyzer(
                pcap_file=pcap_file,
                groq_api_key=groq_api_key if enable_ai else None,
                max_packets=max_packets
            )
        
        # Run analysis
        with console.status("[bold green]Analyzing network traffic...", spinner="dots"):
            results = analyzer.analyze()
        
        # Display summary
        console.print("\n[bold green]✅ Analysis Complete![/bold green]\n")
        
        summary = results.get('summary', {})
        
        table = Table(title="Analysis Summary", show_header=True, header_style="bold magenta")
        table.add_column("Metric", style="cyan", width=30)
        table.add_column("Value", justify="right", style="green")
        
        table.add_row("Total Packets", f"{summary.get('total_packets', 0):,}")
        table.add_row("Protocols Detected", str(summary.get('protocols_detected', 0)))
        table.add_row("Anomalies Found", str(summary.get('anomalies_found', 0)))
        table.add_row("Critical Issues", f"[bold red]{summary.get('critical_issues', 0)}[/bold red]")
        
        console.print(table)
        
        # Show top anomalies
        anomalies = results.get('anomalies', [])
        if anomalies:
            console.print("\n[bold yellow]⚠️  Top Anomalies:[/bold yellow]")
            for i, anomaly in enumerate(anomalies[:5], 1):
                severity = anomaly.get('severity', 'UNKNOWN')
                severity_color = {
                    'CRITICAL': 'red',
                    'HIGH': 'yellow',
                    'MEDIUM': 'blue',
                    'LOW': 'green'
                }.get(severity, 'white')
                
                console.print(f"  {i}. [{severity_color}]{severity}[/{severity_color}] - {anomaly.get('description', 'N/A')}")
        
        # Generate reports
        os.makedirs(output_dir, exist_ok=True)
        
        with console.status("[bold green]Generating reports...", spinner="dots"):
            html_path, json_path = analyzer.generate_reports(output_dir=output_dir)
        
        console.print(f"\n[bold green]📄 Reports Generated:[/bold green]")
        console.print(f"   HTML: [cyan]{html_path}[/cyan]")
        console.print(f"   JSON: [cyan]{json_path}[/cyan]")
        
        console.print("\n[bold green]🎉 Analysis completed successfully![/bold green]\n")
        
    except Exception as e:
        console.print(f"\n[bold red]❌ Error: {str(e)}[/bold red]\n")
        raise


@cli.command()
@click.option('--host', default='0.0.0.0', help='Host to bind to')
@click.option('--port', default=5000, type=int, help='Port to bind to')
@click.option('--debug', is_flag=True, help='Enable debug mode')
def serve(host, port, debug):
    """
    Start the WireSense AI API server.
    
    Example:
        wiresense serve --port 5000 --host 0.0.0.0
    """
    from wiresense_ai.api.app import create_app
    
    console.print("\n[bold blue]🚀 Starting WireSense AI API Server[/bold blue]\n")
    console.print(f"   Host: [cyan]{host}[/cyan]")
    console.print(f"   Port: [cyan]{port}[/cyan]")
    console.print(f"   Debug: [cyan]{debug}[/cyan]")
    console.print(f"\n   API URL: [bold green]http://{host if host != '0.0.0.0' else 'localhost'}:{port}[/bold green]")
    console.print(f"   Health: [bold green]http://{host if host != '0.0.0.0' else 'localhost'}:{port}/api/health[/bold green]")
    console.print("\n[yellow]Press CTRL+C to stop the server[/yellow]\n")
    
    try:
        app = create_app()
        app.run(host=host, port=port, debug=debug)
    except KeyboardInterrupt:
        console.print("\n\n[yellow]🛑 Server stopped by user[/yellow]\n")
    except Exception as e:
        console.print(f"\n[bold red]❌ Error: {str(e)}[/bold red]\n")
        raise


@cli.command()
def info():
    """
    Display WireSense AI information and system requirements.
    """
    console.print("\n[bold blue]🔍 WireSense AI - Information[/bold blue]\n")
    
    info_table = Table(show_header=False, box=None)
    info_table.add_column("Key", style="cyan", width=20)
    info_table.add_column("Value", style="white")
    
    info_table.add_row("Version", "0.1.0")
    info_table.add_row("Description", "AI-Powered Network Traffic Analyzer")
    info_table.add_row("Python", "3.12+")
    info_table.add_row("AI Provider", "Groq (Llama 3.3 70B)")
    info_table.add_row("Documentation", "See README.md and QUICKSTART.md")
    
    console.print(info_table)
    console.print()


if __name__ == '__main__':
    cli()
