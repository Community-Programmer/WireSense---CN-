"""
Flask API for WireSense AI
Provides REST endpoints for PCAP analysis
"""
from flask import Flask, request, jsonify, send_file
from flask_cors import CORS
from werkzeug.utils import secure_filename
from pathlib import Path
import os
import logging
from typing import Dict
import json

from wiresense_ai.analyzer import NetworkAnalyzer

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)
CORS(app)

# Configuration - Use absolute paths from project root
PROJECT_ROOT = Path(__file__).parent.parent.parent
UPLOAD_FOLDER = PROJECT_ROOT / 'uploads'
REPORTS_FOLDER = PROJECT_ROOT / 'reports'
OUTPUT_FOLDER = PROJECT_ROOT / 'output'

UPLOAD_FOLDER.mkdir(exist_ok=True, parents=True)
REPORTS_FOLDER.mkdir(exist_ok=True, parents=True)
OUTPUT_FOLDER.mkdir(exist_ok=True, parents=True)

ALLOWED_EXTENSIONS = {'pcap', 'pcapng', 'cap'}

app.config['UPLOAD_FOLDER'] = str(UPLOAD_FOLDER)
app.config['MAX_CONTENT_LENGTH'] = 500 * 1024 * 1024  # 500MB max file size

# Global analyzer instance
analyzer: NetworkAnalyzer = None
current_analysis: Dict = {}


def allowed_file(filename: str) -> bool:
    """Check if file extension is allowed"""
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


@app.route('/api/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'service': 'WireSense AI',
        'version': '1.0.0',
    })


@app.route('/api/upload', methods=['POST'])
def upload_pcap():
    """Upload a PCAP file for analysis"""
    try:
        if 'file' not in request.files:
            return jsonify({'error': 'No file provided'}), 400
        
        file = request.files['file']
        
        if file.filename == '':
            return jsonify({'error': 'No file selected'}), 400
        
        if not allowed_file(file.filename):
            return jsonify({'error': 'Invalid file type. Please upload .pcap, .pcapng, or .cap files'}), 400
        
        # Save file
        filename = secure_filename(file.filename)
        filepath = UPLOAD_FOLDER / filename
        file.save(str(filepath))
        
        logger.info(f"File uploaded successfully: {filename}")
        
        return jsonify({
            'success': True,
            'filename': filename,
            'filepath': str(filepath),
            'message': 'File uploaded successfully',
        })
        
    except Exception as e:
        logger.error(f"Error uploading file: {e}")
        return jsonify({'error': str(e)}), 500


@app.route('/api/analyze', methods=['POST'])
def analyze():
    """Start PCAP analysis"""
    global analyzer, current_analysis
    
    try:
        data = request.get_json()
        
        if not data or 'filename' not in data:
            return jsonify({'error': 'Filename is required'}), 400
        
        filename = data['filename']
        filepath = UPLOAD_FOLDER / filename
        
        if not filepath.exists():
            return jsonify({'error': 'File not found'}), 404
        
        # Get optional parameters
        max_packets = data.get('max_packets', None)
        enable_ai = data.get('enable_ai', True)
        groq_api_key = data.get('groq_api_key', os.getenv('GROQ_API_KEY'))
        
        # Initialize analyzer
        logger.info(f"Starting analysis of {filename}")
        analyzer = NetworkAnalyzer(
            output_dir=str(OUTPUT_FOLDER),
            enable_ai=enable_ai,
            groq_api_key=groq_api_key
        )
        
        # Run analysis
        results = analyzer.analyze_pcap(str(filepath), max_packets=max_packets)
        current_analysis = results
        
        # Generate reports
        report_paths = analyzer.generate_reports()
        
        return jsonify({
            'success': True,
            'message': 'Analysis completed successfully',
            'summary': {
                'total_packets': results['metadata']['total_packets_analyzed'],
                'protocols_detected': len(results['protocol']['protocol_summary'].get('protocols', {})),
                'anomalies_found': results['anomalies']['total_anomalies'],
                'critical_issues': results['anomalies']['by_severity'].get('critical', 0),
            },
            'reports': report_paths,
        })
        
    except Exception as e:
        logger.error(f"Error during analysis: {e}", exc_info=True)
        return jsonify({'error': str(e)}), 500


@app.route('/api/results', methods=['GET'])
def get_results():
    """Get analysis results"""
    if not current_analysis:
        return jsonify({'error': 'No analysis results available'}), 404
    
    return jsonify({
        'success': True,
        'results': current_analysis,
    })


@app.route('/api/results/summary', methods=['GET'])
def get_summary():
    """Get analysis summary"""
    if not current_analysis:
        return jsonify({'error': 'No analysis results available'}), 404
    
    summary = {
        'metadata': current_analysis.get('metadata', {}),
        'protocol_summary': current_analysis.get('protocol', {}).get('protocol_summary', {}),
        'tcp_summary': current_analysis.get('tcp', {}).get('summary', {}),
        'dns_summary': current_analysis.get('dns', {}).get('summary', {}),
        'http_summary': current_analysis.get('http', {}).get('summary', {}),
        'tls_summary': current_analysis.get('tls', {}).get('summary', {}),
        'anomaly_summary': current_analysis.get('anomalies', {}).get('by_severity', {}),
        'ai_summary': current_analysis.get('ai', {}).get('executive_summary', None),
    }
    
    return jsonify({
        'success': True,
        'summary': summary,
    })


@app.route('/api/results/anomalies', methods=['GET'])
def get_anomalies():
    """Get detected anomalies"""
    if not current_analysis:
        return jsonify({'error': 'No analysis results available'}), 404
    
    severity = request.args.get('severity', None)
    
    anomalies_data = current_analysis.get('anomalies', {})
    
    if severity:
        anomalies = anomalies_data.get('anomalies', {}).get(severity, [])
    else:
        anomalies = anomalies_data.get('all_anomalies', [])
    
    return jsonify({
        'success': True,
        'total': len(anomalies),
        'anomalies': anomalies,
    })


@app.route('/api/results/protocols', methods=['GET'])
def get_protocols():
    """Get protocol statistics"""
    if not current_analysis:
        return jsonify({'error': 'No analysis results available'}), 404
    
    protocol_data = current_analysis.get('protocol', {})
    
    return jsonify({
        'success': True,
        'protocol_data': protocol_data,
    })


@app.route('/api/chat', methods=['POST'])
def chat():
    """Chat with AI about the analysis"""
    global analyzer
    
    if not analyzer:
        return jsonify({'error': 'No analyzer initialized. Please run an analysis first.'}), 400
    
    data = request.get_json()
    
    if not data or 'question' not in data:
        return jsonify({'error': 'Question is required'}), 400
    
    question = data['question']
    
    try:
        answer = analyzer.ask_question(question)
        
        return jsonify({
            'success': True,
            'question': question,
            'answer': answer,
        })
        
    except Exception as e:
        logger.error(f"Error in chat: {e}")
        return jsonify({'error': str(e)}), 500


@app.route('/api/report/html', methods=['GET'])
def download_html_report():
    """Download HTML report"""
    if not current_analysis:
        return jsonify({'error': 'No analysis results available'}), 404
    
    try:
        # Find latest HTML report in multiple possible locations
        possible_dirs = [
            OUTPUT_FOLDER / 'reports',
            REPORTS_FOLDER,
            PROJECT_ROOT / 'output' / 'reports'
        ]
        
        html_files = []
        for reports_dir in possible_dirs:
            if reports_dir.exists():
                html_files.extend(reports_dir.glob('*.html'))
        
        if not html_files:
            return jsonify({'error': 'No HTML report found'}), 404
        
        # Get the most recent file
        latest_file = max(html_files, key=lambda x: x.stat().st_mtime)
        
        return send_file(
            latest_file,
            mimetype='text/html',
            as_attachment=True,
            download_name='network_analysis_report.html'
        )
        
    except Exception as e:
        logger.error(f"Error downloading HTML report: {e}")
        return jsonify({'error': str(e)}), 500


@app.route('/api/report/json', methods=['GET'])
def download_json_report():
    """Download JSON report"""
    if not current_analysis:
        return jsonify({'error': 'No analysis results available'}), 404
    
    try:
        # Find latest JSON report in multiple possible locations
        possible_dirs = [
            OUTPUT_FOLDER / 'reports',
            REPORTS_FOLDER,
            PROJECT_ROOT / 'output' / 'reports'
        ]
        
        json_files = []
        for reports_dir in possible_dirs:
            if reports_dir.exists():
                json_files.extend(reports_dir.glob('*.json'))
        
        if not json_files:
            return jsonify({'error': 'No JSON report found'}), 404
        
        # Get the most recent file
        latest_file = max(json_files, key=lambda x: x.stat().st_mtime)
        
        return send_file(
            latest_file,
            mimetype='application/json',
            as_attachment=True,
            download_name='network_analysis_report.json'
        )
        
    except Exception as e:
        logger.error(f"Error downloading report: {e}")
        return jsonify({'error': str(e)}), 500


@app.route('/api/files/extracted', methods=['GET'])
def get_extracted_files():
    """Get list of extracted files"""
    if not current_analysis:
        return jsonify({'error': 'No analysis results available'}), 404
    
    file_data = current_analysis.get('files', {})
    
    return jsonify({
        'success': True,
        'file_data': file_data,
    })


@app.errorhandler(413)
def request_entity_too_large(error):
    """Handle file too large error"""
    return jsonify({'error': 'File too large. Maximum size is 500MB'}), 413


@app.errorhandler(500)
def internal_server_error(error):
    """Handle internal server error"""
    logger.error(f"Internal server error: {error}")
    return jsonify({'error': 'Internal server error'}), 500


def create_app():
    """Create and configure the Flask application"""
    return app


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
