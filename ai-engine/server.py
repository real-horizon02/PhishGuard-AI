"""
PhishGuard AI - Flask API Server
RESTful API for URL threat analysis.
"""

import os
import sys
from flask import Flask, request, jsonify
from flask_cors import CORS

from predict import predict_url, predict_batch


app = Flask(__name__)
CORS(app)


@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint."""
    return jsonify({
        'status': 'ok',
        'service': 'PhishGuard AI Engine',
        'version': '1.0.0'
    })


@app.route('/analyze', methods=['POST'])
def analyze_url():
    """
    Analyze a single URL for phishing threats.
    
    Request body:
    {
        "url": "http://example.com",
        "page_data": {  // optional
            "has_login_form": 0,
            "num_hidden_inputs": 0,
            ...
        }
    }
    """
    data = request.get_json()
    
    if not data or 'url' not in data:
        return jsonify({'error': 'Missing "url" field in request body'}), 400
    
    url = data['url']
    page_data = data.get('page_data', None)
    
    try:
        result = predict_url(url, page_data)
        return jsonify(result)
    except FileNotFoundError as e:
        return jsonify({'error': str(e)}), 500
    except Exception as e:
        return jsonify({'error': f'Analysis failed: {str(e)}'}), 500


@app.route('/analyze-batch', methods=['POST'])
def analyze_batch():
    """
    Analyze multiple URLs for phishing threats.
    
    Request body:
    {
        "urls": ["http://example1.com", "http://example2.com"],
        "page_data": [null, {"has_login_form": 1}]  // optional
    }
    """
    data = request.get_json()
    
    if not data or 'urls' not in data:
        return jsonify({'error': 'Missing "urls" field in request body'}), 400
    
    urls = data['urls']
    page_data_list = data.get('page_data', None)
    
    if not isinstance(urls, list) or len(urls) == 0:
        return jsonify({'error': '"urls" must be a non-empty array'}), 400
    
    if len(urls) > 100:
        return jsonify({'error': 'Maximum 100 URLs per batch request'}), 400
    
    try:
        results = predict_batch(urls, page_data_list)
        return jsonify({
            'count': len(results),
            'results': results
        })
    except FileNotFoundError as e:
        return jsonify({'error': str(e)}), 500
    except Exception as e:
        return jsonify({'error': f'Batch analysis failed: {str(e)}'}), 500


@app.route('/threat-intel/check', methods=['POST'])
def check_threat_intel():
    """
    Check a domain against local threat intelligence.
    
    Request body:
    {
        "domain": "paypal-login-secure.xyz"
    }
    """
    data = request.get_json()
    
    if not data or 'domain' not in data:
        return jsonify({'error': 'Missing "domain" field'}), 400
    
    domain = data['domain'].lower().strip()
    
    # Load blacklists
    intel_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'threat_intelligence')
    
    blacklisted = False
    matched_list = None
    
    # Check domain blacklist
    bl_path = os.path.join(intel_dir, 'blacklist_domains.txt')
    if os.path.exists(bl_path):
        with open(bl_path, 'r') as f:
            domains = {line.strip().lower() for line in f if line.strip() and not line.startswith('#')}
            if domain in domains:
                blacklisted = True
                matched_list = 'blacklist_domains'
    
    # Check keyword matches
    keyword_matches = []
    kw_path = os.path.join(intel_dir, 'phishing_keywords.txt')
    if os.path.exists(kw_path):
        with open(kw_path, 'r') as f:
            keywords = [line.strip().lower() for line in f if line.strip() and not line.startswith('#')]
            keyword_matches = [kw for kw in keywords if kw in domain]
    
    return jsonify({
        'domain': domain,
        'blacklisted': blacklisted,
        'matched_list': matched_list,
        'keyword_matches': keyword_matches,
        'suspicious': blacklisted or len(keyword_matches) >= 2
    })


if __name__ == '__main__':
    print("=" * 60)
    print("  PhishGuard AI - API Server")
    print("  Starting on http://localhost:5000")
    print("=" * 60)
    
    app.run(
        host='0.0.0.0',
        port=5000,
        debug=True
    )
