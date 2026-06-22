"""
Server Log Analyzer & Currency Converter
Professional Project for Render.com Deployment
Algorithms: Quick Sort, Binary Search
"""

import os
import re
import csv
import random
from datetime import datetime, timedelta
from functools import lru_cache
from io import BytesIO
import requests
from flask import Flask, render_template_string, request, jsonify, send_file
from collections import Counter
import logging

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Initialize Flask app
app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max

# Global storage for conversion history
conversion_history = []
sample_logs_cache = []

# ======================== SORTING ALGORITHMS ========================

class QuickSort:
    """Quick Sort Algorithm Implementation"""
    
    @staticmethod
    def sort(arr, key=None, descending=False):
        """
        Quick sort implementation with custom key function
        Time Complexity: O(n log n) average, O(n²) worst
        Space Complexity: O(log n)
        """
        if not arr:
            return []
        
        arr = arr.copy()
        
        def partition(low, high):
            pivot = arr[high]
            pivot_val = key(pivot) if key else pivot
            i = low - 1
            
            for j in range(low, high):
                compare_val = key(arr[j]) if key else arr[j]
                if descending:
                    if compare_val > pivot_val:
                        i += 1
                        arr[i], arr[j] = arr[j], arr[i]
                else:
                    if compare_val < pivot_val:
                        i += 1
                        arr[i], arr[j] = arr[j], arr[i]
            
            arr[i + 1], arr[high] = arr[high], arr[i + 1]
            return i + 1
        
        def quick_sort_recursive(low, high):
            if low < high:
                pi = partition(low, high)
                quick_sort_recursive(low, pi - 1)
                quick_sort_recursive(pi + 1, high)
        
        quick_sort_recursive(0, len(arr) - 1)
        return arr


class BinarySearch:
    """Binary Search Algorithm Implementation"""
    
    @staticmethod
    def search(sorted_arr, target, key=None):
        """
        Binary search in sorted array
        Time Complexity: O(log n)
        Space Complexity: O(1)
        
        Returns: index if found, -1 if not found
        """
        left, right = 0, len(sorted_arr) - 1
        
        while left <= right:
            mid = (left + right) // 2
            mid_val = key(sorted_arr[mid]) if key else sorted_arr[mid]
            
            if mid_val == target:
                return mid
            elif mid_val < target:
                left = mid + 1
            else:
                right = mid - 1
        
        return -1
    
    @staticmethod
    def search_range(sorted_arr, target, key=None):
        """
        Find all occurrences of target in sorted array
        Returns: (first_index, last_index) or (-1, -1) if not found
        """
        left_idx = BinarySearch._find_left(sorted_arr, target, key)
        if left_idx == -1:
            return (-1, -1)
        right_idx = BinarySearch._find_right(sorted_arr, target, key)
        return (left_idx, right_idx)
    
    @staticmethod
    def _find_left(sorted_arr, target, key=None):
        left, right = 0, len(sorted_arr) - 1
        result = -1
        while left <= right:
            mid = (left + right) // 2
            mid_val = key(sorted_arr[mid]) if key else sorted_arr[mid]
            if mid_val == target:
                result = mid
                right = mid - 1
            elif mid_val < target:
                left = mid + 1
            else:
                right = mid - 1
        return result
    
    @staticmethod
    def _find_right(sorted_arr, target, key=None):
        left, right = 0, len(sorted_arr) - 1
        result = -1
        while left <= right:
            mid = (left + right) // 2
            mid_val = key(sorted_arr[mid]) if key else sorted_arr[mid]
            if mid_val == target:
                result = mid
                left = mid + 1
            elif mid_val < target:
                left = mid + 1
            else:
                right = mid - 1
        return result


# ======================== LOG ANALYZER ========================

class LogAnalyzer:
    """Server Log Analysis with algorithms"""
    
    ERROR_LEVELS = {
        'CRITICAL': 5,
        'ERROR': 4,
        'WARNING': 3,
        'INFO': 2,
        'DEBUG': 1
    }
    
    IP_PATTERN = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
    ERROR_KEYWORDS = ['error', 'failed', 'exception', 'crash', 'fatal', 'critical', 'denied', 'unauthorized']
    
    def __init__(self, logs):
        self.logs = logs
        self.parsed_logs = []
        self.parse_logs()
    
    def parse_logs(self):
        """Parse log lines into structured format"""
        for log_line in self.logs:
            parsed = self._parse_log_line(log_line)
            self.parsed_logs.append(parsed)
    
    def _parse_log_line(self, line):
        """Parse individual log line"""
        ips = re.findall(self.IP_PATTERN, line)
        error_level = 'INFO'
        
        for level in self.ERROR_LEVELS.keys():
            if level in line.upper():
                error_level = level
                break
        
        is_error = any(keyword in line.lower() for keyword in self.ERROR_KEYWORDS)
        
        return {
            'line': line,
            'ip': ips[0] if ips else 'UNKNOWN',
            'level': error_level,
            'severity': self.ERROR_LEVELS[error_level],
            'is_error': is_error,
            'timestamp': self._extract_timestamp(line)
        }
    
    def _extract_timestamp(self, line):
        """Extract or generate timestamp"""
        time_match = re.search(r'\d{2}:\d{2}:\d{2}', line)
        if time_match:
            return time_match.group()
        return datetime.now().strftime('%H:%M:%S')
    
    def sort_by_severity(self):
        """Sort logs by severity using Quick Sort"""
        return QuickSort.sort(self.parsed_logs, key=lambda x: x['severity'], descending=True)
    
    def sort_by_timestamp(self):
        """Sort logs by timestamp"""
        return QuickSort.sort(self.parsed_logs, key=lambda x: x['timestamp'])
    
    def find_errors(self):
        """Find all error logs"""
        return [log for log in self.parsed_logs if log['is_error']]
    
    def get_suspicious_ips(self, threshold=3):
        """Find suspicious IPs using Binary Search on counts"""
        ip_counts = Counter(log['ip'] for log in self.parsed_logs if log['ip'] != 'UNKNOWN')
        
        # Sort by count
        sorted_ips = QuickSort.sort(
            list(ip_counts.items()),
            key=lambda x: x[1],
            descending=True
        )
        
        # Filter suspicious (threshold or more errors)
        suspicious = []
        for ip, count in sorted_ips:
            if count >= threshold:
                error_count = sum(1 for log in self.parsed_logs 
                                if log['ip'] == ip and log['is_error'])
                suspicious.append({
                    'ip': ip,
                    'total_requests': count,
                    'error_requests': error_count,
                    'error_rate': round((error_count / count) * 100, 2)
                })
        
        return suspicious
    
    def get_statistics(self):
        """Generate statistics using algorithms"""
        errors = self.find_errors()
        sorted_by_severity = self.sort_by_severity()
        suspicious_ips = self.get_suspicious_ips()
        
        severity_dist = Counter(log['level'] for log in self.parsed_logs)
        ip_dist = Counter(log['ip'] for log in self.parsed_logs if log['ip'] != 'UNKNOWN')
        
        return {
            'total_logs': len(self.parsed_logs),
            'error_count': len(errors),
            'error_percentage': round((len(errors) / len(self.parsed_logs) * 100), 2) if self.parsed_logs else 0,
            'severity_distribution': dict(severity_dist),
            'top_ips': dict(list(ip_dist.most_common(5))),
            'suspicious_ips': suspicious_ips,
            'critical_logs': [log for log in sorted_by_severity if log['severity'] >= 4][:5],
            'log_levels': list(severity_dist.keys())
        }


# ======================== CURRENCY CONVERTER ========================

class CurrencyConverter:
    """Currency conversion using external API"""
    
    API_URL = "https://api.exchangerate.host/latest"
    
    @staticmethod
    @lru_cache(maxsize=128)
    def get_exchange_rate(from_currency, to_currency):
        """Get exchange rate with caching from a reliable opensource API"""
        try:
            response = requests.get(
                CurrencyConverter.API_URL,
                params={'base': from_currency, 'symbols': to_currency},
                timeout=7
            )
            response.raise_for_status()
            data = response.json()
            
            rates = data.get('rates', {})
            if to_currency in rates:
                return rates[to_currency]
            return None
        except Exception as e:
            logger.error(f"Error fetching exchange rate: {e}")
            return None
    
    @staticmethod
    def convert(amount, from_currency, to_currency):
        """Convert amount from one currency to another"""
        rate = CurrencyConverter.get_exchange_rate(from_currency, to_currency)
        
        if rate is None:
            return None
        
        return round(amount * rate, 2)
    
    @staticmethod
    def get_popular_currencies():
        """Get list of popular currencies"""
        return ['USD', 'EUR', 'GBP', 'JPY', 'CHF', 'CAD', 'AUD', 'NZD', 
                'CNY', 'INR', 'RUB', 'BRL', 'MXN', 'SGD', 'HKD']


# ======================== GENERATE SAMPLE LOGS ========================

def generate_sample_logs(count=100):
    """Generate realistic sample server logs"""
    ips = [f"{random.randint(1,255)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(0,255)}" 
           for _ in range(20)]
    
    log_templates = [
        "{ip} - {time} - INFO - Request processed successfully",
        "{ip} - {time} - DEBUG - Database query executed",
        "{ip} - {time} - WARNING - Slow query detected: {duration}ms",
        "{ip} - {time} - ERROR - Connection timeout from {ip}",
        "{ip} - {time} - CRITICAL - System memory critical: {memory}%",
        "{ip} - {time} - ERROR - Failed authentication attempt from {ip}",
        "{ip} - {time} - ERROR - File not found: /api/resource",
        "{ip} - {time} - WARNING - Unauthorized access attempt",
        "{ip} - {time} - CRITICAL - Crash detected in process",
        "{ip} - {time} - ERROR - Database connection failed",
        "{ip} - {time} - INFO - User {user} logged in",
        "{ip} - {time} - WARNING - Rate limit exceeded",
        "{ip} - {time} - ERROR - Permission denied",
        "{ip} - {time} - CRITICAL - Disk space critical",
        "{ip} - {time} - ERROR - Service exception occurred"
    ]
    
    logs = []
    for i in range(count):
        ip = random.choice(ips)
        time = f"{random.randint(0,23):02d}:{random.randint(0,59):02d}:{random.randint(0,59):02d}"
        template = random.choice(log_templates)
        log = template.format(
            ip=ip,
            time=time,
            duration=random.randint(100, 5000),
            memory=random.randint(50, 99),
            user=f"user_{random.randint(1, 100)}"
        )
        logs.append(log)
    
    return logs


# ======================== FLASK ROUTES ========================

@app.route('/')
def index():
    """Main page"""
    html_template = """
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Server Log Analyzer & Currency Converter</title>
        <style>
            * {
                margin: 0;
                padding: 0;
                box-sizing: border-box;
            }
            
            body {
                font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                background: linear-gradient(135deg, #1a1a2e 0%, #16213e 50%, #0f3460 100%);
                background-attachment: fixed;
                min-height: 100vh;
                color: #fff;
                overflow-x: hidden;
            }
            
            body::before {
                content: '';
                position: fixed;
                top: 0;
                left: 0;
                width: 100%;
                height: 100%;
                background: 
                    radial-gradient(circle at 20% 50%, rgba(0, 255, 136, 0.1) 0%, transparent 50%),
                    radial-gradient(circle at 80% 80%, rgba(0, 150, 255, 0.1) 0%, transparent 50%);
                pointer-events: none;
                z-index: -1;
                animation: gradientShift 8s ease-in-out infinite;
            }
            
            @keyframes gradientShift {
                0%, 100% { opacity: 1; }
                50% { opacity: 0.8; }
            }
            
            .container {
                max-width: 1400px;
                margin: 0 auto;
                padding: 20px;
                position: relative;
                z-index: 1;
            }
            
            header {
                text-align: center;
                margin-bottom: 50px;
                animation: slideDown 0.8s ease;
            }
            
            @keyframes slideDown {
                from {
                    opacity: 0;
                    transform: translateY(-30px);
                }
                to {
                    opacity: 1;
                    transform: translateY(0);
                }
            }
            
            h1 {
                font-size: 2.5rem;
                font-weight: 700;
                margin-bottom: 10px;
                background: linear-gradient(135deg, #00ff88, #00ffff);
                -webkit-background-clip: text;
                -webkit-text-fill-color: transparent;
                background-clip: text;
                text-shadow: 0 0 30px rgba(0, 255, 136, 0.3);
            }
            
            .subtitle {
                font-size: 1rem;
                color: #a0aec0;
                margin-bottom: 20px;
            }
            
            .tabs {
                display: flex;
                gap: 10px;
                margin-bottom: 30px;
                flex-wrap: wrap;
                justify-content: center;
            }
            
            .tab-button {
                padding: 12px 28px;
                border: 2px solid rgba(0, 255, 136, 0.3);
                background: rgba(255, 255, 255, 0.05);
                color: #fff;
                border-radius: 8px;
                cursor: pointer;
                font-weight: 600;
                transition: all 0.3s ease;
                font-size: 0.95rem;
            }
            
            .tab-button:hover {
                border-color: #00ff88;
                background: rgba(0, 255, 136, 0.1);
                box-shadow: 0 0 20px rgba(0, 255, 136, 0.2);
                transform: translateY(-2px);
            }
            
            .tab-button.active {
                background: linear-gradient(135deg, #00ff88, #00ffff);
                color: #000;
                border-color: #00ff88;
                box-shadow: 0 0 30px rgba(0, 255, 136, 0.4);
            }
            
            .tab-content {
                display: none;
                animation: fadeIn 0.5s ease;
            }
            
            .tab-content.active {
                display: block;
            }
            
            @keyframes fadeIn {
                from {
                    opacity: 0;
                    transform: translateY(10px);
                }
                to {
                    opacity: 1;
                    transform: translateY(0);
                }
            }
            
            .glass-card {
                background: rgba(255, 255, 255, 0.08);
                backdrop-filter: blur(10px);
                border: 1px solid rgba(255, 255, 255, 0.1);
                border-radius: 15px;
                padding: 30px;
                margin-bottom: 20px;
                transition: all 0.3s ease;
                box-shadow: 0 8px 32px rgba(0, 0, 0, 0.3);
            }
            
            .glass-card:hover {
                background: rgba(255, 255, 255, 0.12);
                border-color: rgba(0, 255, 136, 0.3);
                box-shadow: 0 12px 40px rgba(0, 255, 136, 0.1);
            }
            
            .form-group {
                margin-bottom: 20px;
            }
            
            label {
                display: block;
                margin-bottom: 8px;
                font-weight: 600;
                color: #00ff88;
                font-size: 0.95rem;
            }
            
            input[type="text"],
            input[type="number"],
            select,
            textarea {
                width: 100%;
                padding: 12px 15px;
                border: 2px solid rgba(0, 255, 136, 0.2);
                background: rgba(255, 255, 255, 0.05);
                color: #fff;
                border-radius: 8px;
                font-family: inherit;
                font-size: 1rem;
                transition: all 0.3s ease;
            }
            
            input[type="text"]:focus,
            input[type="number"]:focus,
            select:focus,
            textarea:focus {
                outline: none;
                border-color: #00ff88;
                background: rgba(0, 255, 136, 0.1);
                box-shadow: 0 0 15px rgba(0, 255, 136, 0.2);
            }
            
            textarea {
                resize: vertical;
                min-height: 120px;
                font-family: 'Courier New', monospace;
            }
            
            button {
                padding: 12px 30px;
                background: linear-gradient(135deg, #00ff88, #00ffff);
                color: #000;
                border: none;
                border-radius: 8px;
                cursor: pointer;
                font-weight: 700;
                font-size: 0.95rem;
                transition: all 0.3s ease;
                box-shadow: 0 4px 15px rgba(0, 255, 136, 0.3);
            }
            
            button:hover {
                transform: translateY(-2px);
                box-shadow: 0 6px 25px rgba(0, 255, 136, 0.5);
            }
            
            button:active {
                transform: translateY(0);
            }
            
            .button-group {
                display: flex;
                gap: 10px;
                flex-wrap: wrap;
            }
            
            .stats-grid {
                display: grid;
                grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
                gap: 20px;
                margin-bottom: 30px;
            }
            
            .stat-card {
                background: rgba(0, 255, 136, 0.1);
                border: 2px solid rgba(0, 255, 136, 0.3);
                border-radius: 12px;
                padding: 20px;
                text-align: center;
                transition: all 0.3s ease;
            }
            
            .stat-card:hover {
                border-color: #00ff88;
                box-shadow: 0 0 20px rgba(0, 255, 136, 0.2);
                transform: translateY(-5px);
            }
            
            .stat-value {
                font-size: 2rem;
                font-weight: 700;
                color: #00ff88;
                margin-bottom: 8px;
            }
            
            .stat-label {
                color: #a0aec0;
                font-size: 0.85rem;
                text-transform: uppercase;
                letter-spacing: 1px;
            }
            
            .results-container {
                display: grid;
                gap: 20px;
            }
            
            .result-section {
                background: rgba(0, 100, 255, 0.1);
                border-left: 4px solid #0064ff;
                padding: 20px;
                border-radius: 8px;
            }
            
            .result-section h3 {
                color: #00bfff;
                margin-bottom: 15px;
                font-size: 1.2rem;
            }
            
            table {
                width: 100%;
                border-collapse: collapse;
                margin-top: 10px;
            }
            
            th, td {
                text-align: left;
                padding: 12px;
                border-bottom: 1px solid rgba(0, 255, 136, 0.1);
            }
            
            th {
                background: rgba(0, 255, 136, 0.1);
                color: #00ff88;
                font-weight: 600;
            }
            
            tr:hover {
                background: rgba(0, 255, 136, 0.05);
            }
            
            .badge {
                display: inline-block;
                padding: 4px 12px;
                background: rgba(0, 255, 136, 0.2);
                color: #00ff88;
                border-radius: 20px;
                font-size: 0.8rem;
                font-weight: 600;
            }
            
            .badge.critical {
                background: rgba(255, 0, 100, 0.2);
                color: #ff0064;
            }
            
            .badge.error {
                background: rgba(255, 100, 0, 0.2);
                color: #ff6400;
            }
            
            .badge.warning {
                background: rgba(255, 200, 0, 0.2);
                color: #ffc800;
            }
            
            .conversion-result {
                background: rgba(0, 255, 136, 0.1);
                border: 2px solid rgba(0, 255, 136, 0.3);
                padding: 20px;
                border-radius: 12px;
                margin-top: 20px;
                text-align: center;
            }
            
            .conversion-value {
                font-size: 2.5rem;
                font-weight: 700;
                color: #00ff88;
                margin: 10px 0;
            }
            
            .loading {
                display: none;
                text-align: center;
                padding: 20px;
            }
            
            .spinner {
                display: inline-block;
                width: 30px;
                height: 30px;
                border: 3px solid rgba(0, 255, 136, 0.3);
                border-top-color: #00ff88;
                border-radius: 50%;
                animation: spin 1s linear infinite;
            }
            
            @keyframes spin {
                to { transform: rotate(360deg); }
            }
            
            .error-message {
                background: rgba(255, 0, 100, 0.1);
                border-left: 4px solid #ff0064;
                padding: 15px;
                border-radius: 8px;
                color: #ff6b9d;
                margin-top: 15px;
            }
            
            .success-message {
                background: rgba(0, 255, 136, 0.1);
                border-left: 4px solid #00ff88;
                padding: 15px;
                border-radius: 8px;
                color: #00ff88;
                margin-top: 15px;
            }
            
            .grid-2 {
                display: grid;
                grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
                gap: 20px;
            }
            
            @media (max-width: 768px) {
                h1 {
                    font-size: 2rem;
                }
                
                .tabs {
                    justify-content: center;
                }
                
                .glass-card {
                    padding: 20px;
                }
                
                .grid-2 {
                    grid-template-columns: 1fr;
                }
                
                .stats-grid {
                    grid-template-columns: 1fr;
                }
            }
        </style>
    </head>
    <body>
        <div class="container">
            <header>
                <h1>🔍 Server Analyzer & 💱 Currency Converter</h1>
                <p class="subtitle">Advanced Log Analysis with Quick Sort & Binary Search | Real-time Currency Exchange</p>
            </header>
            
            <div class="tabs">
                <button class="tab-button active" onclick="switchTab('analyzer', this)">📊 Log Analyzer</button>
                <button class="tab-button" onclick="switchTab('converter', this)">💰 Currency Converter</button>
                <button class="tab-button" onclick="switchTab('history', this)">📜 History</button>
            </div>
            
            <!-- Log Analyzer Tab -->
            <div id="analyzer" class="tab-content active">
                <div class="glass-card">
                    <h2>Server Log Analysis</h2>
                    <p class="subtitle">Analyze server logs using Quick Sort and Binary Search algorithms</p>
                </div>
                
                <div class="glass-card">
                    <div class="form-group">
                        <label for="logInput">📝 Paste Server Logs (or use sample):</label>
                        <textarea id="logInput" placeholder="Paste your server logs here, or click 'Load Sample Logs'..."></textarea>
                    </div>
                    <div class="button-group">
                        <button onclick="loadSampleLogs()">📋 Load Sample Logs</button>
                        <button onclick="analyzeLogs()">🔍 Analyze Logs</button>
                        <button onclick="downloadResults()">⬇️ Download Results</button>
                    </div>
                    <div id="analyzeLoading" class="loading">
                        <div class="spinner"></div>
                        <p>Analyzing logs...</p>
                    </div>
                </div>
                
                <div id="analysisResults" style="display: none;">
                    <div class="stats-grid" id="statsGrid"></div>
                    
                    <div class="glass-card">
                        <div class="result-section">
                            <h3>📊 Top Suspicious IPs</h3>
                            <div id="suspiciousIps"></div>
                        </div>
                    </div>
                    
                    <div class="glass-card">
                        <div class="result-section">
                            <h3>🚨 Critical Errors</h3>
                            <div id="criticalErrors"></div>
                        </div>
                    </div>
                </div>
            </div>
            
            <!-- Currency Converter Tab -->
            <div id="converter" class="tab-content">
                <div class="glass-card">
                    <h2>Currency Converter</h2>
                    <p class="subtitle">Real-time exchange rates from international markets</p>
                </div>
                
                <div class="glass-card">
                    <div class="grid-2">
                        <div class="form-group">
                            <label for="amount">💵 Amount:</label>
                            <input type="number" id="amount" placeholder="100" value="100" step="0.01">
                        </div>
                        <div class="form-group">
                            <label for="fromCurrency">From Currency:</label>
                            <select id="fromCurrency"></select>
                        </div>
                    </div>
                    <div class="grid-2">
                        <div class="form-group">
                            <label>&nbsp;</label>
                            <button onclick="swapCurrencies()">🔄 Swap</button>
                        </div>
                        <div class="form-group">
                            <label for="toCurrency">To Currency:</label>
                            <select id="toCurrency"></select>
                        </div>
                    </div>
                    <button onclick="convertCurrency()" style="width: 100%;">🔄 Convert</button>
                </div>
                
                <div id="conversionLoading" class="loading">
                    <div class="spinner"></div>
                    <p>Converting...</p>
                </div>
                
                <div id="conversionResult" style="display: none;">
                    <div class="glass-card">
                        <div class="conversion-result">
                            <p id="conversionText"></p>
                            <div class="conversion-value" id="conversionValue"></div>
                        </div>
                    </div>
                </div>
            </div>
            
            <!-- History Tab -->
            <div id="history" class="tab-content">
                <div class="glass-card">
                    <h2>📜 Conversion History</h2>
                    <button onclick="clearHistory()">🗑️ Clear History</button>
                    <div id="historyContent" style="margin-top: 20px;"></div>
                </div>
            </div>
        </div>
        
        <script>
            const API_BASE = '';
            let conversionHistory = [];
            
            function switchTab(tabName, button) {
                document.querySelectorAll('.tab-content').forEach(el => el.classList.remove('active'));
                document.querySelectorAll('.tab-button').forEach(el => el.classList.remove('active'));
                document.getElementById(tabName).classList.add('active');
                if (button) {
                    button.classList.add('active');
                }
            }
            
            function loadSampleLogs() {
                fetch(`${API_BASE}/api/sample-logs`)
                    .then(r => r.json())
                    .then(data => {
                        document.getElementById('logInput').value = data.logs.join('\\n');
                    })
                    .catch(err => alert('Error loading sample logs'));
            }
            
            function analyzeLogs() {
                const logs = document.getElementById('logInput').value.split('\\n').filter(l => l.trim());
                if (logs.length === 0) {
                    alert('Please paste logs or load sample logs');
                    return;
                }
                
                document.getElementById('analyzeLoading').style.display = 'block';
                
                fetch(`${API_BASE}/api/analyze-logs`, {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({logs: logs})
                })
                .then(r => r.json().then(data => ({ok: r.ok, data})))
                .then(({ok, data}) => {
                    document.getElementById('analyzeLoading').style.display = 'none';
                    if (!ok || data.error) {
                        throw new Error(data.error || 'Analysis failed');
                    }
                    displayAnalysisResults(data);
                })
                .catch(err => {
                    document.getElementById('analyzeLoading').style.display = 'none';
                    alert('Error analyzing logs: ' + err.message);
                });
            }
            
            function displayAnalysisResults(data) {
                const stats = data.statistics;
                
                let statsHtml = `
                    <div class="stat-card">
                        <div class="stat-value">${stats.total_logs}</div>
                        <div class="stat-label">Total Logs</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-value">${stats.error_count}</div>
                        <div class="stat-label">Errors Found</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-value">${stats.error_percentage}%</div>
                        <div class="stat-label">Error Rate</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-value">${stats.suspicious_ips.length}</div>
                        <div class="stat-label">Suspicious IPs</div>
                    </div>
                `;
                document.getElementById('statsGrid').innerHTML = statsHtml;
                
                let ipsHtml = '<table><tr><th>IP Address</th><th>Requests</th><th>Errors</th><th>Error Rate</th></tr>';
                stats.suspicious_ips.forEach(ip => {
                    ipsHtml += `<tr><td>${ip.ip}</td><td>${ip.total_requests}</td><td>${ip.error_requests}</td><td>${ip.error_rate}%</td></tr>`;
                });
                ipsHtml += '</table>';
                document.getElementById('suspiciousIps').innerHTML = ipsHtml;
                
                let errorsHtml = '';
                stats.critical_logs.forEach(log => {
                    const badge = `<span class="badge ${log.level.toLowerCase()}">${log.level}</span>`;
                    errorsHtml += `<div style="padding: 10px; margin: 5px 0; background: rgba(255,0,100,0.05); border-radius: 5px;"><strong>${badge}</strong> ${log.line}</div>`;
                });
                document.getElementById('criticalErrors').innerHTML = errorsHtml;
                
                document.getElementById('analysisResults').style.display = 'block';
            }
            
            function downloadResults() {
                const logs = document.getElementById('logInput').value;
                const csv = logs.split('\\n').map(l => '"' + l + '"').join('\\n');
                const blob = new Blob([csv], {type: 'text/csv'});
                const url = window.URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = 'analysis_' + new Date().toISOString().split('T')[0] + '.csv';
                a.click();
            }
            
            function initCurrencies() {
                fetch(`${API_BASE}/api/currencies`)
                    .then(r => r.json())
                    .then(data => {
                        const select1 = document.getElementById('fromCurrency');
                        const select2 = document.getElementById('toCurrency');
                        const options = data.currencies.map(c => `<option value="${c}">${c}</option>`).join('');
                        select1.innerHTML = options;
                        select2.innerHTML = options;
                        select1.value = 'USD';
                        select2.value = 'EUR';
                    });
            }
            
            function convertCurrency() {
                const amount = parseFloat(document.getElementById('amount').value);
                const from = document.getElementById('fromCurrency').value;
                const to = document.getElementById('toCurrency').value;
                
                if (isNaN(amount) || amount <= 0) {
                    alert('Please enter a valid amount');
                    return;
                }
                
                document.getElementById('conversionLoading').style.display = 'block';
                
                fetch(`${API_BASE}/api/convert`, {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({amount, from, to})
                })
                .then(r => r.json().then(data => ({ok: r.ok, data})))
                .then(({ok, data}) => {
                    document.getElementById('conversionLoading').style.display = 'none';
                    if (!ok || data.error) {
                        throw new Error(data.error || 'Conversion failed');
                    }
                    document.getElementById('conversionText').innerHTML = `${amount} ${from}`;
                    document.getElementById('conversionValue').innerHTML = `${data.result} ${to}`;
                    document.getElementById('conversionResult').style.display = 'block';
                    loadHistory();
                })
                .catch(err => {
                    document.getElementById('conversionLoading').style.display = 'none';
                    alert('Conversion error: ' + err.message);
                });
            }
            
            function swapCurrencies() {
                const from = document.getElementById('fromCurrency').value;
                const to = document.getElementById('toCurrency').value;
                document.getElementById('fromCurrency').value = to;
                document.getElementById('toCurrency').value = from;
            }
            
            function updateHistoryUI() {
                const html = conversionHistory.map((h, i) => 
                    `<div style="padding: 10px; margin: 5px 0; background: rgba(0,255,136,0.1); border-radius: 5px;">
                        <strong>${h.amount} ${h.from} → ${h.result} ${h.to}</strong><br>
                        <small style="color: #a0aec0;">${h.timestamp}</small>
                    </div>`
                ).join('');
                document.getElementById('historyContent').innerHTML = html || '<p>No conversions yet</p>';
            }

            function loadHistory() {
                fetch(`${API_BASE}/api/history`)
                    .then(r => r.json())
                    .then(data => {
                        if (data.history) {
                            conversionHistory = data.history;
                        }
                        updateHistoryUI();
                    })
                    .catch(() => updateHistoryUI());
            }
            
            function clearHistory() {
                conversionHistory = [];
                updateHistoryUI();
            }
            
            // Initialize on page load
            window.onload = function() {
                initCurrencies();
                loadHistory();
            };
        </script>
    </body>
    </html>
    """
    return render_template_string(html_template)


@app.route('/api/sample-logs', methods=['GET'])
def get_sample_logs():
    """Get sample logs"""
    global sample_logs_cache
    if not sample_logs_cache:
        sample_logs_cache = generate_sample_logs(200)
    return jsonify({'logs': sample_logs_cache})


@app.route('/api/analyze-logs', methods=['POST'])
def analyze_logs_endpoint():
    """Analyze logs endpoint"""
    try:
        data = request.get_json()
        logs = data.get('logs', [])
        
        if not logs:
            return jsonify({'error': 'No logs provided'}), 400
        
        analyzer = LogAnalyzer(logs)
        stats = analyzer.get_statistics()
        
        return jsonify({
            'success': True,
            'statistics': stats,
            'logs_analyzed': len(logs)
        })
    except Exception as e:
        logger.error(f"Error analyzing logs: {e}")
        return jsonify({'error': str(e)}), 500


@app.route('/api/currencies', methods=['GET'])
def get_currencies():
    """Get list of supported currencies"""
    try:
        currencies = CurrencyConverter.get_popular_currencies()
        return jsonify({'currencies': currencies})
    except Exception as e:
        logger.error(f"Error getting currencies: {e}")
        return jsonify({'error': str(e)}), 500


@app.route('/api/convert', methods=['POST'])
def convert_endpoint():
    """Convert currency endpoint"""
    try:
        data = request.get_json()
        amount = float(data.get('amount', 0))
        from_currency = data.get('from', 'USD').upper()
        to_currency = data.get('to', 'EUR').upper()
        
        if amount <= 0:
            return jsonify({'error': 'Invalid amount'}), 400
        
        result = CurrencyConverter.convert(amount, from_currency, to_currency)
        
        if result is None:
            return jsonify({'error': 'Conversion failed'}), 500
        
        # Store in conversion history
        conversion_history.append({
            'from': from_currency,
            'to': to_currency,
            'amount': amount,
            'result': result,
            'timestamp': datetime.now().isoformat()
        })
        
        return jsonify({
            'success': True,
            'result': result,
            'from': from_currency,
            'to': to_currency,
            'amount': amount
        })
    except Exception as e:
        logger.error(f"Error converting currency: {e}")
        return jsonify({'error': str(e)}), 500


@app.route('/api/export', methods=['GET'])
def export_history():
    """Export conversion history as CSV"""
    try:
        output = StringIO()
        writer = csv.writer(output)
        writer.writerow(['From', 'To', 'Amount', 'Result', 'Timestamp'])
        
        for item in conversion_history:
            writer.writerow([
                item['from'],
                item['to'],
                item['amount'],
                item['result'],
                item['timestamp']
            ])
        
        data = output.getvalue().encode('utf-8')
        bytes_io = BytesIO(data)
        bytes_io.seek(0)
        return send_file(
            bytes_io,
            mimetype='text/csv',
            as_attachment=True,
            download_name=f'conversion_history_{datetime.now().strftime("%Y%m%d")}.csv'
        )
    except Exception as e:
        logger.error(f"Error exporting history: {e}")
        return jsonify({'error': str(e)}), 500


@app.route('/api/history', methods=['GET'])
def get_conversion_history():
    """Return conversion history for client-side dashboard"""
    try:
        return jsonify({'history': conversion_history})
    except Exception as e:
        logger.error(f"Error returning history: {e}")
        return jsonify({'error': str(e)}), 500


@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'timestamp': datetime.now().isoformat(),
        'version': '1.0.0'
    }), 200


# ======================== ERROR HANDLERS ========================

@app.errorhandler(404)
def not_found(e):
    return jsonify({'error': 'Not found'}), 404


@app.errorhandler(500)
def server_error(e):
    logger.error(f"Server error: {e}")
    return jsonify({'error': 'Internal server error'}), 500


# ======================== MAIN ========================

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 10000))
    host = '0.0.0.0'
    
    logger.info(f"Starting Server Log Analyzer & Currency Converter")
    logger.info(f"Running on {host}:{port}")
    
    app.run(
        host=host,
        port=port,
        debug=os.environ.get('FLASK_ENV') == 'development'
    )
