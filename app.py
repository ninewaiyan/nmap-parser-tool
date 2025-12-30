from flask import Flask, render_template, request, session
import re
from collections import defaultdict
import json

app = Flask(__name__)
app.secret_key = 'nmap-hacker-parser'
app.config['SESSION_TYPE'] = 'filesystem'
app.config['SESSION_PERMANENT'] = False
app.config['PERMANENT_SESSION_LIFETIME'] = 1800  # 30 minutes

def parse_nmap_output(data):
    """Parse Nmap output with improved OS detection"""
    hosts = []
    current_host = None
    in_os_section = False
    os_lines = []
    
    lines = data.strip().splitlines()
    
    for line in lines:
        line = line.strip()
        if not line:
            continue
            
        # New host found
        if "Nmap scan report for" in line:
            if current_host:
                # Process any accumulated OS lines
                if os_lines:
                    current_host["os"] = " ".join(os_lines)
                    os_lines = []
                in_os_section = False
                hosts.append(current_host)
            
            # Extract host info
            host_text = line.replace("Nmap scan report for", "").strip()
            ip_match = re.search(r'(\d+\.\d+\.\d+\.\d+)', host_text)
            
            current_host = {
                "hostname": None,
                "ip": ip_match.group(1) if ip_match else host_text,
                "status": "unknown",
                "ports": [],
                "os": None,
                "os_details": None,
                "mac": None,
                "vendor": None
            }
            
            # Check if it's a hostname with IP
            if ip_match and '(' in host_text:
                hostname_match = re.search(r'([a-zA-Z0-9.-]+)\s*\(', host_text)
                if hostname_match:
                    current_host["hostname"] = hostname_match.group(1)
        
        # Host status
        elif current_host and ("Host is up" in line or "Up" in line):
            current_host["status"] = "up"
        elif current_host and ("Host is down" in line):
            current_host["status"] = "down"
        
        # MAC address
        elif current_host and "MAC Address:" in line:
            mac_match = re.search(r'MAC Address: ([0-9A-F:]+) \((.*?)\)', line)
            if mac_match:
                current_host["mac"] = mac_match.group(1)
                current_host["vendor"] = mac_match.group(2)
        
        # OS detection section starts
        elif current_host and ("OS details:" in line or "Running:" in line or 
                              "Aggressive OS guesses:" in line or "OS:" in line):
            in_os_section = True
            os_lines.append(line)
        
        # Continue OS lines (indented or continuation lines)
        elif current_host and in_os_section and (line.startswith(' ') or line.startswith('\t') or 
                                               "No exact OS matches" in line or 
                                               "OS CPE:" in line or 
                                               re.match(r'^\d+/\d+\s+%', line)):
            os_lines.append(line)
        
        # End of OS section
        elif current_host and in_os_section and ("Network Distance:" in line or 
                                               "Service Info:" in line or
                                               "TRACEROUTE" in line or
                                               "Uptime guess:" in line or
                                               "IP ID Sequence Generation:" in line):
            in_os_section = False
            if os_lines:
                current_host["os"] = " ".join(os_lines)
                # Extract simplified OS name
                os_text = current_host["os"]
                os_match = re.search(r'(Linux|Windows|Ubuntu|Debian|CentOS|Red Hat|Fedora|macOS|iOS|Android|FreeBSD|OpenBSD|Solaris|Unix)', 
                                    os_text, re.IGNORECASE)
                if os_match:
                    current_host["os_simple"] = os_match.group(1)
                os_lines = []
        
        # Ports section
        elif "PORT" in line and "STATE" in line and "SERVICE" in line:
            in_os_section = False
            if os_lines:
                current_host["os"] = " ".join(os_lines)
                os_lines = []
            continue
        
        # Parse port lines
        elif current_host and re.match(r'^\d+/(tcp|udp)\s+\w+', line):
            in_os_section = False
            if os_lines:
                current_host["os"] = " ".join(os_lines)
                os_lines = []
            
            port_match = re.match(r'(\d+)/(tcp|udp)\s+(\w+)\s+(\w+)(?:\s+(.*))?', line)
            if port_match:
                port, protocol, state, service, *description = port_match.groups()
                port_info = {
                    "port": port,
                    "protocol": protocol,
                    "state": state,
                    "service": service if service else "unknown",
                    "description": description[0] if description else ""
                }
                current_host["ports"].append(port_info)
        
        # Capture any other OS-related lines
        elif current_host and in_os_section:
            os_lines.append(line)
    
    # Add last host
    if current_host:
        if os_lines:
            current_host["os"] = " ".join(os_lines)
            # Extract simplified OS name for last host
            os_text = current_host["os"]
            os_match = re.search(r'(Linux|Windows|Ubuntu|Debian|CentOS|Red Hat|Fedora|macOS|iOS|Android|FreeBSD|OpenBSD|Solaris|Unix)', 
                                os_text, re.IGNORECASE)
            if os_match:
                current_host["os_simple"] = os_match.group(1)
        hosts.append(current_host)
    
    return hosts

def filter_results(hosts, filters):
    """Filter already parsed results"""
    if not hosts or not filters:
        return hosts
    
    filtered_hosts = []
    for host in hosts:
        # Status filter
        if filters.get('status') and host.get('status') != filters['status']:
            continue
        
        # OS filter
        if filters.get('os_filter') and host.get('os'):
            os_filter = filters['os_filter'].lower()
            os_text = host.get('os', '').lower()
            if os_filter not in os_text:
                continue
        
        # Filter host ports based on criteria
        filtered_ports = host.get('ports', []).copy()
        
        # Port state filter
        if filters.get('port_state'):
            filtered_ports = [p for p in filtered_ports if p.get('state') == filters['port_state']]
        
        # Service filter
        if filters.get('service'):
            filtered_ports = [p for p in filtered_ports if filters['service'].lower() in p.get('service', '').lower()]
        
        # Port range filter
        if filters.get('min_port') or filters.get('max_port'):
            min_port = int(filters.get('min_port', 0))
            max_port = int(filters.get('max_port', 65535))
            filtered_ports = [p for p in filtered_ports if min_port <= int(p.get('port', 0)) <= max_port]
        
        # Only include host if we have ports after filtering
        # or if we're not filtering by port criteria
        port_criteria = filters.get('port_state') or filters.get('service') or filters.get('min_port') or filters.get('max_port')
        
        if not port_criteria or filtered_ports:
            host_copy = host.copy()
            host_copy['ports'] = filtered_ports
            filtered_hosts.append(host_copy)
    
    return filtered_hosts

def calculate_stats(hosts):
    """Calculate statistics for hosts"""
    if not hosts:
        return {}
    
    stats = {
        "total_hosts": len(hosts),
        "hosts_up": sum(1 for h in hosts if h.get('status') == 'up'),
        "hosts_down": sum(1 for h in hosts if h.get('status') == 'down'),
        "total_ports": sum(len(h.get('ports', [])) for h in hosts),
        "open_ports": sum(1 for h in hosts for p in h.get('ports', []) if p.get('state') == 'open'),
        "filtered_ports": sum(1 for h in hosts for p in h.get('ports', []) if p.get('state') == 'filtered'),
        "closed_ports": sum(1 for h in hosts for p in h.get('ports', []) if p.get('state') == 'closed'),
        "services": defaultdict(int),
        "operating_systems": defaultdict(int)
    }
    
    # Count services and OS detection
    for host in hosts:
        # Count OS detection
        if host.get('os_simple'):
            stats['operating_systems'][host['os_simple']] += 1
        elif host.get('os'):
            stats['operating_systems']['Detected'] += 1
        
        # Count services
        for port in host.get('ports', []):
            if port.get('state') == 'open':
                service = port.get('service', 'unknown').lower()
                stats['services'][service] += 1
    
    # Top 10 services
    stats['top_services'] = sorted(stats['services'].items(), key=lambda x: x[1], reverse=True)[:10]
    
    # Top OS detected
    stats['top_os'] = sorted(stats['operating_systems'].items(), key=lambda x: x[1], reverse=True)[:5]
    
    # Risk score
    risky_services = {
        'ftp': 3, 'telnet': 4, 'vnc': 4, 'rdp': 3, 'mysql': 3,
        'mongodb': 3, 'redis': 3, 'samba': 3, 'snmp': 3,
        'elasticsearch': 3, 'postgresql': 3, 'ms-sql': 3
    }
    
    risky_count = 0
    for host in hosts:
        for port in host.get('ports', []):
            if port.get('state') == 'open':
                service = port.get('service', '').lower()
                if service in risky_services:
                    risky_count += risky_services[service]
    
    stats['risk_score'] = min(100, (risky_count / max(1, stats['open_ports']) * 20))
    
    return stats

@app.route('/', methods=['GET', 'POST'])
def index():
    # Store form data in session to prevent loss on refresh
    form_data = session.get('form_data', {})
    
    if request.method == 'POST':
        data = request.form.get('nmaptext', '')
        form_data['nmaptext'] = data
        
        # If we have data, parse it and store in session
        if data.strip():
            try:
                hosts = parse_nmap_output(data)
                session['original_hosts'] = json.dumps(hosts)
                session['current_hosts'] = json.dumps(hosts)
                session['stats'] = json.dumps(calculate_stats(hosts))
            except Exception as e:
                print(f"Error: {e}")
                session.pop('original_hosts', None)
                session.pop('current_hosts', None)
                session.pop('stats', None)
        
        # Always check for filters (even if no new data)
        if 'current_hosts' in session:
            # Get filters from form
            filters = {
                'status': request.form.get('status_filter'),
                'port_state': request.form.get('port_state_filter'),
                'service': request.form.get('service_filter'),
                'os_filter': request.form.get('os_filter'),
                'min_port': request.form.get('min_port'),
                'max_port': request.form.get('max_port')
            }
            form_data.update(filters)
            
            # Load hosts from session
            hosts = json.loads(session.get('current_hosts', '[]'))
            original_hosts = json.loads(session.get('original_hosts', '[]'))
            
            # Apply filters if any filter is set
            if any(filters.values()):
                filtered_hosts = filter_results(original_hosts, filters)
                session['current_hosts'] = json.dumps(filtered_hosts)
                session['current_stats'] = json.dumps(calculate_stats(filtered_hosts))
                hosts = filtered_hosts
                stats = calculate_stats(filtered_hosts)
            else:
                # No filters, show all
                session['current_hosts'] = session['original_hosts']
                session['current_stats'] = session['stats']
                stats = calculate_stats(hosts)
            
            session['form_data'] = form_data
            return render_template('index.html', 
                                 hosts=hosts, 
                                 stats=stats,
                                 filters=filters,
                                 form_data=form_data,
                                 has_data=bool(hosts))
    
    # For GET requests, keep existing data if any
    session['form_data'] = form_data
    has_data = 'current_hosts' in session
    
    if has_data:
        hosts = json.loads(session.get('current_hosts', '[]'))
        stats = json.loads(session.get('current_stats', '{}'))
        filters = {
            'status': form_data.get('status_filter', ''),
            'port_state': form_data.get('port_state_filter', ''),
            'service': form_data.get('service_filter', ''),
            'os_filter': form_data.get('os_filter', ''),
            'min_port': form_data.get('min_port', ''),
            'max_port': form_data.get('max_port', '')
        }
        return render_template('index.html',
                             hosts=hosts,
                             stats=stats,
                             filters=filters,
                             form_data=form_data,
                             has_data=True)
    
    return render_template('index.html', form_data=form_data, has_data=False)

@app.route('/clear', methods=['POST'])
def clear_data():
    """Clear all data and start fresh"""
    session.clear()
    return '', 204

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)