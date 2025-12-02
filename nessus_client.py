import argparse
import requests
import json
from datetime import datetime, date
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def get_nessus_credentials(scanner_name, key_file="API_KEY_SCANNER"):
    """
    Reads Nessus API keys and base URLs from the specified file.
    The file can contain multiple scanner configurations, each under a [scanner_name] block.
    Returns the credentials for the specified scanner.
    """
    all_credentials = {}
    current_scanner = None
    try:
        with open(key_file, 'r') as f:
            for line in f:
                line = line.strip()
                if line.startswith('[') and line.endswith(']'):
                    current_scanner = line[1:-1]
                    all_credentials[current_scanner] = {}
                elif "=" in line and current_scanner:
                    key, value = line.split('=', 1)
                    key = key.strip()
                    value = value.strip()
                    if key == "Access_KEY":
                        all_credentials[current_scanner]["access_key"] = value
                    elif key == "Secret_KEY":
                        all_credentials[current_scanner]["secret_key"] = value
                    elif key == "BASE_URL":
                        all_credentials[current_scanner]["base_url"] = value.strip('"')
    except FileNotFoundError:
        print(f"Error: API key file not found at {key_file}")
        return None

    if scanner_name in all_credentials:
        return all_credentials[scanner_name]
    else:
        print(f"Error: Scanner '{scanner_name}' not found in {key_file}.")
        if all_credentials:
            print(f"Available scanners are: {', '.join(all_credentials.keys())}")
        else:
            print("No scanner configurations were found in the file.")
        return None

def make_api_request(credentials, endpoint):
    """
    Makes a GET request to the Nessus API.
    """
    if not credentials or "access_key" not in credentials or "secret_key" not in credentials or "base_url" not in credentials:
        print("Error: Invalid credentials provided.")
        return None

    headers = {
        "X-ApiKeys": f"accessKey={credentials['access_key']}; secretKey={credentials['secret_key']}"
    }
    url = f"{credentials['base_url']}{endpoint}"
    try:
        # It is recommended to use proper SSL verification in production
        # by setting verify to the path of a CA bundle.
        response = requests.get(url, headers=headers, verify=False)
        response.raise_for_status()
        return response.json()
    except requests.exceptions.RequestException as e:
        print(f"Error making API request: {e}")
        return None

def is_older_than_x_months(date_str, months, plugin_id):
    """
    Checks if a date string is older than x months from today.
    The date string is expected to be in the format 'YYYY/MM/DD'.
    """
    try:
        vuln_date = datetime.strptime(date_str, '%Y/%m/%d').date()
        today = date.today()
        target_month = today.month - months
        target_year = today.year
        if target_month <= 0:
            target_month += 12
            target_year -= 1
        
        # Handle cases where the day of the month is not valid for the target month
        try:
            target_date = today.replace(month=target_month, year=target_year)
        except ValueError:
            # If the day is invalid for the month (e.g., 31st in a 30-day month),
            # use the last day of that month.
            target_date = today.replace(month=target_month, year=target_year, day=28)

        is_older = vuln_date < target_date
        if is_older:
            print(f"DEBUG: Plugin {plugin_id} with date {date_str} is older than {months} months.")
        return is_older
    except (ValueError, TypeError):
        return False

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Automate collection and processing of KPIs from Tenable Nessus scans.")
    parser.add_argument('--scanner', required=True, help='The name of the Nessus scanner configuration to use from the key file.')
    parser.add_argument('--scan_name', type=lambda s: [item.strip() for item in s.split(',')], help='Comma-separated list of specific scan names to analyze. If not provided, all scans will be analyzed.')
    args = parser.parse_args()

    creds = get_nessus_credentials(args.scanner)
    if creds:
        print("Successfully read credentials.")
        
        critical_vulnerabilities = {}
        high_vulnerabilities = {}
        hosts_with_old_critical_vulns = []
        hosts_with_old_high_vulns = []
        hosts_with_auth_success = []
        total_hosts = 0

        scans = make_api_request(creds, "/scans")
        scans_to_process = []

        if scans and 'scans' in scans:
            if args.scan_name:
                for scan in scans['scans']:
                    if scan.get('name') in args.scan_name:
                        scans_to_process.append(scan)
                if not scans_to_process:
                    print(f"Error: No scans found matching the provided names: {', '.join(args.scan_name)}")
                    exit()
            else:
                scans_to_process = scans['scans']

            for scan in scans_to_process:
                scan_id = scan['id']
                print(f"Fetching details for scan {scan_id}...")
                scan_details = make_api_request(creds, f"/scans/{scan_id}")
                
                if scan_details:
                    scan_name = scan_details.get('info', {}).get('name', 'N/A')
                    print(f"Working on scan: {scan_name}\n")

                    if 'hosts' in scan_details:
                        total_hosts += len(scan_details['hosts'])
                        for host in scan_details['hosts']:
                            hostname = host['hostname']
                            host_id = host['host_id']
                            
                            found_critical = False
                            found_old_high = False
                            found_auth = False

                            if hostname not in critical_vulnerabilities and hostname not in high_vulnerabilities:
                                print(f"  Fetching details for host {hostname} ({host_id})...")
                                host_details = make_api_request(creds, f"/scans/{scan_id}/hosts/{host_id}")
                                if host_details and 'vulnerabilities' in host_details:
                                    for vuln in host_details['vulnerabilities']:
                                        if vuln['plugin_id'] == 141118 and not found_auth:
                                            if hostname not in hosts_with_auth_success:
                                                hosts_with_auth_success.append(hostname)
                                            found_auth = True

                                        if vuln['severity'] == 4 and not found_critical:
                                            plugin_id = vuln['plugin_id']
                                            print(f"    Fetching plugin details for plugin {plugin_id} (Critical)...")
                                            plugin_details = make_api_request(creds, f"/plugins/plugin/{plugin_id}")
                                            
                                            publication_date = "N/A"
                                            older_than_month = False
                                            if plugin_details and 'attributes' in plugin_details:
                                                for attr in plugin_details['attributes']:
                                                    if attr['attribute_name'] == 'patch_publication_date':
                                                        publication_date = attr['attribute_value']
                                                        older_than_month = is_older_than_x_months(publication_date, 1, plugin_id)
                                                        break
                                            
                                            if older_than_month:
                                                critical_vulnerabilities[hostname] = {
                                                    "name": vuln['plugin_name'],
                                                    "publication_date": publication_date,
                                                    "older_than_a_month": older_than_month
                                                }
                                                hosts_with_old_critical_vulns.append(hostname)
                                                found_critical = True

                                        if vuln['severity'] == 3 and not found_old_high:
                                            plugin_id = vuln['plugin_id']
                                            print(f"    Fetching plugin details for plugin {plugin_id} (High)...")
                                            plugin_details = make_api_request(creds, f"/plugins/plugin/{plugin_id}")
                                            
                                            publication_date = "N/A"
                                            older_than_3_months = False
                                            if plugin_details and 'attributes' in plugin_details:
                                                for attr in plugin_details['attributes']:
                                                    if attr['attribute_name'] == 'patch_publication_date':
                                                        publication_date = attr['attribute_value']
                                                        older_than_3_months = is_older_than_x_months(publication_date, 3, plugin_id)
                                                        break
                                            
                                            if older_than_3_months:
                                                high_vulnerabilities[hostname] = {
                                                    "name": vuln['plugin_name'],
                                                    "publication_date": publication_date,
                                                    "older_than_3_months": older_than_3_months
                                                }
                                                if hostname not in hosts_with_old_high_vulns:
                                                    hosts_with_old_high_vulns.append(hostname)
                                                found_old_high = True
                                        
                                        if found_critical and found_old_high and found_auth:
                                            break # Move to the next host

        print("\n--- Authentication Status ---")
        passed_auth_count = len(hosts_with_auth_success)
        failed_auth_count = total_hosts - passed_auth_count
        failed_auth_percentage = (failed_auth_count / total_hosts) * 100 if total_hosts > 0 else 0
        print(f"Total hosts: {total_hosts}")
        print(f"Hosts with successful authentication: {passed_auth_count}")
        print(f"Hosts with failed authentication: {failed_auth_count}")
        print(f"Percentage of hosts with failed authentication: {failed_auth_percentage:.2f}%\n")


        print("\n--- Critical Vulnerabilities Found (Older Than 1 Month) ---")
        if critical_vulnerabilities:
            for host, vuln_details in critical_vulnerabilities.items():
                print(f"Host: {host}")
                print(f"  Critical Vulnerability: {vuln_details['name']}")
                print(f"  Published Date: {vuln_details['publication_date']}")
                print(f"  Older Than a Month: {vuln_details['older_than_a_month']}\n")
        else:
            print("No critical vulnerabilities older than 1 month found on any host.")

        print("\n--- High Vulnerabilities Found (Older Than 3 Months) ---")
        if high_vulnerabilities:
            for host, vuln_details in high_vulnerabilities.items():
                print(f"Host: {host}")
                print(f"  High Vulnerability: {vuln_details['name']}")
                print(f"  Published Date: {vuln_details['publication_date']}")
                print(f"  Older Than 3 Months: {vuln_details['older_than_3_months']}\n")
        else:
            print("No high vulnerabilities older than 3 months found on any host.")

        print("\n--- Hosts with Critical Vulnerabilities Older Than a Month ---")
        if hosts_with_old_critical_vulns:
            print(f"Total number of hosts: {len(hosts_with_old_critical_vulns)}")
            for host in hosts_with_old_critical_vulns:
                print(host)
        else:
            print("No hosts found with critical vulnerabilities older than a month.")
            
        print("\n--- Hosts with High Vulnerabilities Older Than 3 Months ---")
        if hosts_with_old_high_vulns:
            print(f"Total number of hosts: {len(hosts_with_old_high_vulns)}")
            for host in hosts_with_old_high_vulns:
                print(host)
        else:
            print("No hosts found with high vulnerabilities older than 3 months.")
