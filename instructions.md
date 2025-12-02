# AI Assistant Instructions: Nessus Auto KPI

## Purpose and Scope

This document provides specific instructions and context for an AI code assistant working on the Nessus Auto KPI project. The project consists of a Python script that automates the collection and processing of Key Performance Indicators (KPIs) from Tenable Nessus scans.

Your primary role is to assist in maintaining and extending the functionality of the `nessus_client.py` script. Adherence to the patterns and constraints defined in this document is critical for maintaining code quality and project consistency.

## Constraint Definition

### What you **MUST** do:

*   **Use Python:** All code should be written in Python.
*   **Use Virtual Environments:** Always assume you are working within a Python virtual environment. Any shell commands for installing packages should use `pip`.
*   **Modular Code:** Write modular and well-documented functions.
*   **Error Handling:** Implement robust error handling, especially for API interactions.
*   **API Key Management:** The Nessus API keys and base URLs are stored in the file `API_KEY_SCANNER`. This file can contain multiple scanner configurations, each under a `[scanner_name]` block. Your code must read the credentials for the specified scanner from this file. Do not hardcode them.

### What you **MUST NOT** do:

*   **Do not hardcode credentials:** Never hardcode the API key, secret key, or base URL directly in the source code.
*   **Do not commit sensitive data:** Ensure that files containing sensitive information (like `API_KEY_SCANNER`) are included in `.gitignore`.
*   **Do not introduce new dependencies without approval:** If a new library is needed, you must ask for approval first.

## Final Script Features

The `nessus_client.py` script performs the following actions:
1.  Reads Nessus API credentials for a specific scanner from the `API_KEY_SCANNER` file, determined by the `--scanner` command-line argument.
2.  Fetches scans from the Nessus server. If specific scan names are provided as a command-line argument, only those scans are processed; otherwise, all available scans are fetched and processed.
3.  For each scan, it iterates through the list of hosts.
4.  For each host, it fetches the detailed vulnerability information.
5.  It then processes the vulnerabilities to identify:
    *   If the host has passed authentication (based on plugin ID 141118).
    *   The first critical vulnerability older than 1 month (based on patch publication date).
    *   The first high-risk vulnerability older than 3 months (based on patch publication date).
6.  Finally, it prints a report to the console with the following sections:
    *   Authentication Status (total hosts, passed, failed, and percentage of failed).
    *   A detailed list of critical vulnerabilities found that are older than 1 month.
    *   A detailed list of high-risk vulnerabilities found that are older than 3 months.
    *   A summary list and count of hosts with critical vulnerabilities older than 1 month.
    *   A summary list and count of hosts with high-risk vulnerabilities older than 3 months.

## Example Patterns

### Reading Credentials:

```python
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
```

### Making an API Request:

```python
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
        response = requests.get(url, headers=headers, verify=False)
        response.raise_for_status()
        return response.json()
    except requests.exceptions.RequestException as e:
        print(f"Error making API request: {e}")
        return None
```

## Success Criteria

A task is considered successfully completed when:

1.  The generated code adheres to all constraints and patterns defined above.
2.  The code is accompanied by a clear explanation of its purpose and how it works.
3.  The code has been tested and the output has been validated by the user.