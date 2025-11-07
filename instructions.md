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
*   **API Key Management:** The Nessus API key and base URL are stored in the file `API_KEY_SCANNER`. Your code must read the credentials from this file. Do not hardcode them.

### What you **MUST NOT** do:

*   **Do not hardcode credentials:** Never hardcode the API key, secret key, or base URL directly in the source code.
*   **Do not commit sensitive data:** Ensure that files containing sensitive information (like `API_KEY_SCANNER`) are included in `.gitignore`.
*   **Do not introduce new dependencies without approval:** If a new library is needed, you must ask for approval first.

## Final Script Features

The `nessus_client.py` script performs the following actions:
1.  Reads Nessus API credentials from the `API_KEY_SCANNER` file.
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
def get_nessus_credentials(key_file="API_KEY_SCANNER"):
    """
    Reads the Nessus API key and base URL from the specified file.
    """
    credentials = {}
    try:
        with open(key_file, 'r') as f:
            for line in f:
                if "=" in line:
                    key, value = line.strip().split('=', 1)
                    if key == "Access_KEY":
                        credentials["access_key"] = value
                    elif key == "Secret_KEY":
                        credentials["secret_key"] = value
                    elif key == "BASE_URL":
                        credentials["base_url"] = value.strip('"')
    except FileNotFoundError:
        print(f"Error: API key file not found at {key_file}")
        return None
    return credentials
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