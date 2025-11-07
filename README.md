# Project: Nessus Auto KPI

## Purpose and Scope

This project provides a Python script to automate the collection and processing of Key Performance Indicators (KPIs) from Tenable Nessus scans. The script connects to the Nessus API, fetches scan data, and generates a report with key metrics related to security posture and compliance.

This document provides a high-level overview of the project, its features, and instructions on how to use it.

## Project Status

The script is functional and provides a set of key metrics from the Nessus scans.

## Features

The script currently calculates and displays the following metrics:
-   **Authentication Status**: Percentage of hosts that passed or failed authentication.
-   **Critical Vulnerabilities**: A list of hosts with critical vulnerabilities older than 1 month, including vulnerability details.
-   **High Vulnerabilities**: A list of hosts with high-risk vulnerabilities older than 3 months, including vulnerability details.
-   **Hosts with Old Critical Vulnerabilities**: A list and count of hosts with at least one critical vulnerability older than 1 month.
-   **Hosts with Old High Vulnerabilities**: A list and count of hosts with at least one high-risk vulnerability older than 3 months.

## Usage

1.  **Configuration**:
    *   Create a file named `API_KEY_SCANNER` in the same directory as the script.
    *   This file should contain your Nessus API credentials and base URL in the following format:
        ```
        Access_KEY=<your_access_key>
        Secret_KEY=<your_secret_key>
        BASE_URL="<your_nessus_url>"
        ```

2.  **Setup Virtual Environment**:
    *   Create a virtual environment:
        ```bash
        python3 -m venv .venv
        ```
    *   Activate the virtual environment:
        ```bash
        source .venv/bin/activate
        ```

3.  **Installation**:
    *   Install the required dependencies:
        ```bash
        pip install -r requirements.txt
        ```

4.  **Execution**:
    *   Run the script from your terminal.
    *   To analyze all scans (default behavior):
        ```bash
        python nessus_client.py
        ```
    *   To analyze specific scans, use the `--scan_name` argument with a comma-separated list of scan names:
        ```bash
        python nessus_client.py --scan_name "Scan Name 1,Scan Name 2"
        ```

## Known Issues and Limitations

*   The script currently fetches all scans and processes them sequentially. For a large number of scans, this might be time-consuming.

## Successful Patterns

*   Storing API credentials and the base URL in a separate, git-ignored file (`API_KEY_SCANNER`) is a good practice for managing sensitive data.
*   The script uses the Nessus API to fetch detailed information about scans, hosts, and vulnerabilities.

## Refinement Notes

*   Future improvements could include adding more metrics, allowing for more flexible configuration (e.g., specifying which scans to process), and improving the output format (e.g., generating a CSV or HTML report).