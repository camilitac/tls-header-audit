# TLS & HTTP Security Header Auditor

A lightweight, zero-dependency Python script designed to quickly audit TLS certificates and essential HTTP security headers for small and medium-sized business (SMB) websites.

## Features
- **TLS Certificate Check:** Verifies SSL/TLS certificate validity and expiration.
- **HTTP Security Headers:** Inspects key headers (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`).
- **A-F Scoring:** Generates a clear security grade based on header presence and TLS status.
- **Markdown Reporting:** Outputs a concise, client-ready summary report in Markdown format.

## Requirements
- Python 3.8+ (uses standard library only - no external packages required).

## Usage
```bash
python audit.py [https://example.com](https://example.com)
