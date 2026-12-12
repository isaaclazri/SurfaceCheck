````markdown
# SurfaceCheck

**See the surface. Understand the risk.**

SurfaceCheck is a lightweight Python CLI tool for auditing publicly observable web security configurations. It evaluates HTTP security headers, TLS configuration, cookie attributes, and information exposure to identify common security weaknesses.

## Overview

SurfaceCheck provides a simple, non-invasive way to review the security posture of web applications through their public-facing configurations.

Designed for developers, system administrators, and security researchers who need clear, actionable security observations without aggressive scanning or exploitation.

## Features

### HTTP Security Headers
- Strict-Transport-Security (HSTS)
- Content-Security-Policy (CSP)
- X-Content-Type-Options
- X-Frame-Options
- Referrer-Policy
- Permissions-Policy

### TLS Inspection
- Certificate verification
- TLS protocol information
- Cipher configuration overview

### Cookie Security
- Secure attribute
- HttpOnly attribute
- SameSite attribute

### Information Exposure
- Server header disclosure
- X-Powered-By disclosure

### Reporting
- Human-readable terminal output
- JSON report generation

## Requirements

- Python 3.11+
- Standard Python libraries
- Internet connection

No third-party dependencies required.

## Installation

```bash
git clone https://github.com/isaaclazri/surfacecheck.git
cd surfacecheck
````

### Usage

Run a security assessment:

```bash
python3 surfacecheck.py https://example.com
```

Generate a JSON report:

```bash
python3 surfacecheck.py https://example.com --json report.json
```

Display available options:

```bash
python3 surfacecheck.py --help
```

### Example Output

```text
SurfaceCheck
Target: https://example.com

[INFO] HTTP security assessment
[PASS] HTTPS connection established
[WARN] Content-Security-Policy not detected
[PASS] X-Content-Type-Options configured
[WARN] Referrer-Policy not detected

[INFO] TLS assessment
[PASS] Certificate verification successful

Assessment completed.
```

Illustrative output only.

### Security Philosophy

SurfaceCheck follows a non-invasive assessment approach.

It focuses on observable security configurations and does not attempt to:

* Exploit vulnerabilities

* Bypass authentication

* Brute-force credentials

* Modify target systems

### Responsible Use

Only assess systems you own or have explicit permission to test.

Users are responsible for ensuring their activities comply with applicable laws and regulations.

### Project Status

Early Development

SurfaceCheck is under active development. Features, checks, and reporting capabilities may evolve.

### Contributing

Contributions, bug reports, and suggestions are welcome.

Please ensure that contributions:

* Keep assessments non-invasive.

* Prioritize accuracy over speculative findings.

* Include tests for new functionality.

* Document changes clearly.

### License

Distributed under the MIT License. See LICENSE for details.

SurfaceCheck

Developed by [Isaac Lazri](https://github.com/isaaclazri?utm_source=chatgpt.com).

Part of the independent security engineering work of IZR Labs.

See the surface. Understand the risk.
