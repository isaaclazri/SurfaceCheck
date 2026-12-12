#!/usr/bin/env python3
"""
SurfaceCheck
A lightweight, non-invasive web security posture auditor.
IZR Labs | https://github.com/isaaclazri
"""

import argparse
import json
import socket
import ssl
import sys
import urllib.request
import urllib.error
from datetime import datetime, timezone
from urllib.parse import urlparse


VERSION = "1.0.0"

SECURITY_HEADERS = {
    "strict-transport-security": {
        "name": "HSTS",
        "severity": "HIGH",
        "recommendation": "Enable HSTS with an appropriate max-age."
    },
    "content-security-policy": {
        "name": "Content Security Policy",
        "severity": "HIGH",
        "recommendation": "Define a restrictive Content-Security-Policy."
    },
    "x-content-type-options": {
        "name": "X-Content-Type-Options",
        "severity": "MEDIUM",
        "recommendation": "Set X-Content-Type-Options: nosniff."
    },
    "x-frame-options": {
        "name": "X-Frame-Options",
        "severity": "MEDIUM",
        "recommendation": "Configure frame protection or use CSP frame-ancestors."
    },
    "referrer-policy": {
        "name": "Referrer Policy",
        "severity": "LOW",
        "recommendation": "Set a restrictive Referrer-Policy."
    },
    "permissions-policy": {
        "name": "Permissions Policy",
        "severity": "LOW",
        "recommendation": "Restrict browser features that the site does not need."
    }
}


class SurfaceCheck:

    def __init__(self, target, timeout=10):
        self.target = self.normalize_url(target)
        self.timeout = timeout
        self.results = []
        self.metadata = {}

    @staticmethod
    def normalize_url(target):
        if "://" not in target:
            target = "https://" + target

        parsed = urlparse(target)

        if parsed.scheme not in ("http", "https"):
            raise ValueError("Only HTTP and HTTPS targets are supported.")

        if not parsed.hostname:
            raise ValueError("Invalid target hostname.")

        if parsed.username or parsed.password:
            raise ValueError("Credentials in URLs are not supported.")

        return target

    def add_result(self, category, name, status, severity, details,
                   recommendation=None):
        self.results.append({
            "category": category,
            "check": name,
            "status": status,
            "severity": severity,
            "details": details,
            "recommendation": recommendation
        })

    def inspect_http(self):
        request = urllib.request.Request(
            self.target,
            headers={
                "User-Agent": f"SurfaceCheck/{VERSION}",
                "Accept": "*/*"
            },
            method="GET"
        )

        try:
            opener = urllib.request.build_opener(
                urllib.request.HTTPHandler(),
                urllib.request.HTTPSHandler(
                    context=ssl.create_default_context()
                )
            )

            with opener.open(request, timeout=self.timeout) as response:
                self.metadata["status_code"] = response.status
                self.metadata["final_url"] = response.url
                self.metadata["http_version"] = response.version
                headers = response.headers

                self.add_result(
                    "HTTP",
                    "Response",
                    "PASS",
                    "INFO",
                    f"HTTP {response.status}"
                )

                self.inspect_headers(headers)
                self.inspect_cookies(headers)

        except urllib.error.HTTPError as error:
            self.metadata["status_code"] = error.code
            self.metadata["final_url"] = error.url
            self.add_result(
                "HTTP",
                "Response",
                "WARN",
                "MEDIUM",
                f"Server returned HTTP {error.code}"
            )

            self.inspect_headers(error.headers)
            self.inspect_cookies(error.headers)

        except (urllib.error.URLError, socket.timeout, OSError) as error:
            self.add_result(
                "HTTP",
                "Connection",
                "ERROR",
                "HIGH",
                str(error)
            )

    def inspect_headers(self, headers):
        normalized = {
            key.lower(): value
            for key, value in headers.items()
        }

        for header, info in SECURITY_HEADERS.items():
            value = normalized.get(header)

            if value:
                self.add_result(
                    "HEADERS",
                    info["name"],
                    "PASS",
                    "INFO",
                    value
                )
            else:
                self.add_result(
                    "HEADERS",
                    info["name"],
                    "WARN",
                    info["severity"],
                    "Security header is missing.",
                    info["recommendation"]
                )

        server = normalized.get("server")

        if server:
            self.add_result(
                "EXPOSURE",
                "Server Header",
                "INFO",
                "LOW",
                f"Server identifies itself as: {server}",
                "Consider minimizing unnecessary server information."
            )

        powered = normalized.get("x-powered-by")

        if powered:
            self.add_result(
                "EXPOSURE",
                "Technology Disclosure",
                "WARN",
                "LOW",
                f"X-Powered-By: {powered}",
                "Remove unnecessary technology disclosure headers."
            )

    def inspect_cookies(self, headers):
        cookies = headers.get_all("Set-Cookie") or []

        if not cookies:
            self.add_result(
                "COOKIES",
                "Set-Cookie",
                "INFO",
                "INFO",
                "No Set-Cookie headers observed."
            )
            return

        for index, cookie in enumerate(cookies, start=1):
            parts = [
                part.strip()
                for part in cookie.split(";")
            ]

            attributes = {
                part.split("=", 1)[0].lower()
                for part in parts
            }

            missing = []

            for attribute in ("secure", "httponly", "samesite"):
                if attribute not in attributes:
                    missing.append(attribute)

            if missing:
                self.add_result(
                    "COOKIES",
                    f"Cookie #{index}",
                    "WARN",
                    "MEDIUM",
                    "Missing attributes: " + ", ".join(missing),
                    "Review Secure, HttpOnly and SameSite attributes."
                )
            else:
                self.add_result(
                    "COOKIES",
                    f"Cookie #{index}",
                    "PASS",
                    "INFO",
                    "Common security attributes are present."
                )

    def inspect_tls(self):
        parsed = urlparse(self.target)

        if parsed.scheme != "https":
            self.add_result(
                "TLS",
                "HTTPS",
                "FAIL",
                "HIGH",
                "Target uses HTTP instead of HTTPS.",
                "Use HTTPS with a valid TLS certificate."
            )
            return

        hostname = parsed.hostname
        port = parsed.port or 443

        try:
            context = ssl.create_default_context()

            with socket.create_connection(
                (hostname, port),
                timeout=self.timeout
            ) as connection:

                with context.wrap_socket(
                    connection,
                    server_hostname=hostname
                ) as tls_socket:

                    certificate = tls_socket.getpeercert()

                    self.add_result(
                        "TLS",
                        "Certificate Validation",
                        "PASS",
                        "INFO",
                        "Certificate chain and hostname validation succeeded."
                    )

                    self.add_result(
                        "TLS",
                        "TLS Version",
                        "PASS",
                        "INFO",
                        tls_socket.version()
                    )

                    self.metadata["tls_version"] = tls_socket.version()
                    self.metadata["cipher"] = tls_socket.cipher()[0]
                    self.metadata["certificate_subject"] = str(
                        certificate.get("subject", "")
                    )

        except (ssl.SSLError, socket.timeout, OSError) as error:
            self.add_result(
                "TLS",
                "TLS Inspection",
                "ERROR",
                "HIGH",
                str(error),
                "Review the TLS configuration and certificate."
            )

    def run(self):
        print(f"\nSURFACECHECK v{VERSION}")
        print("=" * 45)
        print(f"Target: {self.target}\n")

        self.inspect_http()
        self.inspect_tls()

        return self.report()

    def report(self):
        summary = {
            "PASS": 0,
            "WARN": 0,
            "FAIL": 0,
            "ERROR": 0,
            "INFO": 0
        }

        for result in self.results:
            summary[result["status"]] += 1

        return {
            "tool": "SurfaceCheck",
            "version": VERSION,
            "target": self.target,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "metadata": self.metadata,
            "summary": summary,
            "results": self.results
        }


def print_report(report):
    for result in report["results"]:
        status = result["status"]
        symbol = {
            "PASS": "+",
            "WARN": "!",
            "FAIL": "X",
            "ERROR": "X",
            "INFO": "-"
        }.get(status, "?")

        print(
            f"[{symbol}] {result['category']:<10} "
            f"{result['check']:<27} {status}"
        )

        print(f"    {result['details']}")

        if result["recommendation"]:
            print(f"    Recommendation: {result['recommendation']}")

    summary = report["summary"]

    print("\n" + "=" * 45)
    print("SECURITY SUMMARY")
    print(f"Passed:   {summary['PASS']}")
    print(f"Warnings: {summary['WARN']}")
    print(f"Failed:   {summary['FAIL']}")
    print(f"Errors:   {summary['ERROR']}")
    print("=" * 45)


def main():
    parser = argparse.ArgumentParser(
        prog="surfacecheck",
        description="Lightweight web security posture auditor."
    )

    parser.add_argument(
        "target",
        help="Authorized website URL or hostname."
    )

    parser.add_argument(
        "--timeout",
        type=int,
        default=10,
        help="Connection timeout in seconds."
    )

    parser.add_argument(
        "--json",
        metavar="FILE",
        help="Save results as JSON."
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {VERSION}"
    )

    args = parser.parse_args()

    if not 1 <= args.timeout <= 60:
        parser.error("--timeout must be between 1 and 60 seconds.")

    try:
        scanner = SurfaceCheck(args.target, args.timeout)
        report = scanner.run()
        print_report(report)

        if args.json:
            with open(args.json, "w", encoding="utf-8") as file:
                json.dump(
                    report,
                    file,
                    indent=4,
                    ensure_ascii=False
                )

            print(f"\nJSON report saved: {args.json}")

    except ValueError as error:
        print(f"Error: {error}", file=sys.stderr)
        sys.exit(2)

    except KeyboardInterrupt:
        print("\nScan interrupted.")
        sys.exit(130)


if __name__ == "__main__":
    main()
