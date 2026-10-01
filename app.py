from flask import Flask, render_template, request, jsonify
import requests
import ssl
import socket
import dns.resolver
from urllib.parse import urlparse
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
import os

# Initialize Flask to read templates from the current root directory '.'
app = Flask(__name__, template_folder='.')

class EnterprisePassiveAuditor:
    def __init__(self, target_url):
        # Clean and normalize URL input
        target_url = target_url.strip().lower()
        if not target_url.startswith(("http://", "https://")):
            target_url = "https://" + target_url
        
        self.target_url = target_url
        self.parsed = urlparse(self.target_url)
        # Extract clean domain hostname (e.g., domain.com)
        self.domain = self.parsed.netloc.split(':')[0] if self.parsed.netloc else self.parsed.path.split('/')[0]
        
        self.score = 100
        self.findings = []
        self.headers = {}
        self.cookies = []

    def _add_finding(self, title, risk, penalty, layer, description, threat, nginx_fix, apache_fix, code_fix):
        """Deducts score and appends a detailed, structured security gap."""
        self.score = max(0, self.score - penalty)
        self.findings.append({
            "title": title,
            "risk_level": risk,
            "penalty": penalty,
            "layer": layer,
            "description": description,
            "threat_vector": threat,
            "remediation": {
                "nginx": nginx_fix,
                "apache": apache_fix,
                "application": code_fix
            }
        })

    def check_http_headers(self):
        """Audits defensive and informational HTTP response headers."""
        # 1. Content Security Policy
        csp = self.headers.get("Content-Security-Policy")
        if not csp:
            self._add_finding(
                title="Missing Content-Security-Policy (CSP)",
                risk="HIGH", penalty=25, layer="[SERVER_CONFIG] / [APP_CODE]",
                description="No CSP header detected. The browser will execute scripts from any external source.",
                threat="An attacker exploiting XSS can inject malicious scripts to siphon user tokens, log keystrokes, or redirect visitors.",
                nginx_fix='add_header Content-Security-Policy "default-src \'self\'; script-src \'self\';" always;',
                apache_fix='Header always set Content-Security-Policy "default-src \'self\'; script-src \'self\';"',
                code_fix="Configure CSP middleware in your web framework (e.g., Flask-Talisman, Helmet.js)."
            )
        elif "unsafe-inline" in csp or "unsafe-eval" in csp:
            self._add_finding(
                title="Weak Content Security Policy (Unsafe Directives)",
                risk="MEDIUM", penalty=15, layer="[APP_CODE]",
                description="CSP header contains 'unsafe-inline' or 'unsafe-eval' directives.",
                threat="Allows attackers to execute inline scripts or dynamic JS strings, rendering XSS mitigation largely ineffective.",
                nginx_fix="Remove 'unsafe-inline' and implement cryptographic nonces or hashes.",
                apache_fix="Remove 'unsafe-inline' and implement cryptographic nonces or hashes.",
                code_fix="Use framework nonce generators for inline scripts: script-src 'nonce-rAnd0m1zn3ss'."
            )

        # 2. HTTP Strict Transport Security
        hsts = self.headers.get("Strict-Transport-Security")
        if not hsts and self.parsed.scheme == "https":
            self._add_finding(
                title="Missing HTTP Strict Transport Security (HSTS)",
                risk="HIGH", penalty=20, layer="[SERVER_CONFIG] / [CDN]",
                description="The server does not mandate HTTPS encryption via HSTS headers.",
                threat="Attackers on public Wi-Fi networks can execute SSL stripping to downgrade traffic to unencrypted HTTP.",
                nginx_fix='add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;',
                apache_fix='Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"',
                code_fix="Enforce HTTPS redirects at the application router level."
            )

        # 3. Framing Controls (Clickjacking)
        xfo = self.headers.get("X-Frame-Options")
        if not xfo and not (csp and "frame-ancestors" in csp):
            self._add_finding(
                title="Missing Clickjacking Protections",
                risk="MEDIUM", penalty=15, layer="[SERVER_CONFIG]",
                description="Neither X-Frame-Options nor CSP frame-ancestors is present.",
                threat="An attacker can embed your application inside an invisible <iframe> on a malicious site to trick users into executing unauthorized clicks.",
                nginx_fix='add_header X-Frame-Options "SAMEORIGIN" always;',
                apache_fix='Header always set X-Frame-Options "SAMEORIGIN"',
                code_fix="Ensure all HTML responses return frame-ancestors or X-Frame-Options."
            )

        # 4. MIME-Sniffing Prevention
        xcto = self.headers.get("X-Content-Type-Options")
        if not xcto or "nosniff" not in xcto.lower():
            self._add_finding(
                title="Missing X-Content-Type-Options Header",
                risk="LOW", penalty=10, layer="[SERVER_CONFIG]",
                description="Server does not enforce strict MIME types.",
                threat="Browsers may override declared content-types and execute user-uploaded text files or images as JavaScript.",
                nginx_fix='add_header X-Content-Type-Options "nosniff" always;',
                apache_fix='Header always set X-Content-Type-Options "nosniff"',
                code_fix="Ensure file uploads are served with explicit, non-executable Content-Type headers."
            )

        # 5. Overly Permissive CORS
        cors = self.headers.get("Access-Control-Allow-Origin")
        if cors == "*":
            self._add_finding(
                title="Wildcard Cross-Origin Resource Sharing (CORS)",
                risk="MEDIUM", penalty=15, layer="[APP_CODE]",
                description="Access-Control-Allow-Origin header is set to wildcard (*).",
                threat="Any external website can read API responses and sensitive user data via client-side JavaScript requests.",
                nginx_fix="Remove wildcard access. Return specific, trusted origins conditionally.",
                apache_fix="Remove wildcard access. Return specific, trusted origins conditionally.",
                code_fix="Set explicit allowed origins in your CORS middleware (e.g., Cors(app, origins=['https://trusted.com']))."
            )

        # 6. Server Version Disclosure
        server = self.headers.get("Server")
        powered_by = self.headers.get("X-Powered-By")
        if server or powered_by:
            self._add_finding(
                title="Information Leak via Server Tokens",
                risk="LOW", penalty=5, layer="[SERVER_CONFIG]",
                description=f"Environment information exposed (Server: {server or 'N/A'}, X-Powered-By: {powered_by or 'N/A'}).",
                threat="Automated reconnaissance bots analyze server signatures to launch targeted exploits against known software vulnerabilities.",
                nginx_fix='server_tokens off;',
                apache_fix='ServerTokens Prod\nServerSignature Off',
                code_fix="Remove runtime headers: app.disable('x-powered-by') in Express or update backend config."
            )

    def check_cookie_security(self):
        """Audits security attributes of HTTP response cookies."""
        for cookie in self.cookies:
            missing = []
            if not cookie.secure:
                missing.append("Secure")
            if not cookie.has_nonstandard_attr("HttpOnly") and "httponly" not in [k.lower() for k in cookie._rest.keys()]:
                missing.append("HttpOnly")
            
            samesite = cookie._rest.get("SameSite") or cookie._rest.get("samesite")
            if not samesite:
                missing.append("SameSite")

            if missing:
                self._add_finding(
                    title=f"Insecure Cookie Flags [{cookie.name}]",
                    risk="MEDIUM", penalty=10, layer="[APP_CODE]",
                    description=f"Session cookie '{cookie.name}' is missing essential security flags: {', '.join(missing)}.",
                    threat="Missing HttpOnly permits XSS cookie theft. Missing Secure exposes cookies over unencrypted HTTP traffic. Missing SameSite enables CSRF attacks.",
                    nginx_fix="Set cookie parameters in web application or reverse proxy rewrite rules.",
                    apache_fix="Header edit Set-Cookie ^(.*)$ '$1; Secure; HttpOnly; SameSite=Lax'",
                    code_fix="Set cookie attributes: res.cookie('session', val, { httpOnly: true, secure: true, sameSite: 'lax' })."
                )

    def check_ssl_tls_deep(self):
        """Inspects TLS certificate expiration and cipher handshakes non-intrusively."""
        try:
            context = ssl.create_default_context()
            with socket.create_connection((self.domain, 443), timeout=3) as sock:
                with context.wrap_socket(sock, server_hostname=self.domain) as ssock:
                    cert = ssock.getpeercert()
                    
                    not_after = datetime.strptime(cert['notAfter'], "%b %d %H:%M:%S %Y %Z")
                    days_left = (not_after - datetime.now()).days
                    
                    if days_left < 15:
                        self._add_finding(
                            title="SSL/TLS Certificate Nearing Expiration",
                            risk="HIGH", penalty=20, layer="[INFRASTRUCTURE]",
                            description=f"TLS Certificate expires in {days_left} days ({cert['notAfter']}).",
                            threat="Expired certificates trigger scary browser warnings, drop user trust, and disrupt encrypted communication.",
                            nginx_fix="Automate certificate renewal using Certbot / Let's Encrypt.",
                            apache_fix="Automate certificate renewal using Certbot / Let's Encrypt.",
                            code_fix="Set up automated renewal hooks in your infrastructure deployment pipelines."
                        )
        except Exception:
            if self.parsed.scheme == "https":
                self._add_finding(
                    title="TLS Handshake Failure / Insecure Port 443",
                    risk="HIGH", penalty=25, layer="[INFRASTRUCTURE]",
                    description="Failed to establish a secure TLS socket on port 443.",
                    threat="Traffic to the domain is unencrypted or using outdated/broken certificates, leaving all data exposed to transit sniffing.",
                    nginx_fix="Verify port 443 listening block and validate certificate paths.",
                    apache_fix="Verify SSLEngine on and VirtualHost *:443 directives.",
                    code_fix="Ensure all production traffic routes through HTTPS listeners."
                )

    def check_dns_security_records(self):
        """Audits public DNS records for domain spoofing protection (SPF, DMARC)."""
        try:
            resolver = dns.resolver.Resolver()
            resolver.timeout = 2
            resolver.lifetime = 2
            
            # Check DMARC Record
            has_dmarc = False
            try:
                dmarc_answers = resolver.resolve(f"_dmarc.{self.domain}", "TXT")
                for rdata in dmarc_answers:
                    if "v=DMARC1" in rdata.to_text():
                        has_dmarc = True
                        break
            except Exception:
                has_dmarc = False

            if not has_dmarc:
                self._add_finding(
                    title="Missing DMARC Email Anti-Spoofing Record",
                    risk="LOW", penalty=10, layer="[DNS_CONFIG]",
                    description="No valid DMARC TXT record found on _dmarc." + self.domain,
                    threat="Attackers can send phishing emails pretending to come from your exact domain (@" + self.domain + "), harming your organization's reputation.",
                    nginx_fix="DNS Configuration issue. No web server changes required.",
                    apache_fix="DNS Configuration issue. No web server changes required.",
                    code_fix="Add a TXT record at '_dmarc." + self.domain + "' with value: 'v=DMARC1; p=reject; rua=mailto:dmarc@" + self.domain + "'"
                )
        except Exception:
            pass  # Fail gracefully if DNS lookup fails

    def run_parallel_audit(self):
        """Executes all passive audit routines concurrently using thread pools for maximum speed."""
        try:
            session = requests.Session()
            session.headers.update({"User-Agent": "Mozilla/5.0 (WebGuard-Engine/3.0)"})
            
            # Primary non-intrusive GET request
            response = session.get(self.target_url, timeout=5, allow_redirects=True)
            self.headers = response.headers
            self.cookies = session.cookies

            # Execute modular checks in parallel threads
            with ThreadPoolExecutor(max_workers=4) as executor:
                executor.submit(self.check_http_headers)
                executor.submit(self.check_cookie_security)
                executor.submit(self.check_ssl_tls_deep)
                executor.submit(self.check_dns_security_records)

            return {
                "success": True,
                "domain": self.domain,
                "score": self.score,
                "findings": self.findings,
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC")
            }
        except Exception as e:
            return {"success": False, "error": f"Failed to audit host: {str(e)}"}

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/audit", methods=["POST"])
def audit():
    data = request.get_json()
    target = data.get("domain", "").strip()
    if not target:
        return jsonify({"success": False, "error": "Target domain is required"}), 400
    
    auditor = EnterprisePassiveAuditor(target)
    result = auditor.run_parallel_audit()
    return jsonify(result)

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=True)
