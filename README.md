# WebGuard // Automated Passive Web Security Engine

![Python](https://img.shields.io/badge/Python-3.10%2B-blue?style=for-the-badge&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.0%2B-000000?style=for-the-badge&logo=flask&logoColor=white)
![TailwindCSS](https://img.shields.io/badge/Tailwind_CSS-3.0-38B2AC?style=for-the-badge&logo=tailwind-css&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)

**WebGuard** is a high-performance, non-intrusive web security auditing tool. It evaluates a target domain's defensive posture in real-time by inspecting public HTTP response headers, cookie flags, SSL/TLS handshake metadata, and anti-spoofing DNS records. 

Instead of performing disruptive penetration tests, WebGuard acts as a **100% legal passive inspector**—identifying configuration gaps, assessing attacker exploit vectors, and outputting multi-layer code fixes across web servers and backend frameworks.

---

## Key Features

* **Passive Security Auditing:** Evaluates security posture purely through standard HTTP/HTTPS metadata without sending malicious payloads.
* **Dynamic Health Score (0–100):** Calculates a color-coded security rating based on standard severity penalties (High, Medium, Low).
* **Multi-Layer Remediation Grid:** Provides ready-to-copy configuration fixes tailored for **Nginx**, **Apache**, and **Backend Application Code** (Flask/Node/Express).
* **Parallel Execution Engine:** Leverages multi-threading (`ThreadPoolExecutor`) to query headers, SSL certificates, and DNS records concurrently.
* **Modern UI/UX:** Built with Tailwind CSS, glassmorphism UI elements, dark mode styling, and smooth hardware-accelerated transitions.

---

## Audited Defensive Parameters

| Parameter | Type | Security Objective |
| :--- | :--- | :--- |
| **Content-Security-Policy (CSP)** | Header | Mitigates Cross-Site Scripting (XSS) and data injection attacks. |
| **HTTP Strict Transport Security (HSTS)** | Header | Enforces encrypted HTTPS connections and prevents SSL stripping. |
| **X-Frame-Options** | Header | Protects visitors against Clickjacking and UI redressing. |
| **X-Content-Type-Options** | Header | Prevents browser MIME-sniffing exploits. |
| **Session Cookie Flags** | Cookie | Verifies `HttpOnly`, `Secure`, and `SameSite` attributes to prevent token theft. |
| **SSL/TLS Certificate** | Transport | Validates certificate expiration dates and trust chain health. |
| **DMARC Records** | DNS | Checks domain TXT records for email anti-spoofing enforcement. |

---
