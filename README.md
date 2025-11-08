# 🛡️ Robust Injection Detector (WAF Monitor)

Small, local **Reverse Proxy** + detector written in Python to enforce defensive security policies. It detects and blocks **SQLi/XSS** payloads against local vulnerable VMs (e.g., OWASP DVWA / Mutillidae).

## ✨ Features
- **Weighted Signature Scoring:** Prioritizes critical payloads (e.g., UNION SELECT, <script>) for immediate blocking.
- **Composite Identity Tracking:** Rate-limits users based on session cookie or IP address to defeat simple bypasses.
- Signature-based SQLi & XSS detection
- Rate-based blocking & temporary blocklist
- URL & cookie rewriting so the browser stays on the proxy
- Console alerts and structured logs in `reports/`
- Runs locally; good for learning, demos, red/blue team practice

## 🚀 Usage
1.  **Clone the Repository:** Download the project files to your local machine using the SSH URL.
    ```bash
    git clone git@github.com:Josthepentest/waf-xss-sqli-proxy.git
    cd waf-xss-sqli-proxy
    ```
2.  **Installation:** Ensure the `requests` library is installed (`pip install requests`).
3. **Run:** Execute the script, providing the target IP and port:
    ```bash
    python3 waf_proxy.py <target_vm_ip> [target_port] [proxy_port]
    # Example: python3 waf_proxy.py 192.168.0.164 80 7070
    ```
4. **Configure Browser:** Set your browser's proxy settings to the WAF Monitor's IP and port (`http://<host-ip>:<proxy_port>`).
5. **Test:** Use attack tools (SQLmap, ZAP) or manual payloads against your vulnerable VM.

## ⚙️ Technical Showcase
- Built on Python's `http.server` for proxy handling.
- Uses `urllib.parse` for payload normalization and URL decoding.
- Session and rate data tracked using `defaultdict` and `deque` for performance.

## ⚠️ Safety & Privacy
This repository intentionally excludes sensitive files (session dumps, cookies). Do not store secrets here. This tool is for **educational and lab use only**. Do not use against external targets.

## License
MIT
