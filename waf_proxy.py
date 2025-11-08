import http.server
import requests
import urllib.parse
import socketserver
import gzip
import io
import time
import os
import sys
import re




# --- 1. Import Your Detector ---
from robost_injection_detector import SimpleDetector
import robost_injection_detector as detector_module

# --- Dynamic target + proxy base (UPDATED) ---
# Accept CLI args: python3 waf_proxy.py <target_host> [<target_port> [<proxy_port>]]
#  - arg1 = target host (optional)
#  - arg2 = target port (optional, default 80)
#  - arg3 = proxy listen port (optional, default 7070)

_cmdline_target = sys.argv[1] if len(sys.argv) > 1 else None
_cmdline_target_port = int(sys.argv[2]) if len(sys.argv) > 2 else None
_cmdline_proxy_port = int(sys.argv[3]) if len(sys.argv) > 3 else None

# Determine host IP (useful if you want other VMs to reach the proxy)
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect(("8.8.8.8", 80))
    HOST_IP = s.getsockname()[0]
    s.close()
except Exception:
    HOST_IP = "127.0.0.1"

# --- 2. Configuration (use CLI args if provided) ---
TARGET_HOST = _cmdline_target or '192.168.0.164'
TARGET_PORT = _cmdline_target_port or 80
PROXY_PORT = _cmdline_proxy_port or 7070

# PROXY_BASE must be computed after PROXY_PORT exists
PROXY_BASE = f"http://{HOST_IP}:{PROXY_PORT}"



last_cleanup_time = 0
detector = SimpleDetector()


class WAFProxyHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    # --- Fix: replace backend URLs in HTML/JS/CSS so browser stays on proxy ---
    def rewrite_content(self, content: str) -> str:
        target_base_with_port = f"http://{TARGET_HOST}:{TARGET_PORT}"
        target_base_no_port = f"http://{TARGET_HOST}"
        proxy_base = PROXY_BASE
        content = content.replace(target_base_with_port, proxy_base)
        content = content.replace(target_base_no_port, proxy_base)
        return content

    # --- Analyze request (unchanged logic) ---
    def do_request_analysis(self):

        """Extracts request data and calls SimpleDetector.analyze_request() correctly."""
        client_ip = self.client_address[0]
        method = self.command
        raw_path = self.path

        parsed = urllib.parse.urlparse(raw_path)
        path = parsed.path
        query = parsed.query or ""

        # --- Decode query string ---
        decoded_query = urllib.parse.unquote_plus(query)

        # --- Handle POST/PUT/PATCH body ---
        post_body_bytes = b""
        post_body_text = ""
        if method in ("POST", "PUT", "PATCH"):
            try:
                length = int(self.headers.get("Content-Length", 0))
            except Exception:
                length = 0
            if length > 0:
                post_body_bytes = self.rfile.read(length)
                try:
                    post_body_text = post_body_bytes.decode("utf-8", errors="replace")
                except Exception:
                    post_body_text = post_body_bytes.decode("latin-1", errors="replace")

        # --- Combine query + body for signature scanning ---
        combined_params = f"{decoded_query} {post_body_text}".strip()

        # --- Extract User-Agent and Cookies ---
        ua = self.headers.get("User-Agent", "Unknown")
        cookies = {}
        if "Cookie" in self.headers:
            for cookie_pair in self.headers["Cookie"].split(";"):
                if "=" in cookie_pair:
                    k, v = cookie_pair.split("=", 1)
                    cookies[k.strip()] = v.strip()

        # --- DEBUG: show what will be scanned ---
        preview = (combined_params[:200] + "...") if len(combined_params) > 200 else combined_params
        print(f"DEBUG: Scanning path={path}, params preview={preview}")
        auth_header = cookies.get("Authorization") or cookies.get("auth_token")
        session_id = cookies.get("sessionid") or cookies.get("PHPSESSID") or cookies.get("JSESSIONID")
        user_id = cookies.get("user_id") or cookies.get("userid") or cookies.get("uid")

        if auth_header:
            composite_key = f"auth:{auth_header}"
        elif session_id:
            composite_key = f"session:{session_id}"
        elif user_id:
            composite_key = f"user:{user_id}"
        else:
            composite_key = f"ip:{client_ip}"

        # --- Call your detector exactly as defined ---
        try:
            is_malicious = detector.analyze_request(
                ip=client_ip,
                method=method,
                path=path,
                params=combined_params,
                ua=ua,
                cookies=cookies
            )
        except Exception as e:
            print(f"ERROR: Detector crashed: {e}")
            is_malicious = False

        # --- DEBUG: detector decision ---
        print(f"DEBUG: Detector result => {is_malicious}")

        return bool(is_malicious), post_body_bytes


    # --- Fixed response handler ---
    def handle_response(self, response):
        try:
            # Handle redirect rewriting first
            if 300 <= response.status_code < 400:
                self.send_response(response.status_code)
                loc = response.headers.get('Location', '')
                if loc:
                    backend_base = f"http://{TARGET_HOST}:{TARGET_PORT}"
                    proxy_base = f"http://127.0.0.1:{PROXY_PORT}"
                    loc = loc.replace(backend_base, proxy_base)
                    loc = loc.replace(f"http://{TARGET_HOST}", proxy_base)
                    self.send_header("Location", loc)
                for k, v in response.headers.items():
                    if k.lower() not in ('location', 'transfer-encoding', 'connection'):
                        self.send_header(k, v)
                self.end_headers()
                return

            # Normal response
            content_type = response.headers.get('Content-Type', '').lower()
            encoding = response.headers.get('Content-Encoding', '').lower()
            content = response.content

            # --- Robust gzip check ---
            if 'gzip' in encoding:
                if len(content) > 2 and content[:2] == b'\x1f\x8b':
                    try:
                        buf = io.BytesIO(content)
                        with gzip.GzipFile(fileobj=buf, mode='rb') as f:
                            decompressed = f.read()
                        text = decompressed.decode('utf-8', errors='replace')
                        if any(t in content_type for t in ['text/html', 'text/css', 'javascript']):
                            text = self.rewrite_content(text)
                        outbuf = io.BytesIO()
                        with gzip.GzipFile(fileobj=outbuf, mode='wb') as f:
                            f.write(text.encode('utf-8'))
                        content = outbuf.getvalue()
                        response.headers['Content-Length'] = str(len(content))
                    except Exception as e:
                        print(f"DEBUG: gzip decode failed safely: {e}")
                        encoding = ''
                else:
                    print("DEBUG: Invalid gzip header detected, disabling gzip handling.")
                    encoding = ''
                    response.headers.pop('Content-Encoding', None)

            # --- Handle plain or rewritten HTML ---
            if 'gzip' not in encoding and any(t in content_type for t in ['text/html', 'text/css', 'javascript']):
                text = content.decode('utf-8', errors='replace')
                text = self.rewrite_content(text)
                content = text.encode('utf-8')
                response.headers['Content-Length'] = str(len(content))

            # --- ✅ Cookie Rewrite Fix ---
            rewritten_set_cookie = []
            set_cookie_values = []

            try:
                if hasattr(response.raw, "headers") and hasattr(response.raw.headers, "get_all"):
                    set_cookie_values = response.raw.headers.get_all("Set-Cookie") or []
                else:
                    sc = response.headers.get("Set-Cookie")
                    if sc:
                        set_cookie_values = [sc]
            except Exception:
                sc = response.headers.get("Set-Cookie")
                if sc:
                    set_cookie_values = [sc]

            for sc in set_cookie_values:
                cookie = sc
                cookie = re.sub(r";\s*Domain=[^;]+", "", cookie, flags=re.IGNORECASE)
                cookie = re.sub(r";\s*Secure", "", cookie, flags=re.IGNORECASE)
                cookie = cookie.strip().rstrip(';').strip()
                rewritten_set_cookie.append(cookie)

            filtered_headers = {
                k: v for k, v in response.headers.items()
                if k.lower() not in ('set-cookie', 'transfer-encoding', 'connection')
            }

            # --- Send headers ---
            self.send_response(response.status_code)

            # Send rewritten Set-Cookie headers first
            for cookie in rewritten_set_cookie:
                self.send_header('Set-Cookie', cookie)

            # Then send all other headers
            for k, v in filtered_headers.items():
                self.send_header(k, v)

            self.end_headers()
            self.wfile.write(content)

        except BrokenPipeError:
            print("DEBUG: client closed connection.")
        except Exception as e:
            print(f"ERROR during response handling: {e}")


    def do_GET(self):
        print(f"DEBUG: Incoming GET request: {self.path}")
        is_malicious, _ = self.do_request_analysis()
        self.forward_or_block(is_malicious, None)

    def do_POST(self):
        print(f"DEBUG: Incoming POST request: {self.path}")
        is_malicious, data = self.do_request_analysis()
        self.forward_or_block(is_malicious, data)

    
    def forward_or_block(self, is_malicious, data=None):
        client_ip = self.client_address[0]
        global last_cleanup_time
        now = time.time()
        if now - last_cleanup_time >= 10:
            detector.cleanup_old_rates()
            last_cleanup_time = now
        

        # --- Determine composite key again (same logic as before) ---
        cookies = {}
        if "Cookie" in self.headers:
            for cookie_pair in self.headers["Cookie"].split(";"):
                if "=" in cookie_pair:
                    k, v = cookie_pair.split("=", 1)
                    cookies[k.strip()] = v.strip()

        auth_header = cookies.get("Authorization") or cookies.get("auth_token")
        session_id = cookies.get("sessionid") or cookies.get("PHPSESSID") or cookies.get("JSESSIONID")
        user_id = cookies.get("user_id") or cookies.get("userid") or cookies.get("uid")

        if auth_header:
            composite_key = f"auth:{auth_header}"
        elif session_id:
            composite_key = f"session:{session_id}"
        elif user_id:
            composite_key = f"user:{user_id}"
        else:
            composite_key = f"ip:{client_ip}"

        # --- Step 1: Check active blocklist ---
        if detector.is_blocked(composite_key):
            print(f"\033[91m[BLOCKED]\033[0m (still active): {composite_key}")
            self.send_response(403)
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            self.wfile.write(
                b"<html><body><h1>403 Forbidden</h1><p>You are temporarily blocked due to suspicious activity.</p></body></html>"
            )
            return


        # Tiered blocking logic
        # --- Step 2: Intelligent blocking logic ---
        rate = len(detector.buckets.get(composite_key, []))
        score = detector.score  # cached for readability

        if is_malicious:
            # 1️⃣ Critical attack: block immediately
            if score >= 80:
                print(f"\033[91m[BLOCK]\033[0m CRITICAL attack (score={score}) from {composite_key}")
                detector.block_key(composite_key)
                self.send_response(403)
                self.send_header('Content-Type', 'text/html')
                self.end_headers()
                self.wfile.write(
                    b"<html><body><h1>403 Forbidden</h1><p>Critical attack blocked by WAF.</p></body></html>"
                )
                return

            # 2️⃣ Repeated suspicious behavior: rate-based block
            elif score >= 50 and rate > detector_module.RATE_THRESHOLD * 2:
                print(f"\033[93m[RATE-BLOCK]\033[0m Suspicious repeated behavior (score={score}) from {composite_key}")
                detector.block_key(composite_key)
                self.send_response(403)
                self.send_header('Content-Type', 'text/html')
                self.end_headers()
                self.wfile.write(
                    b"<html><body><h1>403 Forbidden</h1><p>Too many suspicious requests detected. You are temporarily blocked.</p></body></html>"
                )
                return

            # 3️⃣ Mild anomalies: just log + continue
            elif score >= 30:
                print(f"\033[93m[ALERT]\033[0m Suspicious request (score={score}) from {composite_key} — monitored only")
            else:
                print(f"\033[94m[INFO]\033[0m Low-risk anomaly (score={score}) — allowed")

        else:
            print(f"\033[92m[OK]\033[0m Forwarding safe request from {composite_key}")

        

        # Forward to backend
        url_parts = urllib.parse.urlparse(self.path)
        forward_url = f"http://{TARGET_HOST}:{TARGET_PORT}{url_parts.path}"
        if url_parts.query:
            forward_url += f"?{url_parts.query}"

        print(f"DEBUG: Forwarding to: {forward_url}")

        cookies_to_forward = {}
        if 'Cookie' in self.headers:
            for c in self.headers['Cookie'].split(';'):
                if '=' in c:
                    k, v = c.split('=', 1)
                    cookies_to_forward[k.strip()] = v.strip()

        try:
            forward_headers = {
                k: v for k, v in self.headers.items()
                if k.lower() not in ['host', 'proxy-connection', 'connection', 'cookie']
            }
            forward_headers['Host'] = f"{TARGET_HOST}"
            forward_headers['Accept-Encoding'] = 'gzip, deflate'

            response = requests.request(
                method=self.command,
                url=forward_url,
                headers=forward_headers,
                data=data,
                cookies=cookies_to_forward,
                allow_redirects=False,
                stream=True,
                timeout=10,
                verify=False
            )
            self.handle_response(response)

        except requests.exceptions.RequestException as e:
            print(f"Error forwarding: {e}")
            self.send_error(503, "Target Unavailable")


if __name__ == '__main__':
    server_address = ('', PROXY_PORT)
    try:
        httpd = socketserver.ThreadingTCPServer(server_address, WAFProxyHandler)
        print("----------------------------------------------------------")
        print(f"✅ WAF Monitor running on http://{HOST_IP}:{PROXY_PORT}")
        print(f"  (Forwarding to: http://{TARGET_HOST}:{TARGET_PORT})")
        print(f"  Proxy base for URL rewrite: {PROXY_BASE}")
        print(f"  Threshold: {detector_module.RATE_THRESHOLD} reqs per {detector_module.RATE_WINDOW}s")
        print("----------------------------------------------------------")
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("✅ All sockets closed. Exiting cleanly.\n")
        httpd.server_close()
    except PermissionError:
        print(f"ERROR: Cannot bind port {PROXY_PORT}. Try above 1024.")
    except Exception as e:
        print(f"Unexpected error: {e}")



