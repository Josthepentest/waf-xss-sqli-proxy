# robost_injection_detector.py
import re
import time
import json
import urllib.parse  # 🔹 CHANGE: Added to handle URL decoding safely
from collections import defaultdict, deque
from typing import Dict
import os

os.makedirs("reports",exist_ok= True)
# --- Signature lists (expanded & compiled) ---
SQLI_SIGS_RAW = [
    r"\bunion\b\s*\bselect\b",
    r"\binformation_schema\b",
    r"\bsleep\s*\(",
    r"\bbenchmark\b\s*\(",
    r"(--|#|/\*)",                             # SQL comment markers
    r";\s*(drop|alter|insert|update)\b",
    # tautologies like: ' OR '1'='1', OR 1=1, or 'or' 1=1 etc.
    r"\b(or|and)\b\s+['\"]?\s*1\s*['\"]?\s*=\s*['\"]?\s*1\s*['\"]?",
    r"['\"]\s*or\s+['\"]?1['\"]?\s*=\s*['\"]?1['\"]?",
    r"\b(or|and)\b\s+\d+\s*=\s*\d+",
    r"\bexec\b\s*\(",
    r"\bselect\b\s+.*\bfrom\b",                # generic select from
]

XSS_SIGS_RAW = [
    r"<\s*script\b",
    r"&lt;\s*script\b",                         # encoded <script
    r"on\w+\s*=",                               # event handlers: onload=, onclick=
    r"javascript\s*:",
    r"document\.cookie",
    r"alert\s*\(",
    r"innerHTML",
    r"data:\s*text\/html",
    r"<\s*img\b[^>]*on\w+\s*=",
    r"<\s*a\b[^>]*href\s*=\s*['\"]?javascript:",
    r"&#x",                                     # hex entity markup common in obfuscated payloads
]

SQLI_SIGS = [re.compile(p, re.IGNORECASE) for p in SQLI_SIGS_RAW]
XSS_SIGS = [re.compile(p, re.IGNORECASE) for p in XSS_SIGS_RAW]

RATE_WINDOW = 20  # seconds
RATE_THRESHOLD = 100  # requests per window for suspicious
BLOCKLIST = {}
BLOCK_DURATION = 300


# 🔹 CHANGE: Added weighted signature rules (for realistic criticality scoring)
PATTERN_WEIGHTS = {
    r"\bunion\b\s*\bselect\b": 100,               # UNION SELECT - data exfil
    r"\binformation_schema\b": 100,               # DB structure enumeration
    r"\bsleep\s*\(": 100,                         # Time-based SQLi
    r"\bbenchmark\b\s*\(": 100,                   # Benchmark SQLi
    r"(?:;|\b|[`'\"\s])\s*(?:drop)\s+table\b": 200,  # Critical DDL (drop table)
    r"(?:;|\b|[`'\"\s])\s*(?:alter)\s+table\b": 200, # Critical DDL (alter)
    r"(?:;|\b|[`'\"\s])\s*(?:insert)\s+(?:into)\b": 150, # Data manipulation
    r"(?:;|\b|[`'\"\s])\s*(?:delete)\s+from\b": 150,     # Data destruction
    r"\bselect\b\s+.*\bfrom\b": 90,               # Normal select queries
    r"(--|#|/\*)": 50,                            # SQL comments
    r"\b(or|and)\b\s+['\"]?\s*1\s*['\"]?\s*=\s*['\"]?\s*1\s*['\"]?": 40,  # tautology
    r"['\"]\s*or\s+['\"]?1['\"]?\s*=\s*['\"]?1['\"]?": 40,
    # XSS signatures (lower severity)
    r"<\s*script\b": 80,
    r"on\w+\s*=": 60,
}

# 🔹 CHANGE: Compile weighted rules for performance
COMPILED_WEIGHT_RULES = [(re.compile(p, re.IGNORECASE), w) for p, w in PATTERN_WEIGHTS.items()]


class SimpleDetector:
    def __init__(self):
        # per-key deque for rate limiting
        self.buckets = defaultdict(lambda: deque())
        self.score = 0

    def check_signatures(self, text: str):
        """
        Returns list of (type, pattern_text, matched_substring)
        """
        matches = []
        if not text:
            return matches

        for pat in SQLI_SIGS:
            m = pat.search(text)
            if m:
                matches.append(("sql_injection", pat.pattern, m.group(0)))

        for pat in XSS_SIGS:
            m = pat.search(text)
            if m:
                matches.append(("xss_injection", pat.pattern, m.group(0)))

        return matches

    def update_rate(self, key: str):
        now = time.time()
        dq = self.buckets[key]
        dq.append(now)
        # remove old entries
        while dq and dq[0] < now - RATE_WINDOW:
            dq.popleft()
        return len(dq)

    def cleanup_old_rates(self, now=None):
        now = now or time.time()
        keys_to_delete = []
        for key, dq in self.buckets.items():
            while dq and dq[0] < now - RATE_WINDOW:
                dq.popleft()
            if not dq:  # all entries expired
                keys_to_delete.append(key)
        for key in keys_to_delete:
            del self.buckets[key]

    def emit_alert(self, alert: dict):
        """Emit alert to console (pretty), append compact jsonl (machine) and pretty json + text summary for humans."""
        try:
            # determine severity label from score
            score = alert.get("score", 0)
            if score >= 80:
                severity = "CRITICAL"
                color = "\033[91m"  # red
            elif score >= 50:
                severity = "HIGH"
                color = "\033[93m"  # yellow
            elif score >= 30:
                severity = "MEDIUM"
                color = "\033[95m"  # magenta
            else:
                severity = "LOW"
                color = "\033[92m"  # green

            reset = "\033[0m"

            # Pretty output to console (human)
            print(f"{color}ALERT [{severity}] - score={score} from {alert.get('ip')}{reset}")
            # pretty JSON for console (readable)
            print(json.dumps(alert, indent=2, sort_keys=True))

            # Append compact JSONL for machine processing (unchanged format)
            with open("reports/detector_alerts.jsonl", "a") as f:
                f.write(json.dumps(alert) + "\n")

            # Also append a pretty JSON file (one JSON object per line, but indented) for analyst reference
            with open("reports/detector_alerts_pretty.json", "a") as f:
                f.write(json.dumps(alert, indent=2, sort_keys=True) + "\n\n")

            # Append a concise single-line human summary log for quick scanning
            timestamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(alert.get("ts", time.time())))
            reasons = ", ".join(alert.get("reasons", []))
            summary = f"[{timestamp}] {severity} {score}pts from {alert.get('ip')} method={alert.get('method')} path={alert.get('path')} reasons={reasons}\n"
            with open("reports/detector_alerts.log", "a") as f:
                f.write(summary)

        except Exception as e:
            # keep failure safe — don't interrupt detection on logging problems
            print(f"DEBUG: Failed to write alert: {e}")

    def block_key(self, key: str):
        """Add a key (IP/user/session) to the blocklist."""
        global BLOCKLIST
        BLOCKLIST[key] = time.time() + BLOCK_DURATION
        print(f"DEBUG: Added {key} to BLOCKLIST until {BLOCKLIST[key]}")

    def is_blocked(self, key: str) -> bool:
        """Check if a key is still blocked."""
        global BLOCKLIST
        now = time.time()
        expiry = BLOCKLIST.get(key)
        if expiry and now < expiry:
            return True
        elif expiry and now >= expiry:
            del BLOCKLIST[key]  # expired — remove
        return False

    # ⬇️⬇️ UPDATED analyze_request with Authorization/auth_token logic
    def analyze_request(
        self,
        ip: str,
        method: str,
        path: str,
        params: str,
        ua: str,
        cookies: Dict[str, str] = {},
        headers: Dict[str, str] = None,   # <-- Added headers argument (optional)
    ):
        """
        Main detection entrypoint used by the proxy.
        - ip: client IP (string)
        - method: HTTP method (GET/POST)
        - path: request path (e.g. /dvwa/vulnerabilities/sqli/)
        - params: combined, URL-decoded query + body text (string)
        - ua: user-agent string
        - cookies: dict of cookies
        - headers: optional dict of HTTP headers (for Authorization, etc.)
        Returns True if malicious, False otherwise.
        """
        
        headers = headers or {}

        # --- Composite identity resolution (UPDATED SECTION) ---
        auth_header = headers.get("Authorization") or headers.get("auth_token")
        user_id = cookies.get("user_id") or cookies.get("userid") or cookies.get("uid")
        session_id = cookies.get("session_id") or cookies.get("PHPSESSID") or cookies.get("JSESSIONID")

        if auth_header:
            composite_key = f"auth:{auth_header[:50]}"  # 🔹 Truncate for privacy
        elif user_id:
            composite_key = f"user:{user_id}"
        elif session_id:
            composite_key = f"session:{session_id}"
        else:
            composite_key = f"ip:{ip}"

        # --- Prepare scan text and normalize ---
        scan_text = f"{path} {params} {ua}"
        decoded = urllib.parse.unquote_plus(scan_text)  # 🔹 CHANGE: URL decode to catch encoded payloads
        normalized = re.sub(r"\s+", " ", decoded).strip()
        preview = normalized if len(normalized) <= 400 else normalized[:400] + "..."
        print("DEBUG: Detector scanning preview:", preview.replace("\n", " "))

        # 🔹 CHANGE: Weighted pattern matching replaces flat +60 scoring
        self.score = 0
        reasons = []
        matches_found = []

        for pat, weight in COMPILED_WEIGHT_RULES:
            m = pat.search(normalized)
            if m:
                snippet = m.group(0)
                matches_found.append((pat.pattern, snippet, weight))
                self.score += weight
                reasons.append(f"{pat.pattern}:{snippet[:100]}")

        if matches_found:
            print("DEBUG: Signature matches (weighted):")
            for pat_text, snippet, weight in matches_found:
                print(f"  - pattern={pat_text!r}, weight={weight}, matched={snippet!r}")

        # 🔹 Rate check remains same
        rate_count = self.update_rate(composite_key)
        print(f"DEBUG: rate_count for {composite_key} = {rate_count}")
        if rate_count >= RATE_THRESHOLD:
            self.score += 30
            reasons.append(f"high_rate:{rate_count}")

        # 🔹 Critical immediate block if destructive DDL is found
        if any(re.search(r"(?:\b|;)\s*(?:drop|alter|delete)\s+", normalized, re.IGNORECASE) for _ in [0]):
            self.score = max(self.score, 200)
            reasons.append("immediate_block:DDL")

        # Honeypot rule remains unchanged
        if "/.hidden_admin_check" in path:
            self.score += 100
            reasons.append("honeypot_hit")

        # 🔹 Trigger alert/block if severity high enough
        if self.score >= 30:
            alert = {
                "ip": ip,
                "score": self.score,
                "reasons": reasons,
                "method": method,
                "path": path,
                "params": params[:1000],
                "ua": ua,
                "ts": time.time()
            }
            self.emit_alert(alert)
            return True

        return False
