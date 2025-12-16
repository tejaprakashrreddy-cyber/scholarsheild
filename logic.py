import re
from urllib.parse import urlparse

class PhishingScorer:
    def __init__(self):
        # Configuration: Risk Weights
        self.weights = {
            "urgency": 20,      # Weight per urgency keyword
            "link_short": 30,   # Weight for URL shorteners
            "link_ip": 50,      # Weight for IP-based URLs (e.g. http://123.45.66.1)
            "link_at": 40,      # Weight for '@' in URL (e.g. google.com@evil.com)
            "grammar_caps": 15, # Weight for excessive caps
            "grammar_punc": 10  # Weight for excessive punctuation (!!!)
        }

        # 1. Dictionary of Urgency/Panic Words
        self.urgency_words = [
            "immediate", "urgent", "suspend", "restrict", "warrant",
            "arrest", "breach", "verify", "lock", "fail", "incident",
            "official", "required", "limit", "expire", "terminate"
        ]

        # 2. Known URL Shorteners (often used to hide destinations)
        self.suspicious_domains = [
            "bit.ly", "tinyurl.com", "goo.gl", "ow.ly", "t.co", "is.gd"
        ]

    def _analyze_urgency(self, text):
        """Scans for keywords that induce panic."""
        score = 0
        findings = []
        text_lower = text.lower()
        
        for word in self.urgency_words:
            # We use regex to ensure we match whole words, not substrings
            # e.g., match "limit" but not "unlimited"
            if re.search(r'\b' + re.escape(word) + r'\b', text_lower):
                score += self.weights["urgency"]
                findings.append(f"Urgency keyword detected: '{word}'")
        
        return score, findings

    def _analyze_links(self, text):
        """Extracts and analyzes URLs for technical red flags."""
        score = 0
        findings = []
        
        # Regex to extract URLs
        urls = re.findall(r'(https?://[^\s]+)', text)
        
        for url in urls:
            # Check 1: Is it a known URL shortener?
            for domain in self.suspicious_domains:
                if domain in url:
                    score += self.weights["link_short"]
                    findings.append(f"Hidden destination (URL Shortener): {domain}")
            
            # Check 2: Is the host an IP address? (e.g. http://192.168.1.1)
            # This is very rare for legitimate university/business emails.
            if re.search(r'://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url):
                score += self.weights["link_ip"]
                findings.append("URL uses raw IP address instead of domain name")

            # Check 3: The '@' Redirection Trick
            # Browsers ignore everything before the @. 
            # e.g., http://www.google.com@malicious-site.com goes to malicious-site.
            if "@" in url:
                score += self.weights["link_at"]
                findings.append("URL uses '@' obscuration trick")

        return score, findings

    def _analyze_grammar_style(self, text):
        """Checks for mechanical indicators of poor quality/spam."""
        score = 0
        findings = []
        
        if not text:
            return 0, []

        # Check 1: Caps Lock Abuse (Shouting)
        # We only check if the text is long enough (e.g., > 10 chars)
        if len(text) > 10:
            caps_count = sum(1 for c in text if c.isupper())
            caps_ratio = caps_count / len(text)
            if caps_ratio > 0.30: # If > 30% of text is CAPS
                score += self.weights["grammar_caps"]
                findings.append("Excessive capitalization (shouting)")

        # Check 2: Punctuation Spam (e.g., "Verify Now!!!!")
        if re.search(r'[!?.]{3,}', text):
            score += self.weights["grammar_punc"]
            findings.append("Unprofessional punctuation usage (e.g., '!!!')")
            
        return score, findings

    def analyze(self, text):
        """Main orchestrator function."""
        total_score = 0
        all_findings = []

        # Run all analyzers
        u_score, u_findings = self._analyze_urgency(text)
        l_score, l_findings = self._analyze_links(text)
        g_score, g_findings = self._analyze_grammar_style(text)

        # Aggregate
        total_score = u_score + l_score + g_score
        all_findings = u_findings + l_findings + g_findings

        # Cap score at 100 for readability
        total_score = min(total_score, 100)

        # Determine Risk Label
        risk_label = "Low"
        if total_score > 70: risk_label = "CRITICAL"
        elif total_score > 40: risk_label = "High"
        elif total_score > 20: risk_label = "Medium"

        return {
            "score": total_score,
            "risk_label": risk_label,
            "details": all_findings
        }

