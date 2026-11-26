import re
from urllib.parse import urlparse

SUSPICIOUS_WORDS = [
    'login', 'verify', 'secure', 'account', 'update', 'bank',
    'paypal', 'signin', 'confirm', 'free', 'win', 'alert', 'auth', 'kyc'
]
SUSPICIOUS_TLDS = ['.xyz', '.top', '.tk', '.ml', '.ga', '.cf', '.gq', '.net', '.info', '.buzz', '.click']

def extract_url_features(url: str) -> list:
    cleaned_url = url.strip()
    parsed = urlparse(cleaned_url if cleaned_url.startswith(('http://', 'https://')) else 'http://' + cleaned_url)
    hostname = parsed.netloc.lower()
    full_url = cleaned_url.lower()

    has_ip = 1 if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', hostname) else 0
    is_https = 1 if parsed.scheme == 'https' else 0
    url_len = len(full_url)
    host_len = len(hostname)
    dot_count = hostname.count('.')
    hyphen_count = full_url.count('-')
    at_count = full_url.count('@')
    slash_count = parsed.path.count('/')
    digit_count = sum(c.isdigit() for c in full_url)
    keyword_hits = sum(word in full_url for word in SUSPICIOUS_WORDS)
    bad_tld = 1 if any(hostname.endswith(tld) for tld in SUSPICIOUS_TLDS) else 0

    return [
        has_ip, is_https, url_len, host_len, dot_count,
        hyphen_count, at_count, slash_count, digit_count, keyword_hits, bad_tld
    ]