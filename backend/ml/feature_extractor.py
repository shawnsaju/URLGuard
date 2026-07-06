"""
feature_extractor.py
====================
Extracts a fixed-length feature vector from a raw URL string.
Used both during model training and at inference time.

Features extracted (15 total):
  1.  url_length           — total character count of the URL
  2.  domain_length        — length of the domain part
  3.  path_length          — length of the path + query string
  4.  num_dots             — number of '.' characters
  5.  num_hyphens          — number of '-' characters
  6.  num_underscores      — number of '_' characters
  7.  num_at              — number of '@' characters (almost always phishing)
  8.  num_special_chars    — total of ?, =, &, %, # combined
  9.  num_slashes          — number of '/' characters
  10. has_ip_address       — 1 if domain is a raw IPv4 address
  11. has_https            — 1 if scheme is https
  12. num_subdomains       — depth of subdomains (dots in hostname - 1)
  13. has_suspicious_keywords — 1 if URL contains phishing-indicative words
  14. token_entropy        — Shannon entropy of the domain string (randomness)
  15. path_depth           — number of path segments
"""

import re
import math
from urllib.parse import urlparse


# Known phishing / social engineering keywords
SUSPICIOUS_KEYWORDS = [
    'login', 'signin', 'sign-in', 'account', 'verify', 'verification',
    'secure', 'security', 'update', 'confirm', 'password', 'credential',
    'bank', 'paypal', 'apple', 'google', 'microsoft', 'amazon',
    'support', 'help', 'suspended', 'urgent', 'alert', 'warning',
    'free', 'prize', 'winner', 'click', 'billing', 'invoice',
]


def _shannon_entropy(text: str) -> float:
    """Compute Shannon entropy of a string."""
    if not text:
        return 0.0
    freq = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    total = len(text)
    entropy = 0.0
    for count in freq.values():
        p = count / total
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def _is_ip_address(hostname: str) -> bool:
    """Return True if the hostname looks like a raw IPv4 address."""
    pattern = re.compile(
        r'^(\d{1,3}\.){3}\d{1,3}$'
    )
    return bool(pattern.match(hostname))


def extract_features(url: str) -> dict:
    """
    Extract features from a URL string and return a dictionary.

    Parameters
    ----------
    url : str
        Raw URL string (should start with http:// or https://).

    Returns
    -------
    dict
        Feature dictionary with 15 named numeric features.
    """
    # Ensure parseable
    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url

    try:
        parsed = urlparse(url)
    except Exception:
        parsed = None

    hostname = parsed.hostname or '' if parsed else ''
    path = parsed.path or '' if parsed else ''
    query = parsed.query or '' if parsed else ''
    scheme = parsed.scheme or '' if parsed else ''
    full_path = path + ('?' + query if query else '')

    url_lower = url.lower()

    features = {
        # --- Length features ---
        'url_length':    len(url),
        'domain_length': len(hostname),
        'path_length':   len(full_path),

        # --- Special character counts ---
        'num_dots':           url.count('.'),
        'num_hyphens':        url.count('-'),
        'num_underscores':    url.count('_'),
        'num_at':             url.count('@'),
        'num_special_chars':  sum(url.count(c) for c in ['?', '=', '&', '%', '#']),
        'num_slashes':        url.count('/'),

        # --- Binary / categorical ---
        'has_ip_address':            int(_is_ip_address(hostname)),
        'has_https':                 int(scheme == 'https'),
        'has_suspicious_keywords':   int(any(kw in url_lower for kw in SUSPICIOUS_KEYWORDS)),

        # --- Structural ---
        'num_subdomains': max(0, hostname.count('.') - 1),
        'path_depth':     len([p for p in path.split('/') if p]),

        # --- Entropy ---
        'token_entropy': _shannon_entropy(hostname),
    }

    return features


def features_to_vector(features: dict) -> list:
    """
    Convert a features dictionary to an ordered numeric list
    suitable for scikit-learn input.
    """
    ordered_keys = [
        'url_length', 'domain_length', 'path_length',
        'num_dots', 'num_hyphens', 'num_underscores',
        'num_at', 'num_special_chars', 'num_slashes',
        'has_ip_address', 'has_https', 'has_suspicious_keywords',
        'num_subdomains', 'path_depth', 'token_entropy',
    ]
    return [features.get(k, 0) for k in ordered_keys]
