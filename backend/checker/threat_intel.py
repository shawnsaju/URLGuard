"""
threat_intel.py — URLGuard Threat Intelligence Module

Provides:
  - IP Address resolution
  - Web Server detection
  - Domain Age via WHOIS
  - Typosquatting detection (Levenshtein distance)
  - Whitelist / Blacklist check
  - Malware & Phishing heuristic detection
  - Composite Threat Score computation
"""

import socket
import re
import datetime
from urllib.parse import urlparse

# ──────────────────────────────────────────────
# WHOIS import (optional, graceful fallback)
# ──────────────────────────────────────────────
try:
    import whois as python_whois
    WHOIS_AVAILABLE = True
except ImportError:
    WHOIS_AVAILABLE = False

# ──────────────────────────────────────────────
# Levenshtein import (optional, graceful fallback)
# ──────────────────────────────────────────────
try:
    from Levenshtein import distance as lev_distance
    LEVENSHTEIN_AVAILABLE = True
except ImportError:
    LEVENSHTEIN_AVAILABLE = False

# ──────────────────────────────────────────────
# Requests import (optional, graceful fallback)
# ──────────────────────────────────────────────
try:
    import requests as req_lib
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False


# ──────────────────────────────────────────────
# WHITELIST — Trusted domains (bare domains only)
# ──────────────────────────────────────────────
WHITELIST_DOMAINS = {
    'google.com', 'www.google.com',
    'github.com', 'www.github.com',
    'microsoft.com', 'www.microsoft.com',
    'apple.com', 'www.apple.com',
    'amazon.com', 'www.amazon.com',
    'facebook.com', 'www.facebook.com',
    'twitter.com', 'www.twitter.com', 'x.com',
    'linkedin.com', 'www.linkedin.com',
    'youtube.com', 'www.youtube.com',
    'wikipedia.org', 'www.wikipedia.org',
    'stackoverflow.com', 'www.stackoverflow.com',
    'reddit.com', 'www.reddit.com',
    'netflix.com', 'www.netflix.com',
    'paypal.com', 'www.paypal.com',
    'dropbox.com', 'www.dropbox.com',
    'zoom.us', 'www.zoom.us',
    'slack.com', 'www.slack.com',
    'adobe.com', 'www.adobe.com',
    'cloudflare.com', 'www.cloudflare.com',
    'aws.amazon.com',
    'portal.azure.com',
    'accounts.google.com',
    'mail.google.com',
    'drive.google.com',
    'docs.google.com',
    'npmjs.com', 'www.npmjs.com',
    'pypi.org', 'www.pypi.org',
}

# ──────────────────────────────────────────────
# BLACKLIST — Suspicious TLDs, keywords, patterns
# ──────────────────────────────────────────────
BLACKLIST_TLDS = {
    '.xyz', '.tk', '.ml', '.ga', '.cf', '.gq',
    '.pw', '.top', '.click', '.link', '.work',
    '.party', '.download', '.win', '.accountant',
    '.loan', '.trade', '.date', '.racing', '.review',
    '.stream', '.gdn', '.faith', '.science', '.cricket',
}

BLACKLIST_KEYWORDS = [
    'secure-login', 'account-verify', 'update-payment',
    'confirm-identity', 'verify-account', 'reset-password-now',
    'suspended-account', 'free-prize', 'click-here',
    'unlock-account', 'your-account-suspended',
    'paypal-secure', 'apple-id-verify', 'netflix-account',
    'amazon-prize', 'microsoft-alert', 'google-verify',
    'wellsfargo', 'bankofamerica-secure', 'chase-bank-verify',
    '0ffice365', 'micros0ft', 'g00gle', 'paypa1',
]

# ──────────────────────────────────────────────
# TYPOSQUATTING — Popular brand domains to compare against
# ──────────────────────────────────────────────
POPULAR_BRANDS = [
    'google.com', 'gmail.com', 'youtube.com',
    'facebook.com', 'instagram.com', 'twitter.com', 'x.com',
    'microsoft.com', 'office365.com', 'outlook.com', 'hotmail.com',
    'apple.com', 'icloud.com',
    'amazon.com', 'aws.amazon.com',
    'paypal.com', 'ebay.com',
    'netflix.com', 'spotify.com',
    'github.com', 'gitlab.com',
    'linkedin.com', 'reddit.com',
    'dropbox.com', 'zoom.us',
    'wellsfargo.com', 'chase.com', 'bankofamerica.com', 'citibank.com',
    'coinbase.com', 'binance.com', 'blockchain.com',
    'walmart.com', 'target.com',
    'adobe.com', 'slack.com',
    'whatsapp.com', 'telegram.org',
    'wikipedia.org', 'stackoverflow.com',
]

# ──────────────────────────────────────────────
# PHISHING keywords  (more specific than blacklist)
# ──────────────────────────────────────────────
PHISHING_KEYWORDS = [
    'login', 'signin', 'verify', 'secure', 'account',
    'update', 'confirm', 'bank', 'password', 'credential',
    'billing', 'payment', 'invoice', 'suspended', 'unlock',
    'ebayisapi', 'webscr', 'cmd=_login',
]

MALWARE_KEYWORDS = [
    'download', 'install', 'setup', 'exe', 'zip', 'rar',
    'payload', 'dropper', 'malware', 'virus', 'ransomware',
    'keygen', 'crack', 'patch', 'activator', 'hack',
    'exploit', 'root', 'shell', 'backdoor', 'trojan',
]

# ──────────────────────────────────────────────
# HELPERS
# ──────────────────────────────────────────────

def _extract_hostname(url: str) -> str:
    """Extract bare hostname from URL string."""
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname or ''
        return hostname.lower().strip()
    except Exception:
        return ''


def _extract_bare_domain(hostname: str) -> str:
    """Return a more useful registered-domain-like value for the hostname."""
    if not hostname:
        return ''

    parts = hostname.split('.')
    if len(parts) >= 3 and parts[-2].lower() in {'co', 'com', 'org', 'net', 'edu', 'gov', 'mil', 'ac', 'sch'}:
        return '.'.join(parts[-3:])
    if len(parts) >= 2:
        return '.'.join(parts[-2:])
    return hostname


def _build_risk_reasons(url: str, hostname: str, wl_bl: dict, typo: dict, pm: dict,
                        domain_age_days, has_ip_domain: bool, ml_features: dict) -> list:
    """Create concise, human-readable reasons for the risk verdict."""
    reasons = []
    if wl_bl.get('is_blacklisted'):
        reasons.append(f"Domain is flagged by policy rules: {wl_bl.get('blacklist_reason')}")
    elif wl_bl.get('is_whitelisted'):
        reasons.append('Domain is on the trusted allow-list')

    if typo.get('detected'):
        reasons.append(f"Domain resembles a trusted brand and may be a typo-squat target ({typo.get('target')})")

    if pm.get('phishing_detected'):
        reasons.append('URL includes phishing-style signals such as login, verify, secure, account, or password wording')

    if pm.get('malware_detected'):
        reasons.append('URL contains malware-oriented indicators such as installer, payload, or executable language')

    if domain_age_days is not None and domain_age_days < 30:
        reasons.append('Domain is newly registered and often used for short-lived attacks')

    if has_ip_domain:
        reasons.append('The URL resolves to an IP address instead of a normal hostname')

    if ml_features.get('has_ip_address'):
        reasons.append('The URL uses an IP-based host, which is a common phishing pattern')

    if ml_features.get('has_suspicious_keywords'):
        reasons.append('The URL contains suspicious social-engineering keywords')

    if ml_features.get('num_subdomains', 0) > 3:
        reasons.append('The URL uses deep subdomain nesting that is often abused to impersonate brands')

    if ml_features.get('url_length', 0) > 180:
        reasons.append('The URL is unusually long, which can hide malicious destinations')

    if not url.lower().startswith('https://'):
        reasons.append('The link is not using HTTPS')

    return reasons[:6]


def _risk_level(score: int) -> str:
    if score >= 75:
        return 'critical'
    if score >= 55:
        return 'high'
    if score >= 35:
        return 'medium'
    return 'low'


# ──────────────────────────────────────────────
# 1. IP ADDRESS RESOLUTION
# ──────────────────────────────────────────────

def resolve_ip(hostname: str) -> str:
    """Resolve hostname to IPv4 address. Returns empty string on failure."""
    if not hostname:
        return ''
    # If already an IP, return as-is
    try:
        socket.inet_aton(hostname)
        return hostname
    except socket.error:
        pass
    try:
        return socket.gethostbyname(hostname)
    except (socket.gaierror, socket.herror, OSError):
        return ''


# ──────────────────────────────────────────────
# 2. WEB SERVER DETECTION
# ──────────────────────────────────────────────

def get_web_server(url: str) -> str:
    """
    Perform an HTTP HEAD request and return the Server header.
    Returns empty string if unavailable or error.
    """
    if not REQUESTS_AVAILABLE:
        return ''
    try:
        resp = req_lib.head(
            url,
            timeout=6,
            allow_redirects=True,
            headers={'User-Agent': 'URLGuard/1.0 (security scanner)'},
            verify=False,  # Don't fail on invalid certs
        )
        return resp.headers.get('Server', '') or resp.headers.get('X-Powered-By', '')
    except Exception:
        return ''


# ──────────────────────────────────────────────
# 3. DOMAIN AGE
# ──────────────────────────────────────────────

def get_domain_age(hostname: str) -> dict:
    """
    Query WHOIS for domain creation date.
    Returns dict: {days: int|None, creation_date: str|None, registrar: str|None}
    """
    result = {'days': None, 'creation_date': None, 'registrar': None}

    if not WHOIS_AVAILABLE or not hostname:
        return result

    # Strip leading www.
    bare = _extract_bare_domain(hostname)

    try:
        w = python_whois.whois(bare)
        if not w:
            return result

        # Registrar
        result['registrar'] = str(w.registrar) if w.registrar else None

        # Creation date — may be list or single value
        creation = w.creation_date
        if isinstance(creation, list):
            creation = creation[0]

        if creation and isinstance(creation, datetime.datetime):
            delta = datetime.datetime.utcnow() - creation.replace(tzinfo=None)
            result['days'] = max(0, delta.days)
            result['creation_date'] = creation.strftime('%Y-%m-%d')
        elif creation and isinstance(creation, datetime.date):
            delta = datetime.date.today() - creation
            result['days'] = max(0, delta.days)
            result['creation_date'] = creation.strftime('%Y-%m-%d')

    except Exception:
        pass

    return result


# ──────────────────────────────────────────────
# 4. WHITELIST / BLACKLIST CHECK
# ──────────────────────────────────────────────

def check_whitelist_blacklist(hostname: str, url: str) -> dict:
    """
    Check hostname against whitelist and blacklist rules.
    Returns: {is_whitelisted: bool, is_blacklisted: bool, blacklist_reason: str}
    """
    is_whitelisted = False
    is_blacklisted = False
    blacklist_reason = ''

    if not hostname:
        return {
            'is_whitelisted': False,
            'is_blacklisted': False,
            'blacklist_reason': 'No hostname',
        }

    bare_domain = _extract_bare_domain(hostname)

    # Whitelist check
    if hostname in WHITELIST_DOMAINS or bare_domain in WHITELIST_DOMAINS:
        is_whitelisted = True

    # Blacklist TLD check
    for tld in BLACKLIST_TLDS:
        if hostname.endswith(tld):
            is_blacklisted = True
            blacklist_reason = f'Suspicious TLD: {tld}'
            break

    # Blacklist keyword check (in full URL)
    if not is_blacklisted:
        url_lower = url.lower()
        for kw in BLACKLIST_KEYWORDS:
            if kw in url_lower:
                is_blacklisted = True
                blacklist_reason = f'Blacklisted pattern: "{kw}"'
                break

    return {
        'is_whitelisted': is_whitelisted,
        'is_blacklisted': is_blacklisted,
        'blacklist_reason': blacklist_reason,
    }


# ──────────────────────────────────────────────
# 5. TYPOSQUATTING DETECTION
# ──────────────────────────────────────────────

def check_typosquatting(hostname: str, url: str = '') -> dict:
    """
    Compare hostname to popular brand domains using Levenshtein distance or brand-name substring checks.
    Returns: {detected: bool, target: str, distance: int}
    """
    result = {'detected': False, 'target': None, 'distance': None}

    if not hostname:
        return result

    bare = _extract_bare_domain(hostname)

    if bare in POPULAR_BRANDS:
        return result

    host_text = hostname.lower()
    url_text = url.lower()
    for brand in POPULAR_BRANDS:
        brand_name = brand.split('.')[0]
        if brand_name in host_text or brand_name in url_text:
            result['detected'] = True
            result['target'] = brand
            result['distance'] = 1
            return result

    if not LEVENSHTEIN_AVAILABLE:
        return result

    best_target = None
    best_dist = 999

    for brand in POPULAR_BRANDS:
        dist = lev_distance(bare, brand)
        if dist < best_dist:
            best_dist = dist
            best_target = brand

    # Threshold: distance ≤ 2 is likely typosquatting
    if best_dist <= 2:
        result['detected'] = True
        result['target'] = best_target
        result['distance'] = best_dist

    return result


# ──────────────────────────────────────────────
# 6. PHISHING & MALWARE HEURISTICS
# ──────────────────────────────────────────────

def check_phishing_malware(url: str, hostname: str) -> dict:
    """
    Heuristic checks for phishing and malware indicators in the URL.
    Returns: {phishing_detected: bool, phishing_signals: list,
              malware_detected: bool, malware_signals: list}
    """
    url_lower = url.lower()
    phishing_signals = []
    malware_signals = []

    # Phishing: keyword scan in URL
    for kw in PHISHING_KEYWORDS:
        if kw in url_lower:
            phishing_signals.append(kw)

    # Phishing: IP as hostname
    try:
        socket.inet_aton(hostname)
        phishing_signals.append('IP address used as domain (no DNS)')
    except socket.error:
        pass

    # Phishing: @ symbol in URL
    if '@' in url:
        phishing_signals.append('@ symbol in URL (credential trick)')

    # Phishing: excessively long URL
    if len(url) > 200:
        phishing_signals.append(f'Abnormally long URL ({len(url)} chars)')

    # Phishing: excessive subdomains
    subdomain_count = hostname.count('.') - 1 if hostname else 0
    if subdomain_count > 3:
        phishing_signals.append(f'Deep subdomain nesting ({subdomain_count} levels)')

    # Malware: file extension check
    for kw in MALWARE_KEYWORDS:
        if kw in url_lower:
            malware_signals.append(kw)

    # Malware: common malware file extensions
    malware_exts = ['.exe', '.bat', '.cmd', '.msi', '.dmg', '.apk', '.js', '.vbs', '.ps1', '.jar']
    for ext in malware_exts:
        if url_lower.split('?')[0].endswith(ext):
            malware_signals.append(f'Potentially dangerous file extension ({ext})')

    return {
        'phishing_detected': len(phishing_signals) > 0,
        'phishing_signals': phishing_signals[:5],  # Cap at 5 signals
        'malware_detected': len(malware_signals) > 0,
        'malware_signals': malware_signals[:5],
    }


# ──────────────────────────────────────────────
# 7. COMPOSITE THREAT SCORE
# ──────────────────────────────────────────────

def compute_threat_score(
    ml_risk_score: int,
    is_blacklisted: bool,
    is_whitelisted: bool,
    typosquatting_detected: bool,
    phishing_detected: bool,
    malware_detected: bool,
    domain_age_days,
    has_ip_domain: bool,
) -> int:
    """
    Compute a composite 0–100 threat score from all intelligence signals.
    ML model risk score forms the base; other signals add/subtract.
    """
    score = ml_risk_score  # Base score from ML model

    # Whitelist → significant reduction
    if is_whitelisted:
        score = max(0, score - 40)

    # Blacklist → significant boost
    if is_blacklisted:
        score = min(100, score + 30)

    # Typosquatting → boost
    if typosquatting_detected:
        score = min(100, score + 20)

    # Phishing signals
    if phishing_detected:
        score = min(100, score + 15)

    # Malware signals
    if malware_detected:
        score = min(100, score + 15)

    # Very new domain (< 30 days) → suspicious
    if domain_age_days is not None and domain_age_days < 30:
        score = min(100, score + 15)
    elif domain_age_days is not None and domain_age_days > 365 * 5:
        # Old, established domain → slight reduction
        score = max(0, score - 5)

    # IP as domain
    if has_ip_domain:
        score = min(100, score + 10)

    return max(0, min(100, int(score)))


# ──────────────────────────────────────────────
# MAIN ORCHESTRATOR
# ──────────────────────────────────────────────

def get_threat_intel(url: str, ml_risk_score: int = 50, ml_features: dict = None) -> dict:
    """
    Main entry point — runs all intelligence checks and returns unified dict.

    Args:
        url: The URL to analyze
        ml_risk_score: Risk score from the ML model (0–100)
        ml_features: Feature dict from ML predictor

    Returns:
        dict with all intelligence fields
    """
    if ml_features is None:
        ml_features = {}

    hostname = _extract_hostname(url)
    bare_domain = _extract_bare_domain(hostname) if hostname else ''

    # 1. IP resolution
    ip_address = resolve_ip(hostname)

    # 2. Web server (fire quickly — separate HEAD request)
    web_server = get_web_server(url)

    # 3. Domain age
    domain_age_info = get_domain_age(hostname)

    # 4. Whitelist/Blacklist
    wl_bl = check_whitelist_blacklist(hostname, url)

    # 5. Typosquatting
    typo = check_typosquatting(hostname, url)

    # 6. Phishing & Malware
    pm = check_phishing_malware(url, hostname)

    # 7. Composite threat score
    has_ip_domain = bool(ml_features.get('has_ip_address', False))
    threat_score = compute_threat_score(
        ml_risk_score=ml_risk_score,
        is_blacklisted=wl_bl['is_blacklisted'],
        is_whitelisted=wl_bl['is_whitelisted'],
        typosquatting_detected=typo['detected'],
        phishing_detected=pm['phishing_detected'],
        malware_detected=pm['malware_detected'],
        domain_age_days=domain_age_info.get('days'),
        has_ip_domain=has_ip_domain,
    )

    risk_reasons = _build_risk_reasons(
        url=url,
        hostname=hostname,
        wl_bl=wl_bl,
        typo=typo,
        pm=pm,
        domain_age_days=domain_age_info.get('days'),
        has_ip_domain=has_ip_domain,
        ml_features=ml_features,
    )

    return {
        # Network
        'hostname': hostname,
        'bare_domain': bare_domain,
        'ip_address': ip_address,
        'web_server': web_server or 'Unknown',

        # Domain
        'domain_age_days': domain_age_info.get('days'),
        'domain_creation_date': domain_age_info.get('creation_date'),
        'registrar': domain_age_info.get('registrar'),

        # List membership
        'is_whitelisted': wl_bl['is_whitelisted'],
        'is_blacklisted': wl_bl['is_blacklisted'],
        'blacklist_reason': wl_bl['blacklist_reason'],

        # Typosquatting
        'typosquatting_detected': typo['detected'],
        'typosquatting_target': typo.get('target'),
        'typosquatting_distance': typo.get('distance'),

        # Threats
        'phishing_detected': pm['phishing_detected'],
        'phishing_signals': pm['phishing_signals'],
        'malware_detected': pm['malware_detected'],
        'malware_signals': pm['malware_signals'],

        # Composite score
        'threat_score': threat_score,
        'risk_level': _risk_level(threat_score),
        'risk_reasons': risk_reasons,
        'analysis_summary': 'High-confidence suspicious URL' if threat_score >= 60 else 'No major suspicious indicators found',
    }
