"""
generate_dataset.py
===================
Generates a synthetic labeled URL dataset for training.
Run this once to produce urldata.csv — or just use the pre-built one.

Usage:
    python ml/generate_dataset.py
"""

import csv
import random
import string
import os

random.seed(42)

BENIGN_DOMAINS = [
    'google.com', 'github.com', 'stackoverflow.com', 'wikipedia.org',
    'youtube.com', 'twitter.com', 'reddit.com', 'amazon.com',
    'netflix.com', 'microsoft.com', 'apple.com', 'linkedin.com',
    'medium.com', 'dev.to', 'docs.python.org', 'npmjs.com',
    'pypi.org', 'djangoproject.com', 'react.dev', 'mozilla.org',
    'cloudflare.com', 'digitalocean.com', 'heroku.com', 'vercel.app',
    'stripe.com', 'twilio.com', 'sendgrid.com', 'shopify.com',
    'wordpress.com', 'wix.com', 'squarespace.com', 'godaddy.com',
]

BENIGN_PATHS = [
    '/about', '/contact', '/home', '/products', '/services',
    '/blog/post-title', '/docs/getting-started', '/faq',
    '/pricing', '/careers', '/news/latest', '/support',
    '/api/v1/docs', '/user/profile', '/settings/account',
    '/search?q=python+tutorial', '/results?page=2',
    '/articles/2024/machine-learning', '/tutorials/beginners',
]

MALICIOUS_TLDs = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.club', '.online', '.site']

PHISHING_KEYWORDS = [
    'login', 'signin', 'verify', 'secure', 'account', 'update',
    'confirm', 'password', 'bank', 'paypal', 'apple-id', 'amazon',
    'microsoft-support', 'google-security', 'credential', 'auth',
]

SUSPICIOUS_PATHS = [
    '/login.php?redirect=http://evil.com',
    '/verify-account?token=abc123&user=victim',
    '/secure/update-password',
    '/account/suspended?action=reactivate',
    '/signin/confirm-identity',
    '/paypal/resolve-issue',
    '/microsoft/security-alert',
    '/apple/id-suspended',
    '/.exe', '/install.php', '/setup.php?cmd=exec',
]


def random_string(length=8):
    return ''.join(random.choices(string.ascii_lowercase + string.digits, k=length))


def random_ip():
    return f"{random.randint(1,255)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"


def generate_benign_url():
    domain = random.choice(BENIGN_DOMAINS)
    path = random.choice(BENIGN_PATHS)
    scheme = random.choices(['https://', 'http://'], weights=[90, 10])[0]
    subdomain = random.choices(['', 'www.', 'blog.', 'api.', 'docs.'], weights=[40, 40, 8, 7, 5])[0]
    return f"{scheme}{subdomain}{domain}{path}"


def generate_malicious_url():
    style = random.randint(1, 6)

    if style == 1:
        # IP-based URL
        ip = random_ip()
        path = random.choice(SUSPICIOUS_PATHS)
        return f"http://{ip}{path}"

    elif style == 2:
        # Typosquatting with phishing path
        kw = random.choice(PHISHING_KEYWORDS)
        tld = random.choice(MALICIOUS_TLDs)
        domain = f"{kw}-secure{random_string(4)}{tld}"
        path = random.choice(SUSPICIOUS_PATHS)
        return f"http://{domain}{path}"

    elif style == 3:
        # Long suspicious URL with many special chars
        domain = f"{''.join(random.choices(string.ascii_lowercase, k=12))}.com"
        params = '&'.join([f"param{i}={random_string(6)}" for i in range(random.randint(5, 10))])
        return f"http://{domain}/redirect?url=http%3A%2F%2Fevil.com&{params}&token={random_string(20)}"

    elif style == 4:
        # @ trick (redirects to malicious domain)
        legit = random.choice(BENIGN_DOMAINS)
        evil = random.choice(PHISHING_KEYWORDS) + random_string(5) + '.xyz'
        return f"http://{legit}@{evil}/login.php"

    elif style == 5:
        # Many subdomains
        kw = random.choice(PHISHING_KEYWORDS)
        subs = '.'.join([random_string(6) for _ in range(random.randint(3, 5))])
        tld = random.choice(MALICIOUS_TLDs)
        path = random.choice(SUSPICIOUS_PATHS)
        return f"http://{kw}.{subs}{tld}{path}"

    else:
        # Very long random URL (obfuscation)
        domain = f"secure-{random.choice(PHISHING_KEYWORDS)}-{''.join(random.choices(string.ascii_lowercase, k=16))}.com"
        path = '/' + '/'.join([random_string(8) for _ in range(random.randint(3, 6))])
        query = '?key=' + random_string(32) + '&redirect=' + random_string(20)
        return f"http://{domain}{path}{query}"


def generate_dataset(output_path: str, n_benign=1200, n_malicious=1000):
    rows = []

    for _ in range(n_benign):
        rows.append({'url': generate_benign_url(), 'label': 0})

    for _ in range(n_malicious):
        rows.append({'url': generate_malicious_url(), 'label': 1})

    random.shuffle(rows)

    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=['url', 'label'])
        writer.writeheader()
        writer.writerows(rows)

    print(f"[+] Dataset generated: {len(rows)} URLs -> {output_path}")
    print(f"    Benign:    {n_benign}")
    print(f"    Malicious: {n_malicious}")


if __name__ == '__main__':
    script_dir = os.path.dirname(os.path.abspath(__file__))
    output = os.path.join(script_dir, 'data', 'urldata.csv')
    generate_dataset(output)
