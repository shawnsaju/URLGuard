from django.db import models


class ScanHistory(models.Model):
    """Stores each URL scan result for history tracking."""

    LABEL_CHOICES = [
        ('safe', 'Safe'),
        ('malicious', 'Malicious'),
    ]

    url = models.URLField(max_length=2048)
    label = models.CharField(max_length=20, choices=LABEL_CHOICES)
    confidence = models.FloatField(help_text="Model confidence score (0.0 - 1.0)")
    risk_score = models.IntegerField(help_text="ML risk score 0-100")
    scanned_at = models.DateTimeField(auto_now_add=True)

    # ML Feature snapshot
    url_length = models.IntegerField(default=0)
    num_dots = models.IntegerField(default=0)
    num_hyphens = models.IntegerField(default=0)
    num_special_chars = models.IntegerField(default=0)
    has_ip = models.BooleanField(default=False)
    has_https = models.BooleanField(default=False)
    num_subdomains = models.IntegerField(default=0)
    has_suspicious_keywords = models.BooleanField(default=False)
    entropy = models.FloatField(default=0.0)

    # ── Threat Intelligence Fields ─────────────────────────────────────

    # Network info
    ip_address = models.CharField(max_length=45, blank=True, default='')
    web_server = models.CharField(max_length=200, blank=True, default='')

    # Domain intelligence
    domain_age_days = models.IntegerField(null=True, blank=True, default=None,
                                          help_text="Days since domain registration")
    domain_creation_date = models.CharField(max_length=20, blank=True, default='',
                                            help_text="Domain registration date (YYYY-MM-DD)")
    registrar = models.CharField(max_length=200, blank=True, default='')

    # List membership
    is_whitelisted = models.BooleanField(default=False)
    is_blacklisted = models.BooleanField(default=False)
    blacklist_reason = models.CharField(max_length=300, blank=True, default='')

    # Typosquatting
    typosquatting_detected = models.BooleanField(default=False)
    typosquatting_target = models.CharField(max_length=100, blank=True, default='')
    typosquatting_distance = models.IntegerField(null=True, blank=True, default=None)

    # Phishing & Malware
    phishing_detected = models.BooleanField(default=False)
    malware_detected = models.BooleanField(default=False)

    # Composite threat score (0–100, combines ML + all intel signals)
    threat_score = models.IntegerField(default=0, help_text="Composite threat score 0-100")

    class Meta:
        ordering = ['-scanned_at']
        verbose_name = 'Scan History'
        verbose_name_plural = 'Scan Histories'

    def __str__(self):
        return f"[{self.label.upper()}] {self.url[:60]} @ {self.scanned_at}"
