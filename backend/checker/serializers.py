from rest_framework import serializers
from .models import ScanHistory


class ScanHistorySerializer(serializers.ModelSerializer):
    """Serializer for scan history records."""

    class Meta:
        model = ScanHistory
        fields = [
            'id',
            'url',
            'label',
            'confidence',
            'risk_score',
            'threat_score',
            'scanned_at',
            # ML features
            'url_length',
            'num_dots',
            'num_hyphens',
            'num_special_chars',
            'has_ip',
            'has_https',
            'num_subdomains',
            'has_suspicious_keywords',
            'entropy',
            # Threat intel
            'ip_address',
            'web_server',
            'domain_age_days',
            'domain_creation_date',
            'registrar',
            'is_whitelisted',
            'is_blacklisted',
            'blacklist_reason',
            'typosquatting_detected',
            'typosquatting_target',
            'typosquatting_distance',
            'phishing_detected',
            'malware_detected',
        ]


class URLCheckRequestSerializer(serializers.Serializer):
    """Serializer to validate incoming URL check requests."""
    url = serializers.CharField(max_length=2048, required=True)

    def validate_url(self, value):
        value = value.strip()
        if not value:
            raise serializers.ValidationError("URL cannot be empty.")
        # Add http:// prefix if missing so the model can parse it
        if not value.startswith(('http://', 'https://')):
            value = 'http://' + value
        return value


class URLCheckResponseSerializer(serializers.Serializer):
    """Serializer for the URL check API response."""
    url = serializers.CharField()
    label = serializers.CharField()
    confidence = serializers.FloatField()
    risk_score = serializers.IntegerField()
    features = serializers.DictField()
    scan_id = serializers.IntegerField()
    threat_intel = serializers.DictField()
