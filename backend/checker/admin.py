from django.contrib import admin
from .models import ScanHistory


@admin.register(ScanHistory)
class ScanHistoryAdmin(admin.ModelAdmin):
    list_display = ['url', 'label', 'confidence', 'risk_score', 'scanned_at']
    list_filter = ['label', 'has_ip', 'has_https', 'has_suspicious_keywords']
    search_fields = ['url']
    readonly_fields = ['scanned_at']
    ordering = ['-scanned_at']
