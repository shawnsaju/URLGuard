import sys
import os

# Ensure the ml module is importable from the backend root
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from django.utils.decorators import method_decorator
from django.views.decorators.csrf import csrf_exempt
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status
from rest_framework.generics import ListAPIView

from .models import ScanHistory
from .serializers import (
    ScanHistorySerializer,
    URLCheckRequestSerializer,
)

from ml.predictor import predict_url
from .threat_intel import get_threat_intel


class URLCheckView(APIView):
    """
    POST /api/check/
    Accepts a URL, runs ML prediction + threat intelligence, stores result, returns analysis.
    """

    def post(self, request):
        serializer = URLCheckRequestSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

        url = serializer.validated_data['url']

        # ── ML Prediction ──────────────────────────────────────────────
        try:
            result = predict_url(url)
        except Exception as e:
            return Response(
                {'error': f'Prediction failed: {str(e)}'},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR
            )

        features = result['features']

        # ── Threat Intelligence ────────────────────────────────────────
        try:
            intel = get_threat_intel(
                url=url,
                ml_risk_score=result['risk_score'],
                ml_features=features,
            )
        except Exception as e:
            # Never let intel failure break the whole scan
            intel = {
                'hostname': '', 'bare_domain': '', 'ip_address': '', 'web_server': 'Unknown',
                'domain_age_days': None, 'domain_creation_date': None, 'registrar': None,
                'is_whitelisted': False, 'is_blacklisted': False, 'blacklist_reason': '',
                'typosquatting_detected': False, 'typosquatting_target': None, 'typosquatting_distance': None,
                'phishing_detected': False, 'phishing_signals': [],
                'malware_detected': False, 'malware_signals': [],
                'threat_score': result['risk_score'],
            }

        # ── Merge Intel and Update Label ───────────────────────────────
        final_risk_score = max(result['risk_score'], intel.get('threat_score', result['risk_score']))
        final_label = result['label']

        reasons = intel.get('risk_reasons', [])
        if (
            final_risk_score >= 55
            or intel.get('typosquatting_detected')
            or intel.get('phishing_detected')
            or intel.get('malware_detected')
            or intel.get('is_blacklisted')
        ):
            final_label = 'malicious'
        elif final_risk_score < 40 and not intel.get('is_blacklisted') and not reasons:
            final_label = 'safe'

        result['risk_score'] = final_risk_score
        result['label'] = final_label
        result['threat_intel'] = intel
        result['risk_reasons'] = reasons
        result['analysis_summary'] = intel.get('analysis_summary', 'Scan completed successfully')

        # ── Persist to database ────────────────────────────────────────
        scan = ScanHistory.objects.create(
            url=url,
            label=result['label'],
            confidence=result['confidence'],
            risk_score=result['risk_score'],
            url_length=features.get('url_length', 0),
            num_dots=features.get('num_dots', 0),
            num_hyphens=features.get('num_hyphens', 0),
            num_special_chars=features.get('num_special_chars', 0),
            has_ip=features.get('has_ip_address', False),
            has_https=features.get('has_https', False),
            num_subdomains=features.get('num_subdomains', 0),
            has_suspicious_keywords=features.get('has_suspicious_keywords', False),
            entropy=features.get('token_entropy', 0.0),
            # Intel fields
            ip_address=intel.get('ip_address', ''),
            web_server=intel.get('web_server', ''),
            domain_age_days=intel.get('domain_age_days'),
            domain_creation_date=intel.get('domain_creation_date') or '',
            registrar=intel.get('registrar') or '',
            is_whitelisted=intel.get('is_whitelisted', False),
            is_blacklisted=intel.get('is_blacklisted', False),
            blacklist_reason=intel.get('blacklist_reason', ''),
            typosquatting_detected=intel.get('typosquatting_detected', False),
            typosquatting_target=intel.get('typosquatting_target') or '',
            typosquatting_distance=intel.get('typosquatting_distance'),
            phishing_detected=intel.get('phishing_detected', False),
            malware_detected=intel.get('malware_detected', False),
            threat_score=result['risk_score'],
        )

        return Response({
            'url': url,
            'label': result['label'],
            'confidence': result['confidence'],
            'risk_score': result['risk_score'],
            'features': features,
            'scan_id': scan.id,
            'threat_intel': intel,
            'risk_reasons': result.get('risk_reasons', []),
            'analysis_summary': result.get('analysis_summary', 'Scan completed successfully'),
        }, status=status.HTTP_200_OK)


class ScanHistoryListView(ListAPIView):
    """
    GET /api/history/
    Returns the last 50 scan records.
    DELETE /api/history/
    Clears all scan records.
    """
    queryset = ScanHistory.objects.all()[:50]
    serializer_class = ScanHistorySerializer

    def delete(self, request):
        ScanHistory.objects.all().delete()
        return Response({'status': 'cleared'}, status=status.HTTP_204_NO_CONTENT)


class StatsView(APIView):
    """
    GET /api/stats/
    Returns aggregate statistics about scans.
    """

    def get(self, request):
        total = ScanHistory.objects.count()
        malicious = ScanHistory.objects.filter(label='malicious').count()
        safe = ScanHistory.objects.filter(label='safe').count()

        # Recent 10 risk scores for sparkline
        recent = list(
            ScanHistory.objects.values('risk_score', 'threat_score', 'label', 'scanned_at')
            .order_by('-scanned_at')[:10]
        )

        return Response({
            'total_scans': total,
            'malicious_count': malicious,
            'safe_count': safe,
            'malicious_rate': round((malicious / total * 100), 1) if total > 0 else 0,
            'recent': recent,
        })
