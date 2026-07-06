from django.test import SimpleTestCase

from checker.threat_intel import get_threat_intel


class ThreatIntelTests(SimpleTestCase):
    def test_phishing_url_emits_risk_reasons(self):
        intel = get_threat_intel(
            url='http://secure-paypal-login.xyz/signin?token=abc',
            ml_risk_score=20,
            ml_features={'has_ip_address': 0},
        )

        self.assertIn('risk_reasons', intel)
        self.assertTrue(len(intel['risk_reasons']) > 0)
        self.assertTrue(any('brand' in reason.lower() for reason in intel['risk_reasons']))
        self.assertTrue(intel['phishing_detected'])
