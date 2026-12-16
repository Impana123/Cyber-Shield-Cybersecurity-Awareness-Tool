import unittest
from analyzer import analyze_url, evaluate_password, analyze_email_content

class TestCyberShieldInspectors(unittest.TestCase):

    def test_url_analyzer_safe(self):
        result = analyze_url("https://www.github.com")
        self.assertEqual(result["badge_color"], "success")
        self.assertLess(result["risk_score"], 20)

    def test_url_analyzer_risky_ip(self):
        result = analyze_url("http://192.168.1.1/login")
        self.assertGreaterEqual(result["risk_score"], 40)
        self.assertTrue(any(f["indicator"] == "Direct IP Address Hostname" for f in result["findings"]))

    def test_url_analyzer_at_symbol(self):
        result = analyze_url("https://trusted.com@malicious.com")
        self.assertTrue(any(f["indicator"] == "Embedded '@' Symbol" for f in result["findings"]))

    def test_password_evaluation_weak(self):
        result = evaluate_password("password")
        self.assertEqual(result["badge_color"], "danger")
        self.assertIn("CRITICAL", result["feedback"][0])

    def test_password_evaluation_strong(self):
        result = evaluate_password("Cyb3rSh13ld!Secure2026")
        self.assertEqual(result["badge_color"], "success")
        self.assertGreaterEqual(result["score"], 80)

    def test_email_analyzer_phishing(self):
        result = analyze_email_content("URGENT: Your account is suspended. Click here to verify your password immediately.")
        self.assertEqual(result["badge_color"], "danger")
        self.assertGreaterEqual(result["risk_score"], 50)

if __name__ == '__main__':
    unittest.main()
