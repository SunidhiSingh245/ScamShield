from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase
from django.urls import reverse

from .engine import analyze_message
from .models import Analysis
from .url_engine import inspect_url


class URLInspectionTests(SimpleTestCase):
    def test_shortened_http_url(self):
        result = inspect_url("http://bit.ly/demo")

        self.assertEqual(result["domain"], "bit.ly")
        self.assertEqual(result["score"], 25)

    def test_ip_address(self):
        result = inspect_url("https://127.0.0.1/test")

        self.assertTrue(any(
            finding["name"] == "IP address as hostname"
            for finding in result["findings"]
        ))

    def test_invalid_inputs(self):
        for value in (
            "",
            "https://",
            "https://bad host.example",
            "ftp://example.com",
            "https://example.com:wrong",
        ):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    inspect_url(value)

    def test_normalized_domain(self):
        result = inspect_url("https://EXAMPLE.COM./test")

        self.assertEqual(result["domain"], "example.com")


class FinalFeatureTests(TestCase):
    def setUp(self):
        User = get_user_model()

        self.owner = User.objects.create_user(
            username="owner",
            password="TestPassword!123",
        )

        self.other = User.objects.create_user(
            username="other",
            password="OtherPassword!123",
        )

        self.analysis = Analysis.objects.create(
            owner=self.owner,
            message="Urgent share OTP",
            result=analyze_message("Urgent share OTP"),
        )

    def test_public_pages(self):
        for name in ("url_analyzer", "emergency"):
            with self.subTest(name=name):
                response = self.client.get(reverse(name))
                self.assertEqual(response.status_code, 200)

    def test_url_form(self):
        response = self.client.post(
            reverse("url_analyzer"),
            {"url": "http://bit.ly/demo"},
        )

        self.assertContains(response, "Shortened URL")

    def test_owner_can_download(self):
        self.client.force_login(self.owner)

        for kind in ("csv", "pdf"):
            with self.subTest(kind=kind):
                response = self.client.get(
                    reverse(
                        "export_analysis",
                        args=[self.analysis.pk, kind],
                    )
                )

                self.assertEqual(response.status_code, 200)

                if kind == "pdf":
                    self.assertTrue(
                        response.content.startswith(b"%PDF")
                    )
                else:
                    self.assertNotIn(
                        b"Urgent share OTP",
                        response.content,
                    )

    def test_another_user_cannot_download(self):
        self.client.force_login(self.other)

        for kind in ("csv", "pdf"):
            response = self.client.get(
                reverse(
                    "export_analysis",
                    args=[self.analysis.pk, kind],
                )
            )

            self.assertEqual(response.status_code, 404)

    def test_login_required_for_download(self):
        response = self.client.get(
            reverse(
                "export_analysis",
                args=[self.analysis.pk, "csv"],
            )
        )

        self.assertEqual(response.status_code, 302)