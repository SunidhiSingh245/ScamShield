from django import forms
from django.contrib.auth import get_user_model
from django.contrib.auth.forms import UserCreationForm

from .models import ScamReport


class MessageAnalysisForm(forms.Form):
    message = forms.CharField(
        label="Suspicious message",
        min_length=5,
        max_length=5000,
        widget=forms.Textarea(
            attrs={
                "rows": 7,
                "placeholder": (
                    "Paste a simulated or sanitized suspicious message..."
                ),
            }
        ),
        help_text=(
            "Remove personal details first. Never enter real OTPs, "
            "PINs, passwords or account numbers."
        ),
    )


class RegistrationForm(UserCreationForm):
    class Meta(UserCreationForm.Meta):
        model = get_user_model()
        fields = ("username",)


class ScamReportForm(forms.ModelForm):
    consent = forms.BooleanField(
        label=(
            "I removed personal and financial information from "
            "the title and description and understand that this "
            "report requires administrator review."
        ),
        required=True,
    )

    class Meta:
        model = ScamReport

        fields = (
            "title",
            "description",
            "channel",
        )

        widgets = {
            "title": forms.TextInput(
                attrs={
                    "placeholder": "Example: Demo suspicious KYC request",
                }
            ),
            "description": forms.Textarea(
                attrs={
                    "rows": 6,
                    "placeholder": (
                        "Describe the suspicious request without "
                        "including private information."
                    ),
                }
            ),
        }

        help_texts = {
            "title": (
                "Use a neutral title. Do not include personal information."
            ),
            "description": (
                "Remove names, phone numbers, email addresses, account "
                "details, OTPs and passwords. Public website domains "
                "may be included. Your text is not automatically redacted."
            ),
        }
class URLAnalysisForm(forms.Form):
    url = forms.CharField(
        label="URL or website domain",
        max_length=2048,
        widget=forms.TextInput(
            attrs={
                "placeholder": "https://verify-wallet.example/kyc",
            }
        ),
    )

    def clean_url(self):
        from .url_engine import inspect_url

        value = self.cleaned_data["url"]

        try:
            inspect_url(value)
        except ValueError as error:
            raise forms.ValidationError(str(error))

        return value