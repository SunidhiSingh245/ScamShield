import re
from urllib.parse import urlsplit


# Each rule contributes its weight once per message.
RULES = [
    {
        "name": "Request for security information",
        "pattern": (
            r"\b(?:share|send|tell|provide|enter|confirm)\b"
            r".{0,45}\b(?:otp|upi pin|password|cvv)\b"
        ),
        "weight": 30,
        "advice": (
            "Never share OTPs, UPI PINs, passwords or CVV. "
            "Verify unexpected requests independently."
        ),
    },
    {
        "name": "Urgent pressure",
        "pattern": (
            r"\b(?:urgent|immediately|act now|"
            r"within \d+ (?:minutes|hours))\b"
        ),
        "weight": 20,
        "advice": "Pause before acting. Pressure is a common scam tactic.",
    },
    {
        "name": "Threat of account suspension",
        "pattern": (
            r"\b(?:account|kyc)\b.{0,40}"
            r"\b(?:block|suspend|expire)\w*\b"
        ),
        "weight": 20,
        "advice": (
            "Check your account through the official bank app "
            "or a known official contact number."
        ),
    },
    {
        "name": "Upfront fee request",
        "pattern": (
            r"\b(?:registration|processing|advance|upfront)"
            r"\s+(?:fee|payment)\b"
        ),
        "weight": 25,
        "advice": (
            "Verify the organization independently before paying "
            "a registration or processing fee."
        ),
    },
    {
        "name": "Unrealistic investment promise",
        "pattern": (
            r"\b(?:guaranteed|double your|risk.free)\b"
            r".{0,45}\b(?:returns?|money|profits?|investment)\b"
        ),
        "weight": 20,
        "advice": (
            "Do not rely on guaranteed returns. Check the provider "
            "through official regulatory sources."
        ),
    },
    {
        "name": "Unexpected reward claim",
        "pattern": (
            r"\b(?:lottery|jackpot|won a prize|"
            r"claim your reward|free cashback)\b"
        ),
        "weight": 20,
        "advice": "Do not pay or reveal security information to claim a prize.",
    },
    {
        "name": "Authority or impersonation reference",
        "pattern": r"\b(?:rbi|cbi|police|bank officer|digital arrest)\b",
        "weight": 15,
        "advice": (
            "Verify the claimed identity independently. "
            "An organization name alone is weak evidence."
        ),
    },
    {
        "name": "Remote-access software reference",
        "pattern": r"\b(?:anydesk|teamviewer|screen.sharing|remote access)\b",
        "weight": 20,
        "advice": "Do not grant device access to unexpected callers.",
    },
]


CATEGORY_PATTERNS = {
    "UPI and payment fraud": r"\b(?:upi|refund|payment|qr code)\b",
    "Banking and KYC fraud": r"\b(?:bank|kyc|account)\b",
    "Phishing": r"\b(?:verify|login|password|click)\b",
    "Fake job and internship scams": r"\b(?:job|recruiter|internship)\b",
    "Investment fraud": r"\b(?:investment|invest|returns|trading)\b",
    "Digital arrest scams": r"\b(?:digital arrest|cbi|arrest warrant)\b",
    "Loan fraud": r"\b(?:loan|credit approval)\b",
    "Online shopping fraud": r"\b(?:shopping|delivery|order)\b",
    "Lottery and reward scams": r"\b(?:lottery|prize|reward|cashback)\b",
    "Cryptocurrency scams": r"\b(?:crypto|cryptocurrency|bitcoin)\b",
    "Identity impersonation": r"\b(?:rbi|cbi|police|bank officer)\b",
}


SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "shorturl.at",
}


def analyze_message(text):
    findings = []
    score = 0

    # Detect configured message patterns.
    for rule in RULES:
        matches = list(re.finditer(rule["pattern"], text, re.IGNORECASE))

        if matches:
            score += rule["weight"]

            findings.append({
                "name": rule["name"],
                "weight": rule["weight"],
                "matches": list(dict.fromkeys(
                    match.group(0) for match in matches
                )),
                "advice": rule["advice"],
            })

    # Extract links without opening or visiting them.
    urls = re.findall(r"https?://[^\s<>]+", text, re.IGNORECASE)
    domains = set()
    shortened_urls = []

    for raw_url in urls:
        cleaned_url = raw_url.rstrip(".,;!?)")

        try:
            hostname = urlsplit(cleaned_url).hostname
        except ValueError:
            continue

        if not hostname:
            continue

        hostname = hostname.lower().rstrip(".")
        domains.add(hostname)

        if hostname in SHORTENERS:
            shortened_urls.append(cleaned_url)

    # Count the shortened-link warning once.
    if shortened_urls:
        score += 15

        findings.append({
            "name": "Shortened URL",
            "weight": 15,
            "matches": shortened_urls,
            "advice": (
                "Shortened links hide their destination. "
                "Use a known official website instead."
            ),
        })

    score = min(score, 100)

    if score < 30:
        level = "Low"
    elif score < 60:
        level = "Medium"
    elif score < 80:
        level = "High"
    else:
        level = "Critical"

    categories = [
        name
        for name, pattern in CATEGORY_PATTERNS.items()
        if re.search(pattern, text, re.IGNORECASE)
    ]

    if not categories:
        categories = ["No specific category identified"]

    return {
        "score": score,
        "level": level,
        "findings": findings,
        "categories": categories,
        "domains": sorted(domains),
    }