import ipaddress
import re
from urllib.parse import urlsplit


SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "shorturl.at",
}


def inspect_url(value):
    value = value.strip()

    if not value or len(value) > 2048:
        raise ValueError("Enter a URL of up to 2048 characters.")

    if any(character.isspace() for character in value):
        raise ValueError("URLs cannot contain spaces or line breaks.")

    if "://" not in value:
        value = "https://" + value

    try:
        parsed = urlsplit(value)

        if parsed.scheme.lower() not in {"http", "https"}:
            raise ValueError("Only HTTP and HTTPS URLs are supported.")

        if not parsed.hostname:
            raise ValueError("A website hostname is required.")

        # Accessing port also validates its format and range.
        parsed.port

        hostname = parsed.hostname.lower().rstrip(".")
        hostname = hostname.encode("idna").decode("ascii")
    except (ValueError, UnicodeError):
        raise ValueError("Enter a valid HTTP/HTTPS URL or domain.")

    try:
        ipaddress.ip_address(hostname)
        is_ip = True
    except ValueError:
        is_ip = False

        valid_label = re.compile(
            r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
        )

        if (
            len(hostname) > 253
            or "." not in hostname
            or any(
                not valid_label.fullmatch(label)
                for label in hostname.split(".")
            )
        ):
            raise ValueError("Enter a valid hostname.")

    findings = []

    def flag(name, weight, explanation):
        findings.append({
            "name": name,
            "weight": weight,
            "explanation": explanation,
        })

    if parsed.scheme.lower() == "http":
        flag(
            "HTTP connection",
            10,
            "This URL does not specify an encrypted HTTPS connection.",
        )

    if is_ip:
        flag(
            "IP address as hostname",
            15,
            "An IP address is used instead of a recognizable domain.",
        )

    if hostname in SHORTENERS:
        flag(
            "Shortened URL",
            15,
            "The visible address hides the final destination.",
        )

    if any(label.startswith("xn--") for label in hostname.split(".")):
        flag(
            "Internationalized domain",
            15,
            "Punycode is present. Inspect the domain for lookalike characters.",
        )

    if not is_ip and len(hostname.split(".")) > 4:
        flag(
            "Many hostname components",
            10,
            "A long subdomain chain can make the actual hostname confusing.",
        )

    if parsed.username is not None or parsed.password is not None:
        flag(
            "User information in URL",
            20,
            "Text before @ can disguise the destination shown afterward.",
        )

    if "%" in parsed.netloc:
        flag(
            "Encoded URL authority",
            15,
            "Encoding in the address authority requires careful inspection.",
        )

    if re.search(r"verify|kyc|login|reward|secure|update", hostname):
        flag(
            "Sensitive-action keyword",
            15,
            "The hostname contains an action keyword. This alone is weak evidence.",
        )

    score = min(
        100,
        sum(finding["weight"] for finding in findings),
    )

    return {
        "domain": hostname,
        "scheme": parsed.scheme.lower(),
        "score": score,
        "findings": findings,
    }