"""E-mail parsing, URL/domain extraction and rule-based phishing indicators."""
from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from email import policy
from email.parser import Parser
from email.utils import parseaddr
from urllib.parse import urlparse

URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"'\)\]\}]+", re.IGNORECASE)
IP_HOST_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
EMAIL_IN_TEXT_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly", "rb.gy",
    "shorturl.at", "rebrand.ly", "bit.do", "tiny.cc", "shorte.st", "adf.ly", "bl.ink",
    "snip.ly", "buff.ly", "lnkd.in", "t.ly", "s.id", "urlz.fr", "clck.ru", "v.gd",
}

SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "work", "click", "link",
    "buzz", "loan", "country", "stream", "download", "racing", "win", "bid", "icu",
    "cam", "rest", "bar", "monster", "quest", "cyou", "sbs", "cfd", "fit", "kim",
    "men", "date", "review", "party", "science", "gdn", "life", "today", "email",
    "support", "lol", "bond", "casa", "uno", "makeup", "hair", "skin", "beauty",
}

FREE_MAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "aol.com", "icloud.com",
    "mail.com", "yandex.com", "protonmail.com", "proton.me", "gmx.com", "zoho.com",
    "live.com", "msn.com",
}

BRANDS = {
    "paypal", "apple", "microsoft", "google", "gmail", "outlook", "office365", "amazon",
    "netflix", "facebook", "instagram", "whatsapp", "mtn", "vodafone", "telecel",
    "airteltigo", "dhl", "fedex", "ecobank", "stanbic", "absa", "calbank", "fidelity",
    "gtbank", "zenith", "accessbank", "firstatlantic", "ghana", "linkedin", "dropbox",
    "adobe", "binance", "coinbase", "mastercard", "visa", "verizon", "at&t",
}

# Well-known legitimate domains we never spend VirusTotal quota on.
TRUSTED_DOMAINS = {
    "google.com", "gmail.com", "youtube.com", "microsoft.com", "office.com", "live.com",
    "outlook.com", "apple.com", "icloud.com", "amazon.com", "github.com", "linkedin.com",
    "facebook.com", "instagram.com", "whatsapp.com", "twitter.com", "x.com", "paypal.com",
    "netflix.com", "dropbox.com", "adobe.com", "zoom.us", "slack.com", "cloudflare.com",
    "wikipedia.org", "gov.uk", "who.int", "un.org",
}

URGENCY_TERMS = [
    "urgent", "immediately", "act now", "within 24 hours", "within 24hrs", "within 48 hours",
    "expires today", "expires soon", "expires in", "last warning", "final notice",
    "final warning", "failure to comply", "account will be suspended",
    "account has been suspended", "account suspended", "suspended", "deactivated",
    "unusual activity", "unusual sign-in", "suspicious activity", "verify your account",
    "verify your identity", "confirm your account", "update your payment",
    "limited time", "time-sensitive", "as soon as possible", "avoid suspension",
]

CREDENTIAL_TERMS = [
    "password", "login", "log in", "sign in", "sign-in", "username", "credentials",
    "your pin", "otp", "one-time", "verification code", "card number", "cvv",
    "bank account", "account number", "bvn", "ghana card", "security code",
    "date of birth", "confirm your details", "re-enter your",
]

FINANCIAL_TERMS = [
    "gift card", "wire transfer", "bank transfer", "invoice", "payment", "refund",
    "prize", "lottery", "winner", "you have won", "bonus", "investment", "crypto",
    "bitcoin", "usdt", "processing fee", "outstanding balance", "overdue",
    "remittance", "beneficiary", "claim your", "compensation",
]

RISKY_EXTENSIONS = [
    ".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".ps1", ".jar", ".iso", ".img",
    ".zip", ".rar", ".7z", ".html", ".htm", ".docm", ".xlsm", ".pptm", ".lnk", ".hta",
]

GENERIC_GREETINGS = [
    "dear customer", "dear sir/madam", "dear sir", "dear madam", "dear user",
    "dear valued customer", "dear client", "dear account holder", "dear member",
]

HOST_LURE_WORDS = [
    "verify", "secure", "login", "signin", "account", "update", "confirm", "support",
    "billing", "portal", "wallet", "recovery", "unlock", "suspend",
]

SECOND_LEVEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "co.za", "com.au", "net.au", "org.au",
    "com.gh", "co.gh", "org.gh", "gov.gh", "edu.gh", "net.gh", "ac.gh",
    "com.ng", "co.ke", "com.ke", "co.tz", "com.eg",
}

MAX_URLS = 25
MAX_BODY_FOR_AI = 6000


@dataclass
class ParsedEmail:
    raw: str
    sender: str = ""
    sender_display: str = ""
    sender_address: str = ""
    reply_to: str = ""
    reply_to_address: str = ""
    subject: str = ""
    body: str = ""
    urls: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)


def _strip_html(text: str) -> str:
    text = re.sub(r"(?is)<(script|style).*?</\1>", " ", text)
    text = re.sub(r"(?i)<br\s*/?>|</p>|</div>|</tr>|</li>", "\n", text)
    text = re.sub(r"<[^>]+>", " ", text)
    text = html.unescape(text)
    return re.sub(r"[ \t]+", " ", text)


def _extract_body(msg) -> str:
    try:
        part = msg.get_body(preferencelist=("plain", "html"))
        if part is not None:
            content = part.get_content()
            if part.get_content_subtype() == "html":
                content = _strip_html(content)
            return content or ""
    except Exception:
        pass
    try:
        payload = msg.get_payload(decode=True)
        if isinstance(payload, bytes):
            return payload.decode(msg.get_content_charset() or "utf-8", errors="replace")
    except Exception:
        pass
    payload = msg.get_payload()
    return payload if isinstance(payload, str) else ""


def _clean_url(url: str) -> str:
    url = url.rstrip(".,;:!?)>'\"")
    url = url.replace("&amp;", "&")
    return url


def extract_urls(text: str) -> list[str]:
    seen: set[str] = set()
    urls: list[str] = []
    for match in URL_RE.findall(text or ""):
        url = _clean_url(match)
        if url.lower().startswith("www."):
            url = "https://" + url
        if url not in seen:
            seen.add(url)
            urls.append(url)
        if len(urls) >= MAX_URLS:
            break
    return urls


def host_from_url(url: str) -> str:
    try:
        parsed = urlparse(url if "://" in url else "http://" + url)
        host = (parsed.hostname or "").lower().strip(".")
        return host
    except Exception:
        return ""


def registrable_domain(host: str) -> str:
    host = (host or "").lower().strip(".")
    if not host or IP_HOST_RE.match(host):
        return host
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    last_two = ".".join(parts[-2:])
    if last_two in SECOND_LEVEL_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def _normalise_lookalike(label: str) -> str:
    table = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "8": "b", "7": "t"})
    text = label.translate(table)
    text = text.replace("rn", "m").replace("vv", "w")
    return text


def parse_email(raw_text: str) -> ParsedEmail:
    text = (raw_text or "").replace("\r\n", "\n").replace("\r", "\n").strip("\n")
    parsed = ParsedEmail(raw=text)

    header_hits = len(
        re.findall(r"(?im)^(from|to|subject|reply-to|return-path|date|received):", text[:4000])
    )
    if header_hits >= 2:
        msg = Parser(policy=policy.default).parsestr(text)
        parsed.sender = str(msg.get("From", "") or "").strip()
        parsed.reply_to = str(msg.get("Reply-To", "") or "").strip()
        parsed.subject = str(msg.get("Subject", "") or "").strip()
        display, address = parseaddr(parsed.sender)
        parsed.sender_display = display.strip()
        parsed.sender_address = address.strip().lower()
        _, reply_addr = parseaddr(parsed.reply_to)
        parsed.reply_to_address = reply_addr.strip().lower()
        parsed.body = _extract_body(msg).strip()
    else:
        parsed.body = text
        # A bare "Subject: ..." first line is common when people paste from a mail client.
        first_line = text.split("\n", 1)[0]
        if first_line.lower().startswith("subject:"):
            parsed.subject = first_line.split(":", 1)[1].strip()
            parsed.body = text.split("\n", 1)[1].strip() if "\n" in text else ""

    combined = f"{parsed.subject}\n{parsed.body}"
    parsed.urls = extract_urls(combined)

    seen: set[str] = set()
    for url in parsed.urls:
        host = host_from_url(url)
        if host and host not in seen:
            seen.add(host)
            parsed.domains.append(host)

    # Sender and Reply-To domains are also worth a reputation check.
    for address in (parsed.sender_address, parsed.reply_to_address):
        if "@" in address:
            host = address.rsplit("@", 1)[-1].strip().lower()
            if host and host not in seen:
                seen.add(host)
                parsed.domains.append(host)
    return parsed


def _find_terms(text: str, terms: list[str]) -> list[str]:
    lowered = text.lower()
    hits: list[str] = []
    for term in terms:
        if term in lowered:
            hits.append(term)
    return hits


def _indicator(kind: str, label: str, detail: str, severity: str) -> dict:
    return {"type": kind, "label": label, "detail": detail, "severity": severity}


def build_indicators(parsed: ParsedEmail) -> list[dict]:
    """Cheap, explainable signals computed locally (no network, no model)."""
    out: list[dict] = []
    body = parsed.body or ""
    combined = f"{parsed.subject}\n{body}"

    # --- Sender / header checks -------------------------------------------
    if parsed.sender_address:
        sender_domain = parsed.sender_address.split("@")[-1].lower()
        display = parsed.sender_display.lower()

        embedded = EMAIL_IN_TEXT_RE.findall(parsed.sender_display)
        if embedded and any(e.lower() != parsed.sender_address for e in embedded):
            out.append(_indicator(
                "sender_mismatch", "Display name hides the real address",
                f"Shows '{parsed.sender_display}' but the actual address is {parsed.sender_address}.",
                "high"))

        brand_in_display = [b for b in BRANDS if b in display]
        if brand_in_display and not any(b in sender_domain for b in brand_in_display):
            out.append(_indicator(
                "sender_mismatch", "Sender name does not match sender domain",
                f"Claims to be '{parsed.sender_display}' but sends from {sender_domain}.",
                "high"))

        if sender_domain in FREE_MAIL_DOMAINS and (
            brand_in_display or any(w in display for w in ("support", "official", "bank", "security", "billing", "admin"))
        ):
            out.append(_indicator(
                "free_mail_sender", "Official-sounding sender on a free mail service",
                f"'{parsed.sender_display or parsed.sender_address}' writes from {sender_domain}.",
                "medium"))

        if parsed.reply_to_address:
            reply_domain = parsed.reply_to_address.split("@")[-1].lower()
            if reply_domain != sender_domain:
                out.append(_indicator(
                    "reply_to_mismatch", "Reply-To points to a different domain",
                    f"From domain is {sender_domain} but replies go to {reply_domain}.",
                    "high"))

    # --- URL / domain checks ------------------------------------------------
    for url in parsed.urls[:10]:
        host = host_from_url(url)
        if not host:
            continue
        reg = registrable_domain(host)

        if IP_HOST_RE.match(host):
            out.append(_indicator(
                "ip_url", "Link uses a raw IP address",
                f"{url} points straight to {host} instead of a named domain.", "high"))
            continue

        if host in SHORTENERS or reg in SHORTENERS:
            out.append(_indicator(
                "shortener", "Link is hidden behind a URL shortener",
                f"{url} hides its real destination.", "medium"))
            continue

        if host.startswith("xn--") or ".xn--" in host:
            out.append(_indicator(
                "punycode", "Look-alike internationalised domain",
                f"{host} uses punycode, often used to imitate real brands.", "high"))

        tld = host.rsplit(".", 1)[-1]
        if tld in SUSPICIOUS_TLDS:
            out.append(_indicator(
                "suspicious_tld", f"Domain uses a high-risk .{tld} TLD",
                f"{host} ends in .{tld}, frequently abused for phishing.", "medium"))

        reg_labels = reg.split(".")
        exact_brand = [b for b in BRANDS if b in reg_labels]
        host_norm = _normalise_lookalike(host)
        lookalike = [
            b for b in BRANDS
            if b in host_norm and b not in exact_brand
            and (b in reg or len(b) >= 4)
        ]
        if lookalike and not exact_brand:
            out.append(_indicator(
                "lookalike_domain", "Domain imitates a known brand",
                f"{host} resembles '{lookalike[0]}' but is not the official domain.", "high"))

        lure_hits = [w for w in HOST_LURE_WORDS if w in host]
        if lure_hits and (("-" in host) or any(ch.isdigit() for ch in host) or tld in SUSPICIOUS_TLDS):
            out.append(_indicator(
                "deceptive_domain", "Domain uses security-themed wording",
                f"{host} contains '{lure_hits[0]}' alongside hyphens, digits or a risky TLD.",
                "medium"))

    if len(parsed.urls) > 8:
        out.append(_indicator(
            "url_count", "Unusually high number of links",
            f"The e-mail contains {len(parsed.urls)} links.", "low"))

    # --- Language checks ------------------------------------------------------
    urgency = _find_terms(combined, URGENCY_TERMS)
    if urgency:
        out.append(_indicator(
            "urgency", "Urgency or threat language",
            "Uses phrases such as: " + ", ".join(f"'{t}'" for t in urgency[:5]) + ".",
            "high" if len(urgency) >= 3 else "medium"))

    credentials = _find_terms(combined, CREDENTIAL_TERMS)
    if credentials:
        out.append(_indicator(
            "credential_request", "Asks for credentials or personal data",
            "Mentions: " + ", ".join(f"'{t}'" for t in credentials[:5]) + ".",
            "high" if len(credentials) >= 2 else "medium"))

    financial = _find_terms(combined, FINANCIAL_TERMS)
    if financial:
        out.append(_indicator(
            "financial_lure", "Financial lure or payment pressure",
            "Mentions: " + ", ".join(f"'{t}'" for t in financial[:5]) + ".",
            "medium"))

    lowered = combined.lower()
    risky_files = [ext for ext in RISKY_EXTENSIONS if ext in lowered]
    if risky_files:
        out.append(_indicator(
            "attachment_risk", "Risky attachment mentioned",
            "Refers to file types commonly used to deliver malware: " + ", ".join(risky_files[:4]) + ".",
            "high" if any(e in {".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".ps1", ".hta", ".lnk"} for e in risky_files) else "medium"))

    greetings = [g for g in GENERIC_GREETINGS if g in lowered]
    if greetings:
        out.append(_indicator(
            "generic_greeting", "Generic greeting",
            f"Opens with '{greetings[0]}' instead of the recipient's name.", "low"))

    return out


def domains_for_intel(parsed: ParsedEmail, limit: int = 3) -> list[str]:
    """Pick up to `limit` distinct registrable domains worth a VirusTotal lookup."""
    out: list[str] = []
    seen: set[str] = set()
    for host in parsed.domains:
        if IP_HOST_RE.match(host):
            continue
        reg = registrable_domain(host)
        if not reg or "." not in reg or reg in seen:
            continue
        if reg in TRUSTED_DOMAINS:
            continue
        seen.add(reg)
        out.append(reg)
        if len(out) >= limit:
            break
    return out
