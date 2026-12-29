"""Classify untrusted text without visiting a supplied address or resolving DNS."""

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

import idna

CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,12}", re.I)
HASH = re.compile(r"(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})", re.I)
WEB = re.compile(r'(?i)(?:https?://|www\.)[^\s<>"\x00-\x1f]+')
SECRET = re.compile(
    r"(?i)(?:-----BEGIN [\w ]*PRIVATE KEY|\b(?:password|пароль|api[_ -]?key|token|secret)\s*[:=]\s*\S+"
    r"|\b(?:bearer\s+|ghp_|github_pat_|sk-|AIza)[\w.-]{12,}|\d{7,12}:[\w-]{28,}"
    r"|\b(?:код|code|otp|pin)\D{0,15}\d{4,8}\b)"
)


@dataclass(frozen=True)
class Target:
    kind: str
    value: str


def target(raw):
    raw = raw.strip()
    if HASH.fullmatch(raw):
        return Target("files", raw.lower())
    if not raw or "\\" in raw or any(c.isspace() or ord(c) < 32 for c in raw):
        return None
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        try:
            parsed = urlsplit(raw if "://" in raw else "//" + raw)
            if (
                parsed.scheme not in ("", "http", "https")
                or not parsed.hostname
                or parsed.port == 0
            ):
                return None
            host = parsed.hostname.rstrip(".")
            if "%" in host:
                return None
            host = (
                idna.encode(host, uts46=True, std3_rules=True).decode() if ":" not in host else host
            )
            try:
                addr = ipaddress.ip_address(host)
            except ValueError:
                if "." not in host or not re.fullmatch(
                    r"[a-z]{2,63}|xn--[a-z0-9-]+", host.rsplit(".", 1)[1]
                ):
                    return None
                if host.endswith(
                    (
                        ".local",
                        ".internal",
                        ".localhost",
                        ".home",
                        ".test",
                        ".invalid",
                        ".onion",
                        ".lan",
                        ".corp",
                        ".example",
                        ".arpa",
                    )
                ):
                    return None
                return Target("domains", host)
        except (ValueError, UnicodeError):
            return None
    if addr.is_global and not (addr.is_multicast or addr.is_reserved or "%" in raw):
        return Target("ip_addresses", str(addr))
    return None


def analyse(text, links, t):
    """links contains (visible label, destination) including Telegram text_link entities."""
    issues = []
    found = []
    if re.search(r"(?i)срочн|немедленно|заблокир|urgent|suspend|immediately|expires? today", text):
        issues.append(t("Давление и спешка", "Pressure to act quickly"))
    if re.search(
        r"(?i)парол|код из|смс|seed.phrase|password|otp\b|verification code|recovery phrase|cvv",
        text,
    ):
        issues.append(t("Упоминание секретных данных", "Mentions credentials or codes"))
    if re.search(r"(?i)выигр|приз\b|призом|giveaway|won a|claim your|airdrop", text):
        issues.append(t("Обещание приза", "Promises a reward"))
    for label, raw in links:
        item = target(raw)
        if not item:
            issues.append(
                t(
                    "Скрытый, локальный или некорректный адрес",
                    "Private, unsupported or malformed address",
                )
            )
            continue
        if item not in found:
            found.append(item)
        if label and target(label) and target(label) != item:
            issues.append(
                t(
                    "Видимый адрес не совпадает с целью ссылки",
                    "Displayed address differs from destination",
                )
            )
        if "@" in urlsplit(raw if "://" in raw else "//" + raw).netloc:
            issues.append(
                t(
                    "Адрес маскируется текстом перед @",
                    "Text before @ hides the destination",
                )
            )
        if "xn--" in item.value:
            issues.append(
                t(
                    "Международное имя домена. Сверьте написание",
                    "International domain. Check its spelling",
                )
            )
        if item.kind == "ip_addresses":
            issues.append(t("IP вместо имени сайта", "IP address instead of a site name"))
        if item.value in {"bit.ly", "t.co", "tinyurl.com", "cutt.ly", "is.gd", "t.ly"}:
            issues.append(
                t(
                    "Сокращённая ссылка скрывает конечный адрес",
                    "Short link hides its final destination",
                )
            )
        if raw.lower().startswith("http://"):
            issues.append(t("Соединение без HTTPS", "Unencrypted HTTP link"))
    return found, list(dict.fromkeys(issues))
