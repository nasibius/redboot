"""Classify untrusted text without visiting a supplied address or resolving DNS."""

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

import idna

CVE = re.compile(r"(?<![a-z0-9])CVE-[0-9]{4}-[0-9]{4,12}(?![a-z0-9])", re.I)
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


INVISIBLE = re.compile(r"[\u200b\u200c\u200d\u202a-\u202e\u2066-\u2069\ufeff]")
DOMAIN = re.compile(
    r"(?i)(?<![\w@.\-])(?:[a-zа-яё0-9-]{1,63}\.){1,10}(?:[a-zа-яё]{2,24}|xn--[a-z0-9-]+)(?:[/:?#][^\s<>\"]*)?(?=[\s,;)>!]|\.(?:\s|$)|$)"
)
SENSITIVE = re.compile(
    r"(?i)(?:\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]+|"
    r"(?:\d[ -]?){13,19}\b|^\s*\d{4,8}\s*$|\b(?:password|passcode|пароль|pin|otp)\s+(?:is |это )?\S*\d\S*|"
    r"\b[\w.+-]+@[\w.-]+\.[a-z]{2,}\b)"
)


def normalized(text):
    value = INVISIBLE.sub("", text).replace("[.]", ".").replace("(.)", ".")
    return re.sub(r"(?i)\bhxxp(s?)://", r"http\1://", value)


def addresses(text):
    """Scan visible text only. Never treat paths or query parameters as additional hosts."""
    text = normalized(text)
    explicit = [m[0].rstrip(".,;!?)") for m in WEB.finditer(text)]
    plain = WEB.sub(" ", text)
    return list(
        dict.fromkeys([*explicit, *(m[0].rstrip(".,;!?)") for m in DOMAIN.finditer(plain))])
    )[:24]


def looks_like_request(text):
    return bool(
        re.search(
            r"(?i)(?:send|share|give|forward|enter|provide|пришли|сообщи|отправ|введи|назови).{0,38}(?:\bcode\b|\botp\b|\bpin\b|password|код|пароль|seed phrase)",
            text,
        )
    )


def warnings(text, links, t):
    found, issues = analyse(text, links, t)
    stop = False
    if INVISIBLE.search(text):
        issues.append(
            t("Скрытые символы в тексте", "Invisible or directional characters in the text")
        )
    if looks_like_request(text):
        stop = True
        issues.insert(
            0,
            t(
                "Вас просят передать или ввести секрет",
                "The message asks for a secret or login code",
            ),
        )
    for label, raw in links:
        item = target(raw)
        if not item:
            continue
        if label and target(label) and target(label) != item:
            stop = True
        if item.kind != "domains":
            continue
        if "@" in urlsplit(raw if "://" in raw else "//" + raw).netloc:
            stop = True
        for official in (
            "telegram.org",
            "t.me",
            "google.com",
            "microsoft.com",
            "apple.com",
            "paypal.com",
            "github.com",
            "icloud.com",
        ):
            if ("." + official + ".") in ("." + item.value) and not item.value.endswith(
                "." + official
            ):
                stop = True
                issues.append(
                    t(
                        "Знакомый адрес находится слева внутри другого домена",
                        "A familiar name is embedded inside another domain",
                    )
                )
        if re.search(r"(?i)\.(exe|apk|dmg|scr|msi|ps1|bat|cmd)(?:$|[?#])", raw):
            issues.append(
                t(
                    "Ссылка ведёт на исполняемый файл",
                    "The link appears to point to executable software",
                )
            )
    return found, list(dict.fromkeys(issues)), stop
