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
    return found, list(dict.fromkeys(issues)), stop


SCAMS = (
    (
        "remote",
        re.compile(
            r"(?i)(?:install|download|установ|скачай).{0,45}(?:anydesk|teamviewer|rustdesk)|(?:grant|give|allow|предостав|дай|разреш).{0,30}(?:remote access|удал[её]нн.{0,4} доступ)|(?:share your screen|включи.{0,6}демонстрацию экрана)"
        ),
        (
            "Не давайте удалённый доступ по неожиданной просьбе. Свяжитесь с поддержкой через приложение.",
            "Decline unexpected remote access. Contact support through the official app.",
        ),
    ),
    (
        "payment",
        re.compile(
            r"(?i)(?:transfer|move|send|перевед|перечисл).{0,56}(?:safe account|secure account|безопасн.{0,3} сч[её]т|резервн.{0,3} сч[её]т)|(?:pay|buy|send|оплат|купи|пришли).{0,38}(?:gift cards?|подарочн.{0,4} карт)|(?:parcel|package|посылк|delivery|доставк).{0,60}(?:redelivery fee|оплат|pay.{0,20}fee)"
        ),
        (
            "Не переводите деньги. Уточните запрос в официальном приложении банка или службы доставки.",
            "Pause the payment. Check the request in your bank or delivery service’s official app.",
        ),
    ),
    (
        "login",
        re.compile(
            r"(?i)(?:approve|accept|подтверд).{0,30}(?:login request|sign.in request|запрос на вход)|(?:scan|отсканиру).{0,18}qr.{0,32}(?:login|log in|sign in|вход|войти)"
        ),
        (
            "Отклоните запрос, если вы сами не начинали вход. Проверьте активные сеансы.",
            "Decline sign-ins you did not start. Review your active sessions.",
        ),
    ),
)


def scam(text):
    text = normalized(text)
    for key, pattern, advice in SCAMS:
        if pattern.search(text):
            return key, advice
    return None
