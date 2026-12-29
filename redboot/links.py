"""Local domain boundaries and limited visual checks. No DNS or network access."""

import re
import unicodedata
from urllib.parse import parse_qsl, unquote, urlsplit

import idna
from publicsuffixlist import PublicSuffixList

from .inspect import target

PSL = PublicSuffixList(accept_unknown=False)
BRANDS = (
    "telegram.org",
    "t.me",
    "google.com",
    "microsoft.com",
    "apple.com",
    "paypal.com",
    "github.com",
    "icloud.com",
    "instagram.com",
    "facebook.com",
    "whatsapp.com",
    "amazon.com",
    "discord.com",
    "netflix.com",
    "outlook.com",
)
# Only use these few substitutions to flag a possible confusion, never to approve a site.
SIMILAR = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "х": "x",
        "і": "i",
        "у": "y",
        "ӏ": "l",
        "ѕ": "s",
        "ԁ": "d",
        "ɡ": "g",
        "ο": "o",
        "ι": "i",
        "0": "o",
        "1": "l",
    }
)
REDIRECT_FIELDS = {
    "redirect",
    "redirect_url",
    "redirect_uri",
    "url",
    "target",
    "next",
    "continue",
    "dest",
    "destination",
    "return",
    "returnurl",
    "return_to",
    "goto",
    "u",
}


def base(host):
    return PSL.privatesuffix(host)


def describe(item, t):
    value = item.value
    domain = base(value) if item.kind == "domains" else None
    line = f"<code>{value}</code>"
    if domain and domain != value:
        line += "\n    " + t("Основной домен", "Site domain") + f" · <code>{domain}</code>"
    return line


def scripts(label):
    return {unicodedata.name(c, "").split(" ")[0] for c in label if c.isalpha()}


def redirect(raw, host):
    try:
        query = urlsplit(raw).query
        for key, value in parse_qsl(query, max_num_fields=40):
            if key.casefold() not in REDIRECT_FIELDS:
                continue
            if "%" in value and not value.lower().startswith(("https://", "http://", "//")):
                value = unquote(value)
            if value.startswith("//"):
                value = "https:" + value
            if value.lower().startswith(("http://", "https://")):
                nested = target(value)
                if (
                    nested
                    and nested.kind == "domains"
                    and base(nested.value)
                    and base(nested.value) != base(host)
                ):
                    return base(nested.value)
    except ValueError:
        pass
    return None


def inspect_domains(links, t):
    flags = []
    urgent = False
    nested = set()
    for _, raw in links:
        item = target(raw)
        if not item or item.kind != "domains":
            continue
        host = item.value
        domain = base(host)
        if not domain:
            flags.append(
                t(
                    "Основной домен не определён по локальному списку.",
                    "Local suffix list could not identify a site domain.",
                )
            )
        if any(("." + b + ".") in ("." + host) and not host.endswith("." + b) for b in BRANDS):
            urgent = True
            flags.append(
                t(
                    "Знакомый адрес находится слева внутри другого домена",
                    "A familiar name is embedded inside another domain",
                )
            )
        if domain:
            try:
                decoded = idna.decode(domain)
            except idna.IDNAError:
                decoded = domain
            if any(
                len(scripts(part) & {"CYRILLIC", "LATIN", "GREEK"}) > 1
                for part in decoded.split(".")
            ):
                flags.append(
                    t(
                        "В одной части имени смешаны буквы разных алфавитов.",
                        "A single domain label mixes alphabets.",
                    )
                )
            folded = decoded.translate(SIMILAR)
            if folded in BRANDS and folded != domain:
                urgent = True
                flags.append(
                    t("Имя визуально похоже на другой домен", "Spelling resembles another domain")
                    + f" · <code>{folded}</code>"
                )
        if len(nested) < 2 and (dest := redirect(raw, host)) and dest not in nested:
            nested.add(dest)
            flags.append(
                t(
                    "В параметрах есть другой домен. Переход не проверялся",
                    "Another site appears in a redirect parameter. Redirect not followed",
                )
                + f" · <code>{dest}</code>"
            )
        if re.search(r"(?i)\.(exe|apk|dmg|scr|msi|ps1|bat|cmd)(?:$|[?#])", raw):
            flags.append(
                t(
                    "Ссылка ведёт на исполняемый файл",
                    "The link appears to point to executable software",
                )
            )
    return list(dict.fromkeys(flags)), urgent
