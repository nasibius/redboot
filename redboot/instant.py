"""Short public security questions that need no private or live context."""

import re

# Match an entire question, never a few words from an incident or follow-up.
# These answers are available even when every model is offline.
TOPICS = {
    "phishing": (
        r"phishing|фишинг",
        "При фишинге вас убеждают раскрыть секрет или открыть подделку. Например, сообщение о «блокировке» требует срочно войти. Откройте сервис самостоятельно и сверьте уведомления. Для проверки перешлите сообщение без личных данных.",
        "Phishing uses a convincing message to trick you into giving up information or opening something unsafe. An urgent account suspension notice is one example. Open the official app yourself to verify the claim. Forward the message here with personal details removed for a local check.",
    ),
    "mfa": (
        r"mfa|2fa|two.factor authentication|multi.factor authentication|двухфакторная (?:защита|аутентификация)",
        "Двухфакторная защита требует второго подтверждения при входе. В настройках безопасности подключите ключ доступа или приложение-аутентификатор, если оно поддерживается. Сохраните резервные коды отдельно. Проверьте вход в другом браузере, не закрывая текущий сеанс.",
        "Two-factor authentication adds a second check at sign-in. In your account security settings, enable an authenticator app or security key if supported. Store recovery codes separately. Test a sign-in in another browser before closing your current session.",
    ),
    "passkey": (
        r"passkeys?|ключ доступа|ключи доступа",
        "Ключ доступа позволяет войти через разблокировку устройства. Он привязан к конкретному сайту, поэтому поддельная страница не получит подтверждение входа на настоящем сайте. Создавайте ключ только на своём устройстве и проверьте способ восстановления.",
        "A passkey lets you sign in by unlocking a device. It is tied to the real site, so an imitation site cannot use it to sign you into the original. Set it up on a device you control and check your recovery options.",
    ),
    "passwords": (
        r"password manager|strong password|менеджер паролей|над[её]жный пароль",
        "Храните уникальные случайные пароли в менеджере паролей. Начните с основной почты. Для самого менеджера используйте длинную уникальную фразу и второй фактор. Проверьте восстановление до переноса остальных аккаунтов.",
        "Use a password manager to generate and store a different random password for each account. Start with your main email. Protect the vault with a long unique passphrase and a second factor. Verify recovery access before migrating the rest.",
    ),
    "cve": (
        r"cves?|си-ви-и",
        "CVE — публичный идентификатор уязвимости. Пришлите номер CVE, чтобы увидеть описание и доступные оценки. Для своей системы сверьте продукт, версию и исправления с бюллетенем производителя.",
        "A CVE is a public identifier for a vulnerability. Send its ID to retrieve the report. To determine whether it affects you, compare your deployed product, version and vendor patches with the advisory.",
    ),
    "cvss": (
        r"cvss|epss|cisa kev",
        "CVSS оценивает тяжесть уязвимости, EPSS — вероятность эксплуатации в ближайшие 30 дней. В CISA KEV попадают уязвимости с подтверждённой эксплуатацией. Для приоритета также проверьте доступность системы извне и ценность данных.",
        "CVSS describes severity. EPSS estimates exploitation probability over the next 30 days. CISA KEV lists vulnerabilities with evidence of exploitation. Weigh these signals alongside exposure and the impact on your own systems.",
    ),
    "vpn": (
        r"vpn|впн",
        "VPN создаёт защищённый туннель до сервера провайдера. Это меняет, кто может видеть ваш трафик. Используйте HTTPS и проверяйте адрес сайта даже с VPN. Поддельная страница по-прежнему может получить введённый пароль.",
        "A VPN encrypts traffic between your device and a VPN server. It shifts trust toward the operator. Keep using HTTPS and check the site address. A phishing page can still collect anything you type into it.",
    ),
    "ransomware": (
        r"ransomware|вирус.шифровальщик|шифровальщик",
        "Вымогатель блокирует доступ к файлам или угрожает публикацией данных. Если это происходит сейчас, отключите затронутое устройство от сети и сообщите в ИТ-службу с другого устройства. Не подключайте резервные диски к заражённой системе.",
        "Ransomware blocks access to files or threatens to expose data for payment. If this is happening now, isolate affected devices from the network and contact your responders from a separate device. Keep backups disconnected from infected systems.",
    ),
    "wifi": (
        r"wpa3|wi.?fi security|защита wi.?fi",
        "В настройках домашнего маршрутизатора включите WPA3 Personal или WPA2 Personal для старых устройств. Обновите прошивку, замените стандартный пароль администратора и задайте отдельный пароль Wi-Fi. Проверьте список подключённых устройств.",
        "Set your home router to WPA3 Personal, or WPA2 Personal for older devices. Update the firmware, change the default admin password and use a separate Wi-Fi password. Review the connected devices list.",
    ),
}
QUESTIONS = [
    (
        re.compile(
            r"(?:(?:what is|what's|explain|define|что такое|объясни) (?:a |an )?)?(?:"
            + pattern
            + r")"
        ),
        ru,
        en,
    )
    for pattern, ru, en in TOPICS.values()
]


def lookup(profile, question):
    if len(question) > 96:
        return None
    q = " ".join(question.casefold().split()).rstrip("?.! ")
    for pattern, ru, en in QUESTIONS:
        if pattern.fullmatch(q):
            return ru if re.search("[а-яё]", q) or (profile.lang == "ru" and " " not in q) else en
    return None


# Small bilingual nearest-neighbour index. Train only on reviewed phrases.
# Never add private chat text to the corpus. Abstain on weak or ambiguous matches.
EXAMPLES = {
    "phishing": (
        "How can I recognize a phishing email?",
        "How to spot a phishing email",
        "How to spot scam messages",
        "Is this email a phishing scam?",
        "Как распознать фишинговое письмо",
        "Как отличить мошенников в сообщениях",
    ),
    "mfa": (
        "How to enable two factor authentication",
        "How to enable 2FA on my phone",
        "Как включить двухфакторную аутентификацию",
        "How do I set up 2FA?",
        "How can I turn on MFA?",
        "Как подключить двухфакторную защиту",
        "Как настроить 2FA",
        "Что такое двухфакторная аутентификация",
    ),
    "passkey": (
        "How do passkeys work?",
        "Are passkeys safer than passwords?",
        "Как работают ключи доступа",
        "Что такое passkey",
    ),
    "passwords": (
        "How to create a strong password",
        "How do I manage my passwords safely",
        "How can I store passwords securely",
        "Как придумать надежный пароль",
        "Как безопасно хранить пароли",
        "Где хранить пароли",
    ),
    "cve": (
        "How do I look up a CVE?",
        "What does a CVE number mean?",
        "Как проверить номер CVE",
        "Что означает идентификатор CVE",
    ),
    "cvss": (
        "What is the difference between CVSS and EPSS?",
        "How do I prioritize CVEs?",
        "How to read a CVSS score",
        "Чем отличается CVSS от EPSS",
        "Как приоритизировать уязвимости",
    ),
    "vpn": (
        "What does a VPN protect against?",
        "What is a VPN used for?",
        "Does a VPN stop phishing?",
        "Зачем нужен VPN",
        "От чего защищает VPN",
    ),
    "ransomware": (
        "My files are encrypted and someone wants money",
        "How to respond to ransomware",
        "Файлы зашифрованы требуют выкуп",
        "Что делать при заражении шифровальщиком",
    ),
    "wifi": (
        "How to secure my home wifi",
        "How to protect my wireless router",
        "How to secure a Wi-Fi network",
        "Как защитить домашний вайфай",
        "Как настроить безопасность роутера",
        "Как защитить роутер",
    ),
    "google": (
        "My Gmail account has been hacked",
        "Someone accessed my Google account",
        "Как вернуть взломанную почту Gmail",
        "Мой аккаунт Google взломали",
    ),
    "telegram": (
        "How to recover a hacked Telegram account",
        "My Telegram was stolen",
        "Как вернуть доступ к телеграму",
        "Украли аккаунт Telegram",
    ),
    "session": (
        "How do I check my active Telegram sessions",
        "How to log out another device in Telegram",
        "Как посмотреть активные сеансы Telegram",
        "Как завершить чужие сеансы в телеграме",
    ),
    "payment": (
        "I sent money to a scammer",
        "I gave a scammer my credit card details",
        "Мошенники получили данные карты",
        "Перевел деньги мошенникам",
    ),
    "login": (
        "My password leaked",
        "I typed my password into a fake website",
        "My password was stolen",
        "Утек пароль",
        "Мошенники узнали мой пароль",
    ),
    "remote": (
        "Scammers have remote access to my computer",
        "Мошенники получили удаленный доступ к компьютеру",
    ),
    "file": (
        "I downloaded a suspicious file",
        "What should I do after opening a suspicious attachment?",
        "Скачал подозрительный файл",
        "Открыла подозрительное вложение",
    ),
    "link": (
        "What if I just clicked a phishing link?",
        "I visited a suspicious website",
        "Что делать если открыл подозрительную ссылку",
        "Зашел на фишинговый сайт",
    ),
}
FILLER = set(
    "a an i the is are my can how do does did to please what in for on you of me я и что на у мне как свой пожалуйста мой меня".split()
)


def features(text):
    terms = set()
    for word in re.findall(r"\w+", text.casefold().replace("ё", "е").replace("wi-fi", "wifi")):
        if word not in FILLER:
            terms.add(word)
            padded = f" {word} "
            terms.update(padded[i : i + 3] for i in range(len(word)))
    return terms


INDEX = [(key, features(text)) for key, phrases in EXAMPLES.items() for text in phrases]


def nearest(question):
    if len(question) > 160 or re.search(
        r"(?i)\b(?:не|нет|нечего|никогда|no|never|not|didn't|haven't|except|without|instead)\b",
        question,
    ):
        return None
    terms = features(question)
    if len(terms) < 5:
        return None
    scores = {}
    for key, sample in INDEX:
        score = len(terms & sample) / (len(terms) * len(sample)) ** 0.5
        scores[key] = max(scores.get(key, 0), score)
    first, second = sorted(scores, key=scores.get, reverse=True)[:2]
    if scores[first] >= 0.72 and scores[first] - scores[second] >= 0.1:
        return first
    return None
