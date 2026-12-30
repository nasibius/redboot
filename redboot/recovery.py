"""Static incident response paths. No incident details are written to the profile."""

import re

from .views import panel

FTC = "https://consumer.ftc.gov/articles/what-do-if-you-were-scammed"
PHISH = "https://consumer.ftc.gov/articles/how-recognize-avoid-phishing-scams"
TG = "https://telegram.org/faq#q-my-phone-was-stolen-what-do-i-do"

GOOGLE = "https://support.google.com/accounts/answer/6294825"

PATHS = {
    "google": (
        ("Доступ к Google под угрозой", "Google account at risk"),
        GOOGLE,
        [
            (
                "С доверенного устройства откройте аккаунт Google и смените пароль. Если войти не удаётся, используйте восстановление аккаунта Google.",
                "On a trusted device, open your Google Account and change the password. If locked out, use Google's account recovery flow.",
            ),
            (
                "В разделе безопасности проверьте недавние события и «Ваши устройства». Завершите незнакомые сеансы. Убедитесь, что телефон и почта для восстановления ваши.",
                "Under Security, check recent security events and Your devices. Sign out unfamiliar sessions and verify that the recovery phone and email are yours.",
            ),
            (
                "В Gmail проверьте пересылку и фильтры. Удалите чужие правила. Включите двухэтапную аутентификацию и убедитесь, что у чужих сеансов появилась отметка о выходе.",
                "In Gmail, remove any forwarding rules and filters you didn't create. Enable 2-Step Verification. Confirm that unfamiliar sessions now show as signed out.",
            ),
        ],
    ),
    "payment": (
        ("Оплатил или указал карту", "Paid or shared card details"),
        FTC,
        [
            (
                "Откройте приложение банка или позвоните по номеру на карте. Срочно сообщите о мошенничестве. Если передали данные карты, запросите блокировку и перевыпуск.",
                "Call the number on your card or use the bank’s app. Report the fraud now. If you shared card details, ask to block and replace the card.",
            ),
            (
                "Сообщите время и сумму платежа платёжному провайдеру. Спросите, можно ли отменить перевод или оспорить операцию. Возврат не гарантирован.",
                "Give the payment provider the transaction time and amount. Ask about reversal or dispute options. Recovery is not guaranteed.",
            ),
            (
                "Сохраните чек и переписку для банка. Проверьте другие операции. Не платите за обещание «вернуть деньги».",
                "Keep the receipt and conversation for your provider. Check for other charges. Avoid anyone demanding an upfront fee to recover funds.",
            ),
        ],
    ),
    "remote": (
        ("Дал удалённый доступ", "Granted remote access"),
        "https://consumer.ftc.gov/articles/how-spot-avoid-and-report-tech-support-scams",
        [
            (
                "Завершите сеанс удалённого доступа. Если не получается, отключите устройство от сети. На рабочем устройстве сразу сообщите в ИТ-службу.",
                "End the remote session. If you can’t, disconnect the device from the network. For a work device, contact IT immediately.",
            ),
            (
                "С другого доверенного устройства свяжитесь с банком, если были видны финансовые данные. Смените затронутые пароли и завершите чужие сеансы.",
                "From another trusted device, contact your bank if financial information was visible. Change affected passwords and revoke unfamiliar sessions.",
            ),
            (
                "На личном устройстве удалите программу, установленную по просьбе незнакомца, и запустите обновлённое средство защиты. При сомнениях обратитесь к проверенному специалисту.",
                "On a personal device, remove remote software installed at the stranger’s request. Run an updated security scan and get trusted technical help if unsure.",
            ),
        ],
    ),
    "session": (
        ("Незнакомый сеанс Telegram", "Unfamiliar Telegram session"),
        TG,
        [
            (
                "На своём доверенном устройстве откройте Telegram → Настройки → Устройства. Выберите незнакомый сеанс в списке и завершите его. Не выходите из своего аккаунта.",
                "On your own trusted device, open Telegram → Settings → Devices. Select the unfamiliar entry in the list and tap Terminate Session. Stay signed in on your device.",
            ),
            (
                "Откройте Настройки → Конфиденциальность → Облачный пароль. Включите его, если он ещё не настроен. Защитите почту для восстановления.",
                "Open Settings → Privacy and Security → Two-Step Verification. Enable it if it’s off. Secure the recovery email too.",
            ),
            (
                "Снова откройте «Устройства». Убедитесь, что остались только ваши сеансы. Проверьте, не появились ли сообщения, которые вы не отправляли.",
                "Reopen Devices and confirm only your own sessions remain. Check for messages you didn’t send.",
            ),
        ],
    ),
    "telegram": (
        ("Потерял доступ к Telegram", "Telegram account at risk"),
        TG,
        [
            (
                "Есть вход на доверенном устройстве? Не выходите. В настройках конфиденциальности включите облачный пароль. При потере SIM свяжитесь с оператором для блокировки и восстановления номера.",
                "Still signed in on a trusted device? Stay signed in. Open Settings → Privacy and Security → Two-Step Verification. If you lost your SIM, contact your carrier to block and replace it.",
            ),
            (
                "В разделе «Настройки → Устройства» завершите неизвестные сеансы. Если входа нет, восстановите номер у оператора и используйте официальный вход в Telegram.",
                "Under Settings → Devices, terminate sessions you don’t recognize. If locked out, regain control of your phone number and use the official Telegram sign-in flow.",
            ),
            (
                "Проверьте защиту почты для восстановления. Если от вашего имени писали друзьям, предупредите их через другой канал.",
                "Secure the recovery email. If anyone received messages from the intruder, warn them through a separate trusted channel.",
            ),
        ],
    ),
    "login": (
        ("Ввёл пароль или код", "Shared a password or code"),
        FTC,
        [
            (
                "С доверенного устройства откройте официальный сайт или приложение и смените пароль. Если доступ закрыт, используйте восстановление на сайте сервиса.",
                "Use a trusted device to open the official app or website. Change the password. If locked out, use the service’s own recovery flow.",
            ),
            (
                "Завершите посторонние сеансы. Проверьте почту, телефон и приложения, привязанные к аккаунту. Отключите неизвестные способы восстановления.",
                "Revoke unfamiliar sessions. Review recovery addresses, phone numbers and connected apps. Remove any you don’t recognize.",
            ),
            (
                "Включите двухфакторную защиту. Замените этот пароль везде, где он повторялся, начиная с почты.",
                "Enable two-factor authentication. Replace reused passwords on other accounts, starting with your email.",
            ),
        ],
    ),
    "file": (
        ("Скачал или открыл файл", "Downloaded or ran a file"),
        PHISH,
        [
            (
                "Не запускайте файл повторно. На рабочем устройстве сразу свяжитесь с ИТ-службой. При признаках заражения отключите устройство от сети.",
                "Do not open the file again. Contact IT immediately on a work device. If you suspect an infection, disconnect the device from the network.",
            ),
            (
                "На личном устройстве воспользуйтесь доверенным средством защиты для полной проверки с актуальными базами. Не устанавливайте программы по ссылке из сообщения.",
                "On a personal device, run a full scan with up-to-date trusted security software. Avoid tools recommended by the sender.",
            ),
            (
                "Если запускали файл, смените важные пароли с другого доверенного устройства. Если признаки заражения остались, обратитесь к специалисту.",
                "If you ran the file, change important passwords on another trusted device. Seek professional help if suspicious behavior continues.",
            ),
        ],
    ),
    "link": (
        ("Только открыл ссылку", "Only opened a link"),
        PHISH,
        [
            (
                "Закройте страницу. Отклоните запросы разрешений и не открывайте загрузки. Если ввели пароль, смените его через официальное приложение с доверенного устройства.",
                "Close the page. Decline permission requests and leave downloads unopened. If you entered a password, change it from a trusted device in the official app.",
            ),
            (
                "Проверьте список загрузок, разрешения сайта и уведомления браузера. Отзовите незнакомые разрешения. Не запускайте скачанные файлы.",
                "Review recent downloads, site permissions and browser notifications. Revoke unexpected permissions. Do not run unexpected downloads.",
            ),
            (
                "Свяжитесь с отправителем через знакомый канал. Пожалуйтесь на сообщение в приложении. Для рабочей почты сообщите об этом службе безопасности.",
                "Verify the sender through a known channel. Report the message in the app. For work accounts, notify your security team.",
            ),
        ],
    ),
}


# Only classify explicit actions. Quoted requests, conditional questions and
# negations must not become a claim that someone has lost access or paid.
ACTIONS = {
    "payment": r"\bi (?:already |just |also )?(?:paid(?! (?:attention|for my subscription))|sent (?:them )?money|transferred money|shared (?:my )?card|entered (?:my )?card)\b|\b(?:заплатил|оплатил|перев[её]л[аи]? (?:им )?деньги|отправил[аи]? деньги|вв[её]л[аи]? (?:данные |номер )?карт\w*)[аи]?\b",
    "remote": r"\bi (?:already |just |also )?(?:gave|granted|allowed) .{0,24}remote access|\b(?:дал|разрешил|предоставил)[аи]? .{0,14}удал[её]нн\w* доступ",
    "login": r"\bi (?:already |just |also )?(?:(?:entered|typed|gave|sent|shared|submitted|provided|used) (?:them |my |a |the |telegram |google |gmail |login ){0,3}(?:password|passcode|code|otp|credentials)|approved (?:the |a )?login)\b|\b(?:вв[её]л|дал|назвал|сообщил|сказал|отправил|передал|скинул)[аи]? (?:им |ему |свой |этот |ей |там |смс[- ]){0,3}(?:пароль|код)\b|подтвердил[аи]? вход",
    "file": r"\bi (?:already |just |also )?(?:ran|opened|downloaded|installed) (?:a |an |the |that )?(?:file|attachment|apk|exe|installer)\b|\b(?:открыл|скачал|запустил|установил)[аи]? (?:этот )?(?:файл|вложение|apk|exe)\b",
    "link": r"\bi (?:already |just |only |also )?(?:clicked(?: on)?(?: (?:the |a |that |this )?(?:link|url|it)|(?=[.!?,]|$))|opened (?:the |a |that )?(?:link|url|page))|\b(?:(?:открыл|нажал)[аи]? (?:на )?(?:эту )?ссылк[уеи]|переш[её]л по ссылке|перешл[аи] по ссылке|кликнул[аи]?)\b",
}
TELEGRAM = re.compile(r"\b(?:telegram|телеграм[а-я]*|тг)\b", re.I)
MAIL = re.compile(r"\b(?:gmail|google|гугл\w*)\b", re.I)
LOCKED = re.compile(
    r"lost access|locked out|hacked|can't log in|взломал|украли|угнали|потерял[аи]? доступ|не могу войти",
    re.I,
)


def service(text):
    if MAIL.search(text):
        return "google"
    if TELEGRAM.search(text):
        return "telegram"
    return None


def recent_service(history):
    for role, turn in reversed(history[-4:]):
        if role == "user" and (name := service(turn)):
            return name
    return None


def detect(text, context=None):
    clean = re.sub(r"\s+", " ", text.lower().replace("’", "'"))
    if len(clean) > 300 or re.search(
        r'\b(?:if|suppose|imagine|если|допустим|представим)\b|["«»]', clean
    ):
        return None
    clauses = re.split(r"[,.;!?]|\b(?:but|но|а|и|and)\b", clean)
    # A shared subject can describe several actions, e.g. "I clicked and entered my password".
    if re.search(r"\bi ", clean):
        clauses = [re.sub(r"^\s*(entered|shared|paid|gave|ran)\b", r"i \1", c) for c in clauses]
    actions = [
        c
        for c in clauses
        if not re.search(r"\b(?:didn't|did not|haven't|never|not|не|нет|ничего)\b", c)
    ]
    account = service(clean)
    if not account and not re.search(r"mail|bank|почт|банк|instagram|whatsapp", clean):
        account = context
    if any(re.search(ACTIONS["payment"], c) for c in actions):
        return "payment"
    if (
        account == "telegram"
        and re.search(
            r"\b(?:unknown|unfamiliar|strange|suspicious|unrecognized|чуж\w*|незнаком\w*|неизвестн\w*)\s+"
            r"(?:active |активн\w* )?(?:session|laptop|device|login|сеанс\w*|устройств\w*|ноутбук\w*|вход)\b",
            clean,
        )
        and not re.search(
            r"ended|terminated|removed|завершил|отключил|удалил|can't|cannot|не могу|не получается",
            clean,
        )
    ):
        return "session"
    if account and LOCKED.search(clean) and not re.search(r"not hacked|не взломал", clean):
        return account
    for key, pattern in ACTIONS.items():
        if any(re.search(pattern, c) for c in actions):
            return account if account and key == "login" else key
    return None


def guide(p, key):
    t = p.t
    if key not in PATHS:
        return panel(
            t(
                "<b>Сначала остановите контакт</b>\n\nНе подтверждайте вход и не отправляйте коды. Если перевели деньги, немедленно свяжитесь с банком через приложение или номер на карте.\n\nОпишите, что уже сделали, одной фразой. Например, «Открыл ссылку» или «Ввёл пароль». Без личных данных.",
                "<b>Pause contact with the sender</b>\n\nDecline unexpected sign-ins and keep codes private. If you sent money, contact your provider now through its app or the number on your card.\n\nTell me in one sentence what you did. Try “I clicked the link” or “I shared my password”. Leave out personal details.",
            )
        )
    label, source, steps = PATHS[key]
    name = {TG: "Telegram", GOOGLE: "Google"}.get(source, "FTC")
    body = "\n\n".join(f"<b>{i}.</b> {t(*step)}" for i, step in enumerate(steps, 1))
    return panel(f'<b>{t(*label)}</b>\n\n{body}\n\n<a href="{source}">{name} ↗</a>')
