"""Static incident response paths. No incident details are written to the profile."""

from .views import Button, button, nav, panel

FTC = "https://consumer.ftc.gov/articles/what-do-if-you-were-scammed"
PHISH = "https://consumer.ftc.gov/articles/how-recognize-avoid-phishing-scams"
TG = "https://telegram.org/faq#q-my-phone-was-stolen-what-do-i-do"

PATHS = {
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
                "Закройте страницу. Отклоните запросы разрешений и не открывайте загрузки. Если ввели данные, выберите соответствующий сценарий.",
                "Close the page. Decline permission requests and leave downloads unopened. If you entered details, switch to the matching recovery path.",
            ),
            (
                "Проверьте список загрузок, разрешения сайта и уведомления браузера. Отзовите незнакомые разрешения. Если что-то скачалось, выберите сценарий для файла.",
                "Review recent downloads, site permissions and browser notifications. Revoke unexpected permissions. Use the file checklist if something downloaded.",
            ),
            (
                "Свяжитесь с отправителем через знакомый канал. Пожалуйтесь на сообщение в приложении. Для рабочей почты сообщите об этом службе безопасности.",
                "Verify the sender through a known channel. Report the message in the app. For work accounts, notify your security team.",
            ),
        ],
    ),
}


def guide(p, action):
    t = p.t
    parts = action.split(":")
    if len(parts) != 3 or parts[1] not in PATHS or parts[2] not in ("0", "1", "2", "3"):
        return panel(
            t(
                "<b>Что произошло?</b>\n\nЕсли затронуты деньги, начните с банка. Не присылайте коды и номера карт.",
                "<b>What happened?</b>\n\nIf money is involved, start with your payment provider. Keep codes and card numbers out of chat.",
            ),
            *[[button(t(*label), "step:" + key + ":0")] for key, (label, _, _) in PATHS.items()],
            nav(t),
        )
    _, key, index = parts
    label, source, steps = PATHS[key]
    i = int(index)
    if i == len(steps):
        content = t(
            "Вы прошли список действий. Я не могу проверить состояние устройства или аккаунта. Если есть другие риски, выберите ещё один сценарий.",
            "End of the checklist. I can’t verify your device or account. Choose another path if more than one applies.",
        )
    else:
        content = t(*steps[i])
    progress = "●" * min(i + 1, 3) + "○" * max(0, 2 - i)
    controls = []
    if i:
        controls.append(button(t("← Назад", "← Back"), f"step:{key}:{i - 1}"))
    if i < len(steps):
        controls.append(button(t("Готово →", "Done →"), f"step:{key}:{i + 1}"))
    return panel(
        f"<b>{t(*label)}</b>  ·  {progress}\n\n{content}",
        controls,
        [button(t("Проверить защиту", "Run security checkup"), "checkup")]
        if i == len(steps)
        else [],
        [
            button(t("Другой случай", "Other situation"), "incident"),
            Button("Telegram ↗" if source == TG else "FTC ↗", url=source),
        ],
        nav(t),
    )
