"""Short bilingual scenarios. Each answer teaches the reason behind the choice."""

from .views import button, nav, panel

QUESTIONS = [
    (
        (
            "Коллега просит код входа, чтобы вернуть доступ к рабочему чату. Что делать?",
            "A coworker asks for a login code to recover access to a work chat. What do you do?",
        ),
        [
            ("Переслать код", "Share the code"),
            ("Перезвонить по знакомому номеру", "Call a known number"),
            ("Отправить скриншот", "Send a screenshot"),
        ],
        1,
        (
            "Код даёт доступ к вашей учётной записи. Свяжитесь с коллегой отдельно и не передавайте код.",
            "That code authorizes access to your account. Contact your coworker independently and keep the code private.",
        ),
    ),
    (
        (
            "Сообщение ведёт на bank.example.net. Какой домен нужно сверить первым?",
            "A message links to bank.example.net. Which domain should you verify first?",
        ),
        [
            ("example.net", "example.net"),
            ("bank.example", "bank.example"),
            ("bank.net", "bank.net"),
        ],
        0,
        (
            "В этом адресе bank — поддомен example.net. Знакомое название слева может вводить в заблуждение.",
            "Here bank is a subdomain of example.net. A familiar name on the left can be misleading.",
        ),
    ),
    (
        (
            "В отчёте VirusTotal нет срабатываний. Можно ли вводить пароль?",
            "VirusTotal shows no detections. Is it safe to enter a password?",
        ),
        [
            ("Да, если есть HTTPS", "Yes, with HTTPS"),
            ("Да, отчёт чистый", "Yes, the report is clean"),
            ("Открою сайт из закладок", "Use my trusted bookmark"),
        ],
        2,
        (
            "HTTPS шифрует соединение даже с поддельным сайтом. У нового фишингового домена может ещё не быть жалоб.",
            "HTTPS can encrypt a connection to a fake site. New phishing domains may have no reports yet.",
        ),
    ),
    (
        (
            "Пароль от почты оказался в утечке. Он же используется в магазине. Что менять?",
            "A leaked email password also protects a shop account. What do you change?",
        ),
        [
            ("Оба пароля на разные", "Both, using unique passwords"),
            ("Только почту", "Email only"),
            ("Только магазин", "Shop only"),
        ],
        0,
        (
            "Начните с почты, замените пароль везде, где повторяли его, завершите чужие сеансы и включите второй фактор.",
            "Start with email, replace every reused password, revoke unfamiliar sessions and enable MFA.",
        ),
    ),
    (
        (
            "Как убедиться, что резервная копия пригодится после сбоя?",
            "How can you verify a backup will help after a failure?",
        ),
        [
            ("Проверить размер", "Check its size"),
            ("Восстановить в изоляции", "Restore in isolation"),
            ("Посмотреть дату", "Check the date"),
        ],
        1,
        (
            "Пробное восстановление в отдельной среде проверяет доступность ключей, целостность данных и время восстановления.",
            "A separate test restore checks key availability, data integrity and recovery time.",
        ),
    ),
    (
        (
            "Какой источник подтверждает, что уязвимость уже применяли в атаках?",
            "Which source confirms a vulnerability was exploited in the wild?",
        ),
        [("CVSS 10", "CVSS 10"), ("EPSS 80%", "EPSS 80%"), ("CISA KEV", "CISA KEV")],
        2,
        (
            "Каталог KEV отражает известные случаи эксплуатации. Сверьте затронутые версии и доступность своих систем.",
            "KEV records known exploitation. Verify affected versions and exposure in your environment.",
        ),
    ),
    (
        (
            "Поддержка просит установить программу удалённого доступа для возврата денег. Ваш первый шаг?",
            "Support calls and asks for remote access to issue a refund. What comes first?",
        ),
        [
            ("Открою доступ на минуту", "Allow one minute"),
            ("Покажу только браузер", "Share just the browser"),
            ("Свяжусь с компанией сам", "Contact the company myself"),
        ],
        2,
        (
            "Завершите звонок. Используйте контакты в официальном приложении. Даже за минуту можно раскрыть важные данные.",
            "End the call and use support inside the official app. Even brief screen sharing can expose sensitive information.",
        ),
    ),
    (
        (
            "Друг прислал QR для голосования. Телефон предлагает подтвердить вход на новом устройстве. Что делать?",
            "A friend sends a voting QR. Your phone asks to authorize a new device. What should you do?",
        ),
        [
            ("Отклонить и проверить сеансы", "Decline and check sessions"),
            ("Разрешить один раз", "Allow it once"),
            ("Переслать QR другу", "Forward the QR"),
        ],
        0,
        (
            "Запрос на вход может открыть чужому устройству доступ к аккаунту. Уточните у друга через другой канал.",
            "A login approval can grant another device access. Check with your friend through a separate channel.",
        ),
    ),
    (
        (
            "Банк просит перевести деньги на «безопасный счёт». Как это проверить?",
            "A caller claiming to be your bank asks for a transfer to a ‘safe account’. How do you verify it?",
        ),
        [
            ("Уточнить имя оператора", "Ask the caller’s name"),
            ("Позвонить по номеру на карте", "Call the number on the card"),
            ("Перевести небольшую сумму", "Send a test payment"),
        ],
        1,
        (
            "Прервите разговор и сами позвоните в банк. Не используйте номер, который назвал собеседник.",
            "Hang up and contact your bank independently. Use the number on your card or the official app.",
        ),
    ),
    (
        (
            "В письме написано example.org, а кнопка ведёт на example.org.login.example.net. Какой здесь основной домен?",
            "A link says example.org and points to example.org.login.example.net. Which site domain is in the destination?",
        ),
        [
            ("example.org", "example.org"),
            ("login.example", "login.example"),
            ("example.net", "example.net"),
        ],
        2,
        (
            "Всё перед example.net является поддоменом. Проверяйте адрес назначения, даже если текст кнопки знаком.",
            "The labels before example.net are subdomains. Check the destination even when the button looks familiar.",
        ),
    ),
    (
        (
            "В Telegram виден чужой сеанс. Что сделать с доверенного телефона?",
            "You see an unfamiliar Telegram session. What can you do from a trusted phone?",
        ),
        [
            ("Завершить чужой сеанс", "End the unknown session"),
            ("Удалить приложение", "Uninstall Telegram"),
            ("Скрыть номер", "Hide your number"),
        ],
        0,
        (
            "Откройте «Устройства» и завершите чужой сеанс. Проверьте облачный пароль и почту восстановления.",
            "Open Devices and end the unfamiliar session. Review Two-Step Verification and recovery email security.",
        ),
    ),
    (
        (
            "Вышел бюллетень для приложения, которое есть в компании. Что проверить перед установкой исправления?",
            "A security advisory names software your team uses. What do you check before deploying a fix?",
        ),
        [
            ("Только оценку CVSS", "CVSS alone"),
            ("Версии и рекомендации вендора", "Versions and vendor guidance"),
            ("Число новостей о проблеме", "News coverage"),
        ],
        1,
        (
            "Сопоставьте версии с бюллетенем поставщика. Проверьте применимость исправления, а после установки — фактическую версию.",
            "Match installed versions to the vendor advisory. Check that the fix applies and verify the running version after rollout.",
        ),
    ),
]


def quiz(p, missed=(), review=False):
    t = p.t
    count = len(QUESTIONS)
    retry = (
        [button(t("Разобрать ошибки", "Review mistakes") + f" · {len(missed)}", "review")]
        if missed
        else []
    )
    if review and not missed:
        return panel(
            t(
                "Все ошибки разобраны. Первоначальный результат сохранён.",
                "Review complete. Your original score stays unchanged.",
            ),
            [button(t("К практике", "Practice"), "quiz")],
            nav(t),
        )
    if not review and p.progress >= count:
        return panel(
            t("🏁 <b>Практика завершена</b>", "🏁 <b>Practice complete</b>")
            + f"  ·  {p.correct}/{count}",
            retry,
            [button(t("Пройти снова", "Try again"), "restart")],
            nav(t),
        )
    i = missed[0] if review else p.progress
    question, answers, _, _ = QUESTIONS[i]
    heading = (
        t("↺ <b>Повторение</b>", "↺ <b>Review</b>") + f"  ·  {len(missed)}"
        if review
        else t("🎯 <b>Практика</b>", "🎯 <b>Practice</b>") + f"   {i + 1}/{count}"
    )
    order = [1, 2, 0] if review else [0, 1, 2]
    cmd = "retry" if review else "answer"
    return panel(
        heading + "\n\n" + t(*question),
        *[[button(t(*answers[n]), f"{cmd}:{i}:{n}")] for n in order],
        [button(t("К практике", "Resume practice"), "quiz")] if review else retry,
        nav(t),
    )


def grade(store, uid, p, i, choice, review=False):
    missed = store.mistakes(uid)
    if (
        (review and (not missed or missed[0] != i))
        or (not review and p.progress != i)
        or not 0 <= i < len(QUESTIONS)
    ):
        return quiz(p, missed, review)
    t = p.t
    _, answers, right, reason = QUESTIONS[i]
    ok = choice == right
    if review:
        if ok:
            store.mastered(uid, i)
        score = t("Осталось разобрать", "Still to review") + f"  ·  {len(missed) - int(ok)}"
        next_action = "review" if len(missed) > int(ok) else "quiz"
    else:
        store.score(uid, i, ok)
        score = t("Результат", "Score") + f"  {p.correct + ok}/{i + 1}"
        next_action = "quiz"
    title = t("Верно", "Correct") if ok else t("Лучший выбор", "Best choice")
    return panel(
        f"<b>{title} · {t(*answers[right])}</b>\n\n{t(*reason)}\n\n{score}",
        [
            button(
                t("Повторить", "Try again") if review and not ok else t("Дальше →", "Next →"),
                next_action,
            )
        ],
        [button(t("Повторить ошибки", "Review mistakes"), "review")]
        if not ok and not review
        else [],
        nav(t),
    )
