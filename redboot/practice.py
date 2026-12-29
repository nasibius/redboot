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
]


def quiz(p):
    t = p.t
    i = p.progress
    if i >= len(QUESTIONS):
        return panel(
            t("🏁 <b>Практика завершена</b>", "🏁 <b>Practice complete</b>")
            + f"  ·  {p.correct}/{len(QUESTIONS)}",
            [button(t("Пройти снова", "Try again"), "restart")],
            nav(t),
        )
    question, answers, _, _ = QUESTIONS[i]
    return panel(
        t("🎯 <b>Практика</b>", "🎯 <b>Practice</b>")
        + f"  ·  {i + 1}/{len(QUESTIONS)}\n\n"
        + t(*question),
        *[[button(t(*a), f"answer:{i}:{n}")] for n, a in enumerate(answers)],
        nav(t),
    )


def grade(store, uid, p, i, choice):
    if i != p.progress or i >= len(QUESTIONS):
        return quiz(p)
    t = p.t
    _, answers, right, reason = QUESTIONS[i]
    ok = choice == right
    score = p.correct + ok
    store.change(uid, progress=i + 1, correct=score)
    title = t("Верно", "Correct") if ok else t("Лучший выбор", "Best choice")
    return panel(
        f"<b>{title} · {t(*answers[right])}</b>\n\n{t(*reason)}\n\n"
        + t("Результат", "Score")
        + f"  {score}/{i + 1}",
        [
            button(
                t("Дальше →", "Next →") if i + 1 < len(QUESTIONS) else t("Итоги", "Finish"),
                "quiz",
            )
        ],
        nav(t),
    )
