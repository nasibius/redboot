"""Button-only self-assessment. Persist only explicitly saved outstanding tasks."""

import secrets
from dataclasses import dataclass

from cachetools import TTLCache

from .views import Button, button, nav, panel

GOOGLE = "https://support.google.com/accounts/answer/46526?hl=en"
FTC = "https://consumer.ftc.gov/articles/how-recognize-avoid-phishing-scams"
TELEGRAM = "https://telegram.org/faq#q-how-does-2-step-verification-work"


@dataclass(frozen=True)
class Check:
    key: str
    title: tuple[str, str]
    question: tuple[str, str]
    action: tuple[str, str]
    verify: tuple[str, str]
    source: str


CHECKS = (
    Check(
        "mail",
        ("Вход в почту", "Protect email sign-in"),
        (
            "Для входа в основную почту включён второй фактор или ключ доступа?",
            "Do you use two-step verification or a passkey for your main email?",
        ),
        (
            "Откройте настройки безопасности почты. Настройте ключ доступа или второй фактор. Сохраните резервные коды отдельно от телефона.",
            "Open your email provider’s security settings. Set up a passkey or two-step verification. Keep any backup codes somewhere safe away from your phone.",
        ),
        (
            "Убедитесь, что защита включена и у вас есть запасной способ входа.",
            "Confirm the new method is enabled and you have a way back in if you lose your phone.",
        ),
        GOOGLE,
    ),
    Check(
        "reuse",
        ("Уникальные пароли", "Replace reused passwords"),
        (
            "Для почты, банков и соцсетей у вас разные пароли?",
            "Are your passwords for email, banking and social accounts all different?",
        ),
        (
            "Начните с почты. Замените повторяющиеся пароли на уникальные с помощью менеджера паролей. Не присылайте их сюда.",
            "Start with email. Use a password manager to replace each reused password with a unique one. Keep passwords out of this chat.",
        ),
        (
            "Проверьте предупреждения о повторах в менеджере паролей.",
            "Review your manager’s reused-password warnings for the accounts you changed.",
        ),
        GOOGLE,
    ),
    Check(
        "recovery",
        ("Способы восстановления", "Check recovery options"),
        (
            "Вы всё ещё контролируете резервную почту и номер для восстановления аккаунтов?",
            "Do you still control the recovery addresses and phone numbers on your main accounts?",
        ),
        (
            "В настройках безопасности проверьте способы восстановления. Подтвердите новый способ до удаления старого. Защитите резервную почту вторым фактором.",
            "Review recovery options in account settings. Confirm a replacement before removing an old method. Secure the recovery inbox with two-step verification.",
        ),
        (
            "Убедитесь, что вам принадлежат все указанные способы восстановления.",
            "Check that you recognize and can access each listed recovery method.",
        ),
        GOOGLE,
    ),
    Check(
        "telegram",
        ("Защита Telegram", "Secure Telegram"),
        (
            "В Telegram включён облачный пароль, а в списке устройств только ваши сеансы?",
            "Is Telegram Two-Step Verification on, and do you recognize all active sessions?",
        ),
        (
            "В Telegram откройте «Настройки → Устройства». Завершите неизвестные сеансы. В разделе «Конфиденциальность» включите облачный пароль и настройте защищённую почту для восстановления.",
            "In Telegram, open Settings → Devices and end unfamiliar sessions. Under Privacy and Security, enable Two-Step Verification and set a protected recovery email.",
        ),
        (
            "Снова проверьте список устройств и статус облачного пароля.",
            "Recheck Devices and confirm Two-Step Verification is enabled.",
        ),
        TELEGRAM,
    ),
    Check(
        "updates",
        ("Обновления", "Turn on updates"),
        (
            "Автоматические обновления системы, браузера и приложений включены?",
            "Are automatic updates on for your devices, browser and apps?",
        ),
        (
            "Откройте встроенный раздел обновлений системы и официальный магазин приложений. Установите доступные исправления и разрешите автоматические обновления.",
            "Use the device’s built-in updater and official app store. Install pending security fixes and turn on automatic updates where available.",
        ),
        (
            "Перезапустите устройство, если требуется, и проверьте обновления ещё раз.",
            "Restart if prompted, then check for pending updates again.",
        ),
        FTC,
    ),
    Check(
        "backup",
        ("Проверка копий", "Test a backup"),
        (
            "Есть отдельная свежая копия важных файлов, из которой вы пробовали восстановить файл?",
            "Do you have a recent separate backup that you have tested by restoring a file?",
        ),
        (
            "Создайте резервную копию важных файлов на отдельном носителе или в защищённом облачном хранилище.",
            "Back up important files to separate storage or a protected cloud backup service.",
        ),
        (
            "Восстановите один файл в другую папку и откройте его. Не заменяйте оригинал.",
            "Restore a sample to a separate folder and open it. Keep the original intact.",
        ),
        FTC,
    ),
)
BY_KEY = {item.key: item for item in CHECKS}


@dataclass
class Session:
    token: str
    answers: str = ""
    tasks: tuple = ()
    saved: bool = False


class Checkup:
    def __init__(self, store):
        self.sessions = TTLCache(5000, ttl=1800)
        self.store = store

    def handle(self, uid, p, action):
        t = p.t
        state = self.sessions.get(uid)
        if not state:
            tasks = tuple(key for key in self.store.plan(uid) if key in BY_KEY)
            state = Session("", tasks=tasks, saved=bool(tasks))
        op, arg = "resume", ""
        if action.startswith("cu:"):
            parts = action.split(":")
            if len(parts) == 4 and state.token and state.token == parts[1]:
                op, arg = parts[2:]
        previous = self.store.plan(uid)
        if op == "restore":
            self.sessions.pop(uid, None)
            return self.handle(uid, p, "checkup")
        if op == "new":
            state = Session("")
        elif (
            op == "answer"
            and not state.saved
            and len(state.answers) < len(CHECKS)
            and arg in {"y", "n", "u"}
        ):
            state.answers += arg
            if len(state.answers) == len(CHECKS):
                state.tasks = tuple(
                    q.key for q, a in zip(CHECKS, state.answers, strict=True) if a != "y"
                )
        elif op == "back" and state.answers and not state.saved:
            state.answers = state.answers[:-1]
            state.tasks = ()
        elif op == "save" and state.tasks and not state.saved:
            self.store.set_plan(uid, state.tasks)
            state.saved = True
        elif op == "done" and arg in state.tasks:
            state.tasks = tuple(k for k in state.tasks if k != arg)
            if state.saved:
                self.store.set_plan(uid, state.tasks)
        elif op == "erase" and state.saved:
            self.store.set_plan(uid, ())
            state = Session("")
        state.token = secrets.token_hex(5)
        self.sessions[uid] = state

        def control(label, cmd, arg="-"):
            return button(label, f"cu:{state.token}:{cmd}:{arg}")

        header = t("🛡 <b>Личная проверка</b>", "🛡 <b>Security checkup</b>")
        count = len(state.answers)
        if not state.saved and count < len(CHECKS):
            intro = t(
                "Отвечайте кнопками. Аккаунты не сканируются. Ответы остаются в памяти до 30 минут бездействия. Сохранить задачи можно отдельно.",
                "Use the buttons. This is a self-check. I can’t inspect your accounts. Answers stay in memory for up to 30 minutes of inactivity. Saving tasks is optional.",
            )
            return panel(
                f"{header}   {count + 1}/{len(CHECKS)}\n\n"
                + ("▰" * count + "▱" * (len(CHECKS) - count))
                + "\n\n"
                + t(*CHECKS[count].question)
                + ("\n\n<i>" + intro + "</i>" if not count else ""),
                [
                    control(t("Да", "Yes"), "answer", "y"),
                    control(t("Нет", "No"), "answer", "n"),
                    control(t("Не уверен", "Not sure"), "answer", "u"),
                ],
                [control(t("← Назад", "← Back"), "back")] if count else [],
                [control(t("Открыть сохранённое", "Open saved plan"), "restore")]
                if previous
                else [],
                nav(t),
            )
        if op == "task" and arg in state.tasks:
            item = BY_KEY[arg]
            source = {FTC: "FTC", GOOGLE: "Google", TELEGRAM: "Telegram"}[item.source]
            return panel(
                f"<b>{t(*item.title)}</b>\n\n"
                + t(*item.action)
                + "\n\n<b>"
                + t("Как проверить", "How to verify")
                + "</b>\n"
                + t(*item.verify),
                [control(t("✓ Выполнено", "✓ Mark done"), "done", arg)],
                [
                    control(t("← План", "← My plan"), "resume"),
                    Button(source + " ↗", url=item.source),
                ],
                [button(t("Чужой сеанс", "Unfamiliar session"), "step:telegram:0")]
                if arg == "telegram"
                else [],
                nav(t),
            )
        if not state.tasks:
            return panel(
                header
                + "\n\n"
                + t(
                    "По вашим отметкам открытых задач нет. Это не подтверждает безопасность аккаунтов.",
                    "No open tasks based on your answers. This doesn’t verify the security of your accounts.",
                ),
                [control(t("Открыть прошлый план", "Open previous plan"), "restore")]
                if previous and not state.saved
                else [],
                [
                    control(t("Пройти снова", "Run again"), "new"),
                    button(t("Практика", "Practice"), "quiz"),
                ],
                nav(t),
            )
        note = (
            t(
                "Задачи сохранены. Выполненные пункты удаляются из списка.",
                "Saved. Completing a task removes it from your saved list.",
            )
            if state.saved
            else t(
                "Временный план. Сохранение заменит прошлый список. В базу попадут только названия открытых задач.",
                "Temporary plan. Saving replaces your previous list. Only open task identifiers are stored.",
            )
        )
        return panel(
            header
            + "\n\n"
            + t("Начните с первого пункта. Осталось задач", "Start at the top. Open tasks")
            + " · "
            + str(len(state.tasks))
            + "\n<i>"
            + note
            + "</i>",
            *[
                [control(f"{i}   {t(*BY_KEY[k].title)}", "task", k)]
                for i, k in enumerate(state.tasks, 1)
            ],
            [control(t("Стереть план", "Delete plan"), "erase")]
            if state.saved
            else [control(t("Сохранить план", "Save my plan"), "save")],
            [control(t("Открыть прошлый план", "Open previous plan"), "restore")]
            if previous and not state.saved
            else [],
            [control(t("Пройти заново", "Start over"), "new")],
            nav(t),
        )
