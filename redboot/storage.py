"""Private-chat preferences. The legacy subscribers table stays usable in place."""

import sqlite3
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Profile:
    lang: str
    mode: str = "simple"
    hour: int = 7
    subscribed: bool = False
    progress: int = 0
    correct: int = 0

    def t(self, ru, en):
        return ru if self.lang == "ru" else en


class Store:
    def __init__(self, path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.executescript("""
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS subscribers(user_id INTEGER PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS profiles(
                user_id INTEGER PRIMARY KEY, lang TEXT NOT NULL,
                mode TEXT NOT NULL DEFAULT 'simple', hour INTEGER NOT NULL DEFAULT 7,
                progress INTEGER NOT NULL DEFAULT 0, correct INTEGER NOT NULL DEFAULT 0,
                last_day TEXT, last_news TEXT
            );
            INSERT OR IGNORE INTO profiles(user_id,lang) SELECT user_id,'en' FROM subscribers;
            CREATE TABLE IF NOT EXISTS saved(
                user_id INTEGER, cve TEXT, PRIMARY KEY(user_id,cve)
            );
        """)

    def profile(self, uid, language="en"):
        row = self.db.execute(
            """
            SELECT lang,mode,hour,s.user_id IS NOT NULL,progress,correct
            FROM profiles p LEFT JOIN subscribers s USING(user_id) WHERE p.user_id=?
        """,
            (uid,),
        ).fetchone()
        if row:
            return Profile(*row)
        lang = language if language in ("en", "ru") else "en"
        with self.db:
            self.db.execute("INSERT INTO profiles(user_id,lang) VALUES(?,?)", (uid, lang))
        return Profile(lang)

    def change(self, uid, **fields):
        if not fields.keys() <= {
            "lang",
            "mode",
            "hour",
            "progress",
            "correct",
            "last_day",
            "last_news",
        }:
            raise ValueError("Invalid profile field")
        with self.db:
            for field, value in fields.items():
                self.db.execute(f"UPDATE profiles SET {field}=? WHERE user_id=?", (value, uid))

    def subscribe(self, uid, active):
        with self.db:
            self.db.execute(
                "INSERT OR IGNORE INTO subscribers VALUES(?)"
                if active
                else "DELETE FROM subscribers WHERE user_id=?",
                (uid,),
            )

    def subscribed(self, uid):
        return bool(self.db.execute("SELECT 1 FROM subscribers WHERE user_id=?", (uid,)).fetchone())

    def due(self, hour, day):
        return self.db.execute(
            """
        SELECT p.user_id,last_news FROM profiles p JOIN subscribers s USING(user_id)
        WHERE hour=? AND (last_day IS NULL OR last_day<>?)
        """,
            (hour, day),
        ).fetchall()

    def stats(self):
        return self.db.execute(
            "SELECT count(*),(SELECT count(*) FROM subscribers) FROM profiles"
        ).fetchone()

    def saved(self, uid):
        return [
            r[0]
            for r in self.db.execute(
                "SELECT cve FROM saved WHERE user_id=? ORDER BY rowid DESC", (uid,)
            )
        ]

    def save(self, uid, cve, active):
        if active and len(self.saved(uid)) >= 10:
            return False
        with self.db:
            self.db.execute(
                "INSERT OR IGNORE INTO saved VALUES(?,?)"
                if active
                else "DELETE FROM saved WHERE user_id=? AND cve=?",
                (uid, cve),
            )
        return True

    def forget(self, uid):
        with self.db:
            for table in ("subscribers", "saved", "profiles"):
                self.db.execute(f"DELETE FROM {table} WHERE user_id=?", (uid,))
