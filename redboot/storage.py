"""Private-chat preferences. The legacy subscribers table stays usable in place."""

import asyncio
import json
import sqlite3
from contextlib import closing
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
        self.path = path
        self.registration = asyncio.Lock()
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
            CREATE TABLE IF NOT EXISTS watches(
                user_id INTEGER NOT NULL, topic TEXT NOT NULL, seen TEXT NOT NULL,
                PRIMARY KEY(user_id, topic)
            );
            CREATE TABLE IF NOT EXISTS plans(
                user_id INTEGER PRIMARY KEY, tasks TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS mistakes(
                user_id INTEGER NOT NULL, question INTEGER NOT NULL, PRIMARY KEY(user_id,question)
            );
            CREATE TABLE IF NOT EXISTS saved(
                user_id INTEGER, cve TEXT, PRIMARY KEY(user_id,cve)
            );
        """)

    def _existing(self, uid):
        row = self.db.execute(
            """
            SELECT lang,mode,hour,s.user_id IS NOT NULL,progress,correct
            FROM profiles p LEFT JOIN subscribers s USING(user_id) WHERE p.user_id=?
        """,
            (uid,),
        ).fetchone()
        return Profile(*row) if row else None

    def _register(self, uid):
        # Use a separate connection in the worker thread. Keep the same WAL
        # durability as ordinary preference changes on the main connection.
        with closing(sqlite3.connect(self.path)) as writer, writer:
            writer.execute("INSERT OR IGNORE INTO profiles(user_id,lang) VALUES(?,'en')", (uid,))

    async def load_profile(self, uid):
        if str(self.path) == ":memory:":
            return self.profile(uid)
        if existing := self._existing(uid):
            return existing
        # WAL allows other chats to read while a new user waits for disk sync.
        async with self.registration:
            await asyncio.to_thread(self._register, uid)
        return self.profile(uid)

    def profile(self, uid, language="en"):
        if existing := self._existing(uid):
            return existing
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

    def watches(self, uid):
        return {
            topic: set(json.loads(seen))
            for topic, seen in self.db.execute(
                "SELECT topic,seen FROM watches WHERE user_id=?", (uid,)
            )
        }

    def watch_users(self):
        return [row[0] for row in self.db.execute("SELECT DISTINCT user_id FROM watches")]

    def follow(self, uid, topic, seen):
        with self.db:
            self.db.execute(
                "INSERT OR IGNORE INTO watches VALUES(?,?,?)",
                (uid, topic, json.dumps(sorted(seen))),
            )

    def unwatch(self, uid, topic=None):
        with self.db:
            self.db.execute(
                "DELETE FROM watches WHERE user_id=? AND (? IS NULL OR topic=?)",
                (uid, topic, topic),
            )

    def mark_alerts(self, uid, topics, codes, by_topic):
        with self.db:
            for topic, seen in topics.items():
                new = codes & by_topic[topic]
                if new:
                    self.db.execute(
                        "UPDATE watches SET seen=? WHERE user_id=? AND topic=? AND seen=?",
                        (json.dumps(sorted(seen | new)), uid, topic, json.dumps(sorted(seen))),
                    )

    def plan(self, uid):
        row = self.db.execute("SELECT tasks FROM plans WHERE user_id=?", (uid,)).fetchone()
        return tuple(json.loads(row[0])) if row else ()

    def set_plan(self, uid, tasks):
        with self.db:
            if tasks:
                self.db.execute(
                    "INSERT OR REPLACE INTO plans VALUES(?,?)", (uid, json.dumps(tasks))
                )
            else:
                self.db.execute("DELETE FROM plans WHERE user_id=?", (uid,))

    def mistakes(self, uid):
        return [
            row[0]
            for row in self.db.execute(
                "SELECT question FROM mistakes WHERE user_id=? ORDER BY rowid", (uid,)
            )
        ]

    def score(self, uid, index, ok):
        with self.db:
            updated = self.db.execute(
                "UPDATE profiles SET progress=progress+1,correct=correct+? WHERE user_id=? AND progress=?",
                (int(ok), uid, index),
            )
            if updated.rowcount and not ok:
                self.db.execute("INSERT OR IGNORE INTO mistakes VALUES(?,?)", (uid, index))

    def mastered(self, uid, index):
        with self.db:
            self.db.execute("DELETE FROM mistakes WHERE user_id=? AND question=?", (uid, index))

    def restart(self, uid):
        with self.db:
            self.db.execute("UPDATE profiles SET progress=0,correct=0 WHERE user_id=?", (uid,))
            self.db.execute("DELETE FROM mistakes WHERE user_id=?", (uid,))

    def forget(self, uid):
        with self.db:
            for table in ("subscribers", "saved", "watches", "plans", "mistakes", "profiles"):
                self.db.execute(f"DELETE FROM {table} WHERE user_id=?", (uid,))
