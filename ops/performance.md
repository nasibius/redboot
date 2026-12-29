# RedBoot load testing

## Reproduce

Run from the repository root with the normal dependencies. Use a separate process for each run so the peak resident memory figure starts fresh.

```sh
.venv/bin/python -m ops.loadtest --users 3000 --strict
.venv/bin/python -m ops.loadtest --users 1200 --rate 20 --strict
.venv/bin/python -m ops.loadtest --scenario regular --users 1200 --rate 20 --strict
.venv/bin/python -m ops.loadtest --scenario ai --users 100 --strict
.venv/bin/python -m ops.loadtest --scenario personal --users 1200 --rate 20 --strict
.venv/bin/python -m ops.loadtest --scenario personal --users 3000 --strict
.venv/bin/python -m ops.loadtest --scenario alerts --users 10000
.venv/bin/python -m ops.loadtest --scenario core --users 10000 --strict
```

The harness creates an empty SQLite database in a temporary directory. It uses a synthetic token, replaces Telegram's HTTP transport and uses an HTTPX mock for external providers. It never calls getUpdates, starts a live poller or reads a production database. The test exercises Telegram update decoding, application dispatch, handlers, storage, response formatting and outbound pacing. Production startup hooks, scheduled jobs, real internet latency and provider quotas are outside this test.

- **mixed** sends one message per unique new user. The ten equally common inputs cover menus, message checks, recovery, settings, practice, alerts, privacy, saved CVEs and help.
- **regular** includes 20% AI questions with a one-second synthetic model delay and 20% public CVE lookups distributed across twenty IDs with 150 ms provider delay on cache misses. The remaining 60% are local. The CISA catalog is preloaded with an empty fixture.
- **personal** tests the checkup, CISA product search, practice, review, alerts, home screen and domain checks. Two in ten requests search or open a simulated catalog containing 2,000 entries. Each user opens a single screen. Multi-step interactions are covered by the unit tests.
- **ai** alternates local commands with AI questions. Compare ai_requests with ai_answers to distinguish generated responses from fallback menus.
- **alerts** checks 10,000 subscriptions against a catalog with 300 previously seen entries. This measures scanning cost only. A send attempt fails the run.
- **core** times sequential routing and synchronous profile creation only, skipping the transport. Its replies field counts completed routes.

Each simulated Telegram request has a default 50 ms delay. The simulator rejects sendMessage calls beyond 30 in a rolling second with HTTP 429 and a one-second retry interval. This is a stress model. [Telegram documents approximate limits for free bulk sends](https://core.telegram.org/bots/faq#my-bot-is-hitting-limits-how-do-i-avoid-this) and can apply different limits in real chats.

Latency starts at the scheduled arrival time, including time waiting outside the process for queue capacity. With zero rate, all messages are due at time zero. Percentiles use successful replies only. Always check missing replies, duplicates, provider fallback counts and handler errors. Task count and queue depth are sampled every 50 ms. RSS is the process high-water mark, including the simulator.

## Capacity controls

The incoming queue holds 128 updates. At most 32 updates are dispatched. When full, the poller waits before requesting another batch. A batch already fetched may still be held by the Telegram library. Pending work is in memory and may be lost on a crash.

Outbound sends and edits share a conservative 27 per second limit, spaced by at least 1.01 seconds per chat. A Telegram flood response pauses the shared outbox for the requested interval and triggers one retry. An ambiguous timeout is surfaced to the caller. Digests and alerts share the same budget with interactive responses. No paid broadcasts are enabled.

Up to five Gemini calls stream concurrently. At most 24 occupy or wait for those slots after admission. A three-second admission timeout offers local tools when capacity is exhausted. HTTP 429 from Gemini pauses new model calls. The chat history cache has a 32 MiB estimated payload budget, so older conversations may expire before 30 minutes. Image decoding remains serialized and subject to separate memory and time limits.

Owner-only /stats shows current queue depth and active handlers, a sampled high-water mark on dispatch, provider fallbacks, sends and delivery errors. Handler latency excludes outbound pacing and the incoming queue. A growing backlog means that arrivals exceed the current service rate. Increasing concurrency alone cannot raise an upstream quota.

## Oracle VM reference run

A transient unit ran alongside the bot on its 1 GiB class VM with a private network, temporary storage, no bot credentials, a 210 MiB memory cap and a CPU quota of 80% of one core. These are single-run measurements under the simulator above. They are not live delivery guarantees.

| Scenario | Successful replies | Duration | p95 | Peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Original 4fc951b, 3,000 local requests at once | 624 / 3,000 | 20.86 s | 19.86 s among successes | 58.9 MiB |
| Updated worker, same burst | 3,000 / 3,000 | 113.97 s | 108.30 s | 46.8 MiB |
| Updated worker, 20 local requests/s | 1,200 / 1,200 | 60.01 s | 93 ms | 45.4 MiB |
| Updated worker, 50 AI and 50 local requests at once | 100 / 100 | 10.28 s | 9.28 s | 45.5 MiB |
| Updated worker, 20 regular requests/s | 1,200 / 1,200 | 60.86 s | 1.145 s | 45.6 MiB |

The original burst received 2,376 simulated 429 responses. The updated burst recorded zero missing or duplicate replies and zero 429 responses. Peak sampled task count fell from 2,872 to 35. The regular run returned all 240 synthetic model responses and 240 vulnerability reports. Its p95 excluding AI was 95 ms. A separate no-change scan of 10,000 subscriptions took 1.87 seconds.

The sustained runs lasted one minute each. They do not measure long-term availability, concurrent image decoding or sustained provider capacity. For planning, 20 one-reply interactions per second leave some room for notifications, edits and multi-part answers under the shared pacing limit. A large synchronized burst will queue.

## RedBoot 4.0 feature run

The personal scenario used the same isolated VM limits and simulated Telegram transport. At 20 arrivals per second for one minute the bot delivered 1,200 of 1,200 replies with 61 ms p95 and 48.7 MiB peak RSS. The synchronized 3,000-user run delivered 3,000 replies including 600 catalog results in 114.02 seconds, with 108.34 s p95 and 50.7 MiB peak RSS. Neither run recorded a duplicate or a 429. No real user subscriptions or provider quotas were involved.
