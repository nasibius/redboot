# RedBoot deployment on Oracle Cloud

Push to `main` on GitHub. A systemd timer checks the public branch about once a minute after the preceding check finishes. Other branches have no effect. Rapid pushes may be combined into one deployment of the latest revision.

The server builds a fresh virtual environment as a restricted build user. It runs dependency checks and the test suite before stopping the worker. The controller rechecks the branch, stops the worker, snapshots SQLite and switches an atomic symlink. The worker signals systemd after Telegram polling starts. The controller verifies the same process is still running five seconds later. A startup failure triggers rollback of the release and database. Runtime failures after activation follow the worker's restart policy.

Treat write access to main as production access. The released bot processes Telegram messages and receives its API keys at runtime. The build runs without those keys. There are no SSH credentials in GitHub. The root-owned deployment controller and service definitions are installed separately and do not update themselves from incoming pushes.

## Check a rollout

Send /version to the bot and compare its short commit ID with GitHub. On the host run

```sh
systemctl list-timers redboot-deploy.timer --all
sudo journalctl -u redboot-deploy.service -n 40 --no-pager
systemctl show redboot.service -p ActiveState -p NRestarts
cat /opt/redboot/current/REVISION
```

A failed revision waits 15 minutes before retry. A new commit bypasses the wait. If a regression surfaces later, revert it on main. To pause automatic updates, stop redboot-deploy.timer. An in-progress deployment keeps running. Restart the timer after maintenance.

## Host layout

- /usr/local/lib/redboot contains the reviewed copies of deploy.py and build-release.sh.
- /etc/systemd/system contains the deploy timer, oneshot service and worker override under redboot.service.d. The existing redboot.service is enabled on boot.
- /etc/redboot/worker.env contains the private environment. Keep it root-readable only.
- /opt/redboot/current points to the selected release. The controller keeps two previous release directories after cleanup.
- /var/lib/redboot contains the live database, owned by the redboot worker account.
- /var/lib/redboot-deploy contains the deployment lock, transaction state and up to seven pre-update database snapshots after cleanup. These are local recovery copies. Protect them like the original database.

The controller's --prepare option only provisions the first release before the worker is enabled. Normal checks run through redboot-deploy.service. Do not run a second bot using the production token.

## Isolated image recognition

The Oracle host uses systemd socket activation. The bot writes image bytes to a local socket, closes the write side and reads one line of JSON. Each request starts a fresh dynamic user with a private network namespace, no access to the private configuration or database and a 240 MiB memory limit. No TCP port is required. An unavailable configured socket fails closed.

For a new Ubuntu host with the existing RedBoot directories and worker override, run these commands from the reviewed repository root before starting the new worker.

```sh
sudo apt-get install --no-install-recommends tesseract-ocr tesseract-ocr-eng tesseract-ocr-rus
sudo install -m 644 ops/redboot-vision.socket ops/redboot-vision@.service /etc/systemd/system/
printf '[Service]\nEnvironment=REDBOOT_VISION_SOCKET=/run/redboot-vision.sock\n' | sudo tee /etc/systemd/system/redboot.service.d/50-vision.conf
sudo systemctl daemon-reload
sudo systemd-analyze verify redboot-vision.socket redboot-vision@.service redboot.service
sudo systemctl enable --now redboot-vision.socket
systemctl is-active redboot-vision.socket
tesseract --list-langs
```

The next worker restart picks up the override. Verify with a synthetic screenshot and a QR containing a public example URL. Check that the bot extracts only the host and asks before a reputation lookup. The local subprocess fallback does not provide the systemd isolation.
