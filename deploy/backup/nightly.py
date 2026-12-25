"""Backs up a Docker Compose install every night and keeps the newest backups.

Runs in the container of deploy/compose/nightly-backup.yaml. Each backup is a folder that
scripts/workspace-recovery.sh wrote and can restore. The server's encryption secret is never in it.
After every try the result goes to a small file the app reads: the app tells the administrators when
no backup has finished in time, also when this program does not run at all.
"""

import contextlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote

BACKUPS = Path("/backups")
EVIDENCE = Path("/var/lib/open-compliance/evidence")
STATUS = Path("/var/lib/open-compliance/backup-status/status.json")
WORK = Path("/tmp")
RECOVERY_SCRIPT = "/opt/open-compliance/scripts/workspace-recovery.sh"
# scripts/setup.sh puts it in the backup folder. Without it the folder is another one: most often the
# empty place of a disk that is not mounted, where backups would fill the server's own disk unseen.
MARKER = BACKUPS / ".open-compliance-backups"

# A finished backup is named after the time it was started. Nothing else in the folder is ever removed.
STAMP = "%Y%m%dT%H%M%SZ"
FINISHED = re.compile(r"\d{8}T\d{6}Z")
UNFINISHED = re.compile(r"\.unfinished-\d{8}T\d{6}Z")

# How long a failed backup waits for its next try, in seconds: soon at first, because after a reboot the
# database can take a moment longer than this program, then every hour.
RETRY_AFTER_SECONDS = (60, 300, 900, 3600)
# A date this far ahead was written while the machine's clock was wrong. Believed, it would stop the backups
# until that day.
CLOCK_SLACK = timedelta(hours=1)
# How often the clock is looked at. A machine that slept through the night is noticed within this time.
LOOK_EVERY_SECONDS = 60


def say(text):
    print(f"{datetime.now(timezone.utc):%Y-%m-%dT%H:%M:%SZ} {text}", flush=True)


def settings():
    """The time of day in UTC as hours and minutes, and how many backups to keep."""
    at = re.fullmatch(r"([01]\d|2[0-3]):([0-5]\d)", os.environ["OPEN_COMPLIANCE_BACKUP_TIME"])
    keep = os.environ["OPEN_COMPLIANCE_BACKUP_KEEP"]
    if not at:
        sys.exit("OPEN_COMPLIANCE_BACKUP_TIME must be a time in UTC, such as 02:30.")
    if not re.fullmatch(r"[1-9]\d{0,3}", keep):
        sys.exit("OPEN_COMPLIANCE_BACKUP_KEEP must be a whole number from 1 to 9999.")
    return (int(at[1]), int(at[2])), int(keep)


def finished_backups(now):
    """The folders of finished backups, oldest first, without those that carry a date in the future."""
    ahead = (now + CLOCK_SLACK).strftime(STAMP)
    return sorted(
        entry
        for entry in BACKUPS.iterdir()
        if FINISHED.fullmatch(entry.name) and entry.name <= ahead
        and not entry.is_symlink() and (entry / "manifest").is_file()
    )


def newest_backup(now):
    return next(reversed(finished_backups(now)), None)


def started_at(backup):
    return datetime.strptime(backup.name, STAMP).replace(tzinfo=timezone.utc)


def last_due(now, at):
    """The newest moment, now or before, at which a backup was due."""
    today = now.replace(hour=at[0], minute=at[1], second=0, microsecond=0)
    return today if today <= now else today - timedelta(days=1)


def write_status(**changes):
    """Tells the app how backups go. A reader never sees half a file."""
    try:
        status = json.loads(STATUS.read_text())
    except (OSError, ValueError):
        status = {}
    if not isinstance(status, dict):
        status = {}
    now = datetime.now(timezone.utc)
    for name in ("watchedSince", "lastSuccess"):
        value = status.get(name)
        if not isinstance(value, str) or value > iso(now + CLOCK_SLACK):
            status.pop(name, None)
    status.setdefault("watchedSince", iso(now))
    status.update(changes)
    new = STATUS.with_suffix(".new")
    new.write_text(json.dumps(status))
    new.chmod(0o644)
    new.replace(STATUS)


def iso(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def write_restore_note(folder, now):
    release = subprocess.run(
        [
            "psql", "-XqAt", "-c",
            "SELECT release FROM release_history ORDER BY last_started_at DESC LIMIT 1",
        ],
        capture_output=True, text=True, check=False,
    ).stdout.strip()
    (folder / "HOW-TO-RESTORE.txt").write_text(
        f"""Open Compliance backup of {now:%d %B %Y, %H:%M} UTC, release {release or "unknown"}.

database.dump and evidence.tar hold every record and uploaded document. They are not encrypted.

The server's encryption secret is NOT here. Without it the connector credentials and signing keys in this
backup cannot be read. It is the file secrets/encryption-secret in the server's folder, unless .env names
another one with OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE. Keep a copy of it and of .env somewhere else, such
as a password manager.

To restore, use release {release or "the server ran"} or a newer one:
https://github.com/1lker/openCompliance/blob/main/docs/workspace-recovery.md#restore-a-backup
"""
    )


def hand_over(folder):
    """Gives the backup to the owner of the backup folder, who can then copy and restore it."""
    owner = BACKUPS.stat()
    kept = False
    for path in (*folder.iterdir(), folder):
        mode = 0o700 if path == folder else 0o600
        with contextlib.suppress(OSError):
            path.chmod(mode)
        with contextlib.suppress(OSError):
            os.chown(path, owner.st_uid, owner.st_gid)
        # Some refuse, others agree and change nothing: only a look afterwards tells.
        now = path.stat()
        kept |= (stat.S_IMODE(now.st_mode), now.st_uid, now.st_gid) != (mode, owner.st_uid, owner.st_gid)
    if kept:
        # Many network shares and USB disks have one owner and one set of rights for every file.
        say("The disk or share keeps its own rights: it decides who can read the backups.")


def back_up(now):
    """Makes one backup. It gets its name only when it is whole."""
    folder = BACKUPS / f".unfinished-{now.strftime(STAMP)}"
    url_file = WORK / "database-url"
    url_file.touch(mode=0o600)
    user, password, host, database = (
        quote(os.environ[name], safe="") for name in ("PGUSER", "PGPASSWORD", "PGHOST", "PGDATABASE")
    )
    url_file.write_text(f"postgres://{user}:{password}@{host}:5432/{database}")
    names = os.environ.get("OPEN_COMPLIANCE_BACKUP_SECRET_NAMES", "").split()
    subprocess.run(
        [
            "sh", RECOVERY_SCRIPT, "backup", str(folder),
            "--database-url-file", str(url_file), "--evidence-dir", str(EVIDENCE),
            *(part for name in names for part in ("--secret-ref", name)),
        ],
        check=True, stdout=subprocess.DEVNULL,
        env={"PATH": os.environ["PATH"], "TMPDIR": str(WORK)},
    )
    write_restore_note(folder, now)
    hand_over(folder)
    os.sync()
    return folder.rename(BACKUPS / now.strftime(STAMP))


def delete(path):
    """Deletes a file or folder. One that cannot be deleted is named and never stops a backup."""
    try:
        shutil.rmtree(path) if path.is_dir() and not path.is_symlink() else path.unlink()
        return True
    except OSError as error:
        say(f"{path.name} could not be deleted ({error}). Please delete it yourself.")
        return False


def remove(backup):
    """Removes an old backup. Cut off halfway, it is a leftover and never looks like a backup."""
    try:
        leftover = backup.rename(BACKUPS / f".unfinished-{backup.name}")
    except OSError as error:
        say(f"The old backup {backup.name} could not be removed ({error}).")
        return False
    return delete(leftover)


def remove_leftovers():
    """Removes what a try left behind that was cut off, and nothing else."""
    for entry in BACKUPS.iterdir():
        if UNFINISHED.fullmatch(entry.name) and not entry.is_symlink():
            delete(entry)
    for entry in WORK.iterdir():
        delete(entry)


def main():
    # The PostgreSQL image asks Docker to stop its containers with SIGINT.
    for stop in (signal.SIGTERM, signal.SIGINT):
        signal.signal(stop, lambda *_: sys.exit(0))
    os.umask(0o077)
    at, keep = settings()
    write_status(running=False)
    told = None
    say(f"Backing up every day at {at[0]:02}:{at[1]:02} UTC, keeping the newest {keep}.")
    # Counted on a clock nobody can set.
    next_try = time.monotonic()
    failures = 0
    while True:
        now = datetime.now(timezone.utc)
        try:
            if time.monotonic() >= next_try:
                if not MARKER.is_file():
                    raise RuntimeError(f"the backup folder has no {MARKER.name} file; is its disk mounted?")
                newest = newest_backup(now)
                due = not newest or started_at(newest) < last_due(now, at)
                if newest and (newest != told or (failures and not due)):
                    # Also puts right what was written while the clock was wrong or the disk was away.
                    write_status(lastSuccess=iso(started_at(newest)), **({} if due else {"failed": False}))
                    told = newest
                if not due:
                    failures = 0
                else:
                    remove_leftovers()
                    say("Starting a backup.")
                    with contextlib.suppress(OSError):
                        write_status(running=True)
                    began = time.monotonic()
                    made = back_up(now)
                    took = round(time.monotonic() - began)
                    size = sum(path.stat().st_size for path in made.iterdir())
                    failures = 0
                    told = made
                    write_status(
                        lastSuccess=iso(now), lastTook=took, lastTry=iso(now), failed=False, running=False,
                    )
                    say(f"Finished backup {made.name}, {size / 1_000_000:.1f} MB.")
                    # Only a new backup makes an old one go, so failures never use up the good ones.
                    for old in finished_backups(now)[:-keep]:
                        if remove(old):
                            say(f"Removed backup {old.name}. The newest {keep} are kept.")
        except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
            wait = RETRY_AFTER_SECONDS[min(failures, len(RETRY_AFTER_SECONDS) - 1)]
            failures += 1
            next_try = time.monotonic() + wait
            reason = "see the lines above" if isinstance(error, subprocess.CalledProcessError) else error
            say(f"The backup FAILED ({reason}). Next try in {wait // 60} min.")
            try:
                write_status(lastTry=iso(now), failed=True, running=False)
            except OSError as unwritten:
                say(f"The app could not be told: {unwritten}")
        time.sleep(LOOK_EVERY_SECONDS)


main()
