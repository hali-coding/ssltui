"""Storage backend that keeps the CA in an S3-compatible bucket.

Under the configured prefix:

    head.json                   which snapshot is current, plus recent ones
    snapshots/<generation>-<random>
                                the whole CA as one archive, never overwritten

A change uploads a new snapshot and then replaces ``head.json``, on condition
that it is still the version this change started from. That one conditional PUT
makes the change visible to other machines, so they see all of it or none, and
two machines can never both win.

With encryption on, snapshots are encrypted (``vault.py``) and ``head.json``
carries the locked data key and a MAC. The whole archive is encrypted, not only
the keys: cert names would otherwise reveal every host in the CA.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
from pathlib import Path

from ssltui import bundle, config, storage, store, vault
from ssltui.s3 import S3Client, S3ConditionError, S3Error, S3NotFoundError
from ssltui.storage import StorageConflictError, StorageError, WrongPassphraseError

_HEAD = "head.json"
_SNAPSHOT_RE = re.compile(r"^snapshots/(\d{8,})-[0-9a-f]{16}$")

# Snapshots to keep: the latest few, and the last one of each recent day, so a
# burst of renewals does not push out everything older.
KEEP_LATEST = 10
KEEP_DAYS = 14


@dataclass(frozen=True)
class State:
    """What this machine's working copy corresponds to."""

    generation: int = 0
    snapshot: str = ""
    synced: str = ""  # when this snapshot was fetched or stored
    last_event_id: int = 0  # local events after this are not in the bucket
    clean: bool = False  # False while a change is under way, or if one was cut off


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _canonical(head: dict) -> bytes:
    return json.dumps(head, sort_keys=True, separators=(",", ":")).encode()


def _unavailable(exc: S3Error) -> StorageError:
    return StorageError(f"S3 storage is not available, nothing was changed: {exc}")


def _to_keep(history: list[dict]) -> list[dict]:
    """Drop old entries: keep the latest, and the last of each recent day."""
    recent = history[-KEEP_LATEST:]
    last_of_day = {e["created"][:10]: e for e in history}
    days = sorted(last_of_day)[-KEEP_DAYS:]
    return [
        e
        for e in history
        if e in recent
        or last_of_day.get(e["created"][:10]) is e
        and e["created"][:10] in days
    ]


# Data keys already unlocked in this process: deriving one takes a while.
_data_keys: dict[Path, bytes] = {}


def forget_key(root: Path) -> None:
    _data_keys.pop(root.resolve(), None)


class S3Backend:
    def __init__(
        self, root: Path, settings: dict, credentials: dict | None = None
    ) -> None:
        self.root = root
        self.settings = settings
        try:
            creds = credentials or json.loads(
                config.s3_credentials_path(root).read_text()
            )
            self.client = S3Client(
                endpoint=settings["endpoint"],
                bucket=settings["bucket"],
                region=settings["region"],
                access_key_id=creds["access_key_id"],
                secret_access_key=creds["secret_access_key"],
            )
            self.encrypted = bool(settings["encrypted"])
            self.prefix = settings["prefix"]
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise StorageError(f"Cannot read the S3 settings: {exc!r}") from exc

    # --- Backend interface -------------------------------------------------

    @contextmanager
    def transaction(self) -> Iterator[None]:
        with self._changing():
            yield

    def refresh(self) -> None:
        # One quick try: this runs before reads, which also work offline.
        quick = replace(self.client, timeout=8.0, attempts=1)
        head, _ = self._fetch_head(quick)
        state = self.state()
        if state.clean and head["snapshot"] == state.snapshot:
            return  # no write here: this does not hold the lock
        with storage.locked(self.root):
            self._pull()

    def flush(self) -> None:
        if self.pending_events():
            with storage.locked(self.root), self.transaction():
                pass

    # --- Setup and maintenance ---------------------------------------------

    def exists(self) -> bool:
        """True if there already is a CA under this prefix."""
        try:
            self.client.get(self._key(_HEAD))
        except S3NotFoundError:
            return False
        except S3Error as exc:
            raise _unavailable(exc) from exc
        return True

    def is_encrypted_remotely(self) -> bool:
        return self._fetch_head()[0].get("encryption") is not None

    def check_conditional_writes(self) -> None:
        """Make sure the service honours conditions: two machines rely on them."""
        key = self._key(f"probe-{secrets.token_hex(8)}")
        try:
            self.client.put(key, b"ssltui")
            try:
                for condition in (
                    {"if_absent": True},
                    {"if_match": '"00000000000000000000000000000000"'},
                ):
                    try:
                        self.client.put(key, b"ssltui", **condition)
                    except S3ConditionError:
                        continue
                    raise StorageError(
                        "This S3 service ignores conditional writes, so it cannot "
                        "keep two machines from overwriting each other."
                    )
            finally:
                self.client.delete(key)
        except S3Error as exc:
            raise _unavailable(exc) from exc

    def create(self) -> None:
        """Upload the local CA as the first snapshot. Needs the storage lock."""
        head: dict = {"version": 1, "generation": 0, "history": []}
        key = None
        if self.encrypted:
            key = vault.new_key()
            head["encryption"] = vault.wrap_key(key, self._passphrase())
        self._commit(head, None, key)
        if key is not None:
            _data_keys[self.root.resolve()] = key

    def join(self) -> None:
        """Fetch the CA into a data directory without one. Needs the lock."""
        config.s3_state_path(self.root).unlink(missing_ok=True)
        self._pull()

    def can_resume(self) -> bool:
        """True if setup stored this very CA but did not get to save its settings."""
        state = self.state()
        return state.clean and state.snapshot == self._fetch_head()[0]["snapshot"]

    def resume(self) -> None:
        """Finish such a setup, with any change made here since. Needs the lock."""
        head, etag = self._fetch_head()
        key = self._data_key(head)
        self._verify_head(head, key)
        if head["snapshot"] != self.state().snapshot:
            raise StorageError("Another machine has just changed the CA in S3.")
        self._commit(head, etag, key)

    def unlock(self) -> None:
        """Check the passphrase against the bucket."""
        self._data_key(self._fetch_head()[0])

    def change_passphrase(self, new: str) -> None:
        with storage.locked(self.root):
            head, etag = self._fetch_head()
            key = self._data_key(head)
            if key is None:
                raise StorageError("The CA in S3 is not encrypted.")
            self._verify_head(head, key)
            head["encryption"] = vault.wrap_key(key, new)
            self._put_head(head, etag, key, new_passphrase=True)

    def history(self) -> list[dict]:
        """The snapshots that can be restored, latest first."""
        head, _ = self._fetch_head()
        self._verify_head(head, self._data_key(head))
        return list(reversed(head["history"]))

    def restore(self, generation: int) -> None:
        """Bring back the certs of an earlier snapshot, as a new change."""
        from ssltui.ca import _generate_crl

        with storage.locked(self.root), self._changing() as (head, key):
            entry = next(
                (e for e in head["history"] if e["generation"] == generation), None
            )
            if entry is None:
                raise StorageError(f"There is no snapshot {generation}.")
            try:
                data = self._fetch_snapshot(entry, key)
            except S3NotFoundError as exc:
                raise StorageError(f"Snapshot {generation} is missing.") from exc
            bundle.unpack_older(self.root, data)
            _generate_crl(self.root)
            store.add_event(
                self.root, "restore", method="cli", detail=f"snapshot {generation}"
            )

    def pending_events(self) -> int:
        return store.last_event_id(self.root) - self.state().last_event_id

    def state(self) -> State:
        try:
            return State(**json.loads(config.s3_state_path(self.root).read_text()))
        except FileNotFoundError:
            return State()
        except (OSError, ValueError, TypeError) as exc:
            raise StorageError(f"Cannot read s3_state.json: {exc}") from exc

    # --- Changes ------------------------------------------------------------

    @contextmanager
    def _changing(self) -> Iterator[tuple[dict, bytes | None]]:
        head, etag, key = self._pull()
        state = self.state()
        before, last_event = self._pack()
        self._save_state(replace(state, clean=False))
        try:
            yield head, key
            self._commit(head, etag, key)
        except BaseException:
            # If undoing fails too, the state stays unclean and the next command
            # starts by fetching the stored CA again.
            bundle.unpack(self.root, before, last_event)
            self._save_state(state)
            raise

    def _pull(self) -> tuple[dict, str, bytes | None]:
        """Make the working copy current; return the head, its ETag and the key."""
        # A snapshot can be pruned while it is being fetched, if this machine is
        # many changes behind. The head has moved on by then, so look again.
        for last_try in (False, True):
            head, etag = self._fetch_head()
            key = self._data_key(head)
            self._verify_head(head, key)
            state = self.state()
            if (head["generation"], head["snapshot"]) == (
                state.generation,
                state.snapshot,
            ):
                if state.clean:
                    return head, etag, key
            elif head["generation"] <= state.generation:
                raise StorageError(
                    f"The CA in S3 is older than the copy on this machine "
                    f"(change {head['generation']}, here {state.generation}). "
                    "Someone may have put back old files in the bucket."
                )
            try:
                data = self._fetch_snapshot(head["history"][-1], key)
            except S3NotFoundError as exc:
                if last_try:
                    raise StorageError(
                        "The current snapshot is missing from the bucket."
                    ) from exc
                continue
            self._save_state(replace(state, clean=False))
            try:
                last_event = bundle.unpack(self.root, data, state.last_event_id)
            except (OSError, sqlite3.Error, ValueError) as exc:
                raise StorageError(f"Could not unpack the CA: {exc}") from exc
            self._save_state(
                State(head["generation"], head["snapshot"], _now(), last_event, True)
            )
            return head, etag, key
        raise AssertionError("unreachable")

    def _pack(self) -> tuple[bytes, int]:
        try:
            return bundle.pack(self.root)
        except (OSError, sqlite3.Error) as exc:
            raise StorageError(f"Could not pack the CA: {exc}") from exc

    def _commit(self, head: dict, etag: str | None, key: bytes | None) -> None:
        """Upload the working copy and make it the current snapshot."""
        data, last_event = self._pack()
        generation = head["generation"] + 1
        name = f"snapshots/{generation:08d}-{secrets.token_hex(8)}"
        if key is not None:
            data = vault.encrypt(key, f"snapshot {name}", data)
        entry = {
            "generation": generation,
            "snapshot": name,
            "created": _now(),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
        new_head = {
            **head,
            "generation": generation,
            "snapshot": name,
            "history": _to_keep([*head["history"], entry]),
        }
        try:
            self.client.put(self._key(name), data, if_absent=True)
        except S3ConditionError:
            pass  # a retry met its own first attempt: the name is random
        except S3Error as exc:
            raise _unavailable(exc) from exc
        state = State(generation, name, _now(), last_event, True)
        if etag is None:
            # Setup: from here on the bucket may hold this CA, whatever fails
            # next. This lets a second try recognise it (see can_resume).
            self._save_state(state)
        self._put_head(new_head, etag, key)
        self._save_state(state)
        self._prune(new_head)

    def _put_head(
        self,
        head: dict,
        etag: str | None,
        key: bytes | None,
        new_passphrase: bool = False,
    ) -> None:
        head = {k: v for k, v in head.items() if k != "mac"}
        if key is not None:
            head["mac"] = vault.sign(key, "head", _canonical(head)).hex()
        body = json.dumps(head, indent=1).encode()
        try:
            self.client.put(
                self._key(_HEAD), body, if_match=etag, if_absent=etag is None
            )
            return
        except S3Error as exc:
            error = exc
        # The write may have gone through even so: an answer can get lost.
        try:
            stored = self.client.get(self._key(_HEAD))[0]
            if stored == body or self._includes(stored, head, key, new_passphrase):
                return
        except S3NotFoundError:
            pass
        except S3Error as exc:
            raise StorageError(
                f"Lost contact with S3 while storing the change ({exc}). It was "
                "undone here; if it did reach S3, the next command fetches it."
            ) from exc
        if isinstance(error, S3ConditionError):
            raise StorageConflictError(
                "Another machine changed the CA at the same moment. Nothing was "
                "changed; try again."
            ) from error
        raise _unavailable(error) from error

    def _includes(
        self, stored: bytes, head: dict, key: bytes | None, new_passphrase: bool
    ) -> bool:
        """True if *stored* is what another machine later made of *head*.

        Snapshot names and encryption records are random, so finding ours proves
        that our write came first.
        """
        try:
            newer = json.loads(stored)
            self._verify_head(newer, key)
            if new_passphrase:
                return newer["encryption"] == head["encryption"]
            return any(e["snapshot"] == head["snapshot"] for e in newer["history"])
        except (ValueError, KeyError, TypeError, StorageError):
            return False

    def _prune(self, head: dict) -> None:
        """Delete snapshots no longer listed. Failing to only wastes space."""
        keep = {e["snapshot"] for e in head["history"]}
        try:
            for key in self.client.list(self._key("snapshots/")):
                name = key.removeprefix(self._key(""))
                match = _SNAPSHOT_RE.match(name)
                # A higher number may be another machine's change under way.
                if match and name not in keep and int(match[1]) <= head["generation"]:
                    self.client.delete(key)
        except S3Error:
            pass

    # --- Reading the bucket --------------------------------------------------

    def _key(self, name: str) -> str:
        return f"{self.prefix}/{name}" if self.prefix else name

    def _fetch_head(self, client: S3Client | None = None) -> tuple[dict, str]:
        try:
            body, etag = (client or self.client).get(self._key(_HEAD))
        except S3NotFoundError as exc:
            raise StorageError(
                f"There is no CA in bucket {self.client.bucket!r} under "
                f"{self.prefix or '/'!r}."
            ) from exc
        except S3Error as exc:
            raise _unavailable(exc) from exc
        try:
            head = json.loads(body)
            if head["version"] != 1:
                raise StorageError(
                    "The CA in S3 was written by a newer ssltui. Upgrade this one."
                )
            if (
                type(head["generation"]) is not int
                or not _SNAPSHOT_RE.match(head["snapshot"])
                or head["history"][-1]["snapshot"] != head["snapshot"]
                or not etag
            ):
                raise ValueError("inconsistent contents")
        except (ValueError, KeyError, TypeError, IndexError) as exc:
            raise StorageError(f"Damaged head.json in S3: {exc!r}") from exc
        return head, etag

    def _passphrase(self) -> str:
        return storage.get_passphrase(self.root, self.settings)

    def _data_key(self, head: dict) -> bytes | None:
        record = head.get("encryption")
        if not self.encrypted:
            if record is not None:
                raise StorageError(
                    "The CA in S3 is encrypted, but this machine is set up "
                    "without encryption."
                )
            return None
        if record is None:
            # Never accept this: whoever can write to the bucket could replace
            # the CA with one of their own.
            raise StorageError(
                "The CA in S3 is not encrypted, but this machine expects it to be. "
                "Refusing to use it."
            )
        key = _data_keys.get(self.root.resolve())
        if key is None:
            passphrase = self._passphrase()
            try:
                key = vault.unwrap_key(record, passphrase)
            except vault.VaultError as exc:
                raise WrongPassphraseError(
                    "Wrong passphrase for the CA in S3."
                ) from exc
            _data_keys[self.root.resolve()] = key
        return key

    def _verify_head(self, head: dict, key: bytes | None) -> None:
        if key is None:
            return
        signed = {k: v for k, v in head.items() if k != "mac"}
        mac = vault.sign(key, "head", _canonical(signed)).hex()
        if not hmac.compare_digest(mac.encode(), str(head.get("mac")).encode()):
            raise StorageError("head.json in S3 was changed by someone else.")

    def _fetch_snapshot(self, entry: dict, key: bytes | None) -> bytes:
        name = entry["snapshot"]
        try:
            data, _ = self.client.get(self._key(name))
        except S3NotFoundError:
            raise
        except S3Error as exc:
            raise _unavailable(exc) from exc
        if hashlib.sha256(data).hexdigest() != entry["sha256"]:
            raise StorageError(f"Snapshot {name} in S3 is damaged.")
        if key is None:
            return data
        try:
            return vault.decrypt(key, f"snapshot {name}", data)
        except vault.VaultError as exc:
            raise StorageError(f"Snapshot {name} in S3: {exc}") from exc

    def _save_state(self, state: State) -> None:
        config.write_json_private(config.s3_state_path(self.root), asdict(state))
