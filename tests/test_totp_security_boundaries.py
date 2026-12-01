"""Regression tests for TOTP ownership, seed redaction, and claim authority."""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

os.environ["TOKEN_ENCRYPTION_KEY"] = Fernet.generate_key().decode()

PACKAGE_DIR = Path(__file__).resolve().parents[1]
if str(PACKAGE_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGE_DIR))

from stitch_totp import crypto, storage  # noqa: E402

SECRET_SHARED = "JBSWY3DPEHPK3PXA"
SECRET_OWNED = "JBSWY3DPEHPK3PXB"


def _db(td: str) -> str:
    path = str(Path(td) / "plugin.db")
    crypto.init_crypto(td)
    storage.migrate(path)
    return path


def test_shared_seed_redacted_for_non_owner_but_visible_metadata_remains() -> None:
    with tempfile.TemporaryDirectory() as td:
        db = _db(td)
        shared = storage.add_key(db, {"label": "shared", "secret": SECRET_SHARED}, None)
        storage.add_key(db, {"label": "owned", "secret": SECRET_OWNED}, 7)

        rows = {row["label"]: row for row in storage.list_keys(db, 7, "user")}

        assert rows["shared"]["id"] == shared["id"]
        assert rows["shared"]["shared"] is True
        assert rows["shared"]["secret"] is None
        assert rows["owned"]["secret"] == SECRET_OWNED


def test_admin_receives_visible_seed_and_internal_raw_view_is_preserved() -> None:
    with tempfile.TemporaryDirectory() as td:
        db = _db(td)
        storage.add_key(db, {"label": "shared", "secret": SECRET_SHARED}, None)

        admin_rows = storage.list_keys(db, 7, "admin")
        raw_rows = storage.list_keys_raw(db)

        assert admin_rows[0]["secret"] == SECRET_SHARED
        assert raw_rows[0]["secret"] == SECRET_SHARED


def test_non_owner_cannot_update_or_assign_shared_key() -> None:
    with tempfile.TemporaryDirectory() as td:
        db = _db(td)
        shared = storage.add_key(db, {"label": "shared", "secret": SECRET_SHARED}, None)

        with pytest.raises(ValueError, match="owner or an admin"):
            storage.update_key(
                db, {"id": shared["id"], "label": "hijacked"}, 7, "user"
            )
        with pytest.raises(ValueError, match="owner or an admin"):
            storage.link_key(db, {"id": shared["id"], "accountId": "victim"}, 7, "user")

        row = storage.list_keys(db, 7, "admin")[0]
        assert row["label"] == "shared"
        assert row["accountId"] is None


def test_claim_requires_admin_and_never_echoes_seed() -> None:
    with tempfile.TemporaryDirectory() as td:
        db = _db(td)
        shared = storage.add_key(db, {"label": "shared", "secret": SECRET_SHARED}, None)

        with pytest.raises(ValueError, match="action.claim"):
            storage.claim_key(db, {"id": shared["id"]}, 7, "user")

        # Failed claims do not transfer ownership.
        assert storage.list_keys(db, 7, "admin")[0]["ownerId"] is None

        claimed = storage.claim_key(db, {"id": shared["id"]}, 7, "admin")
        assert claimed["ownerId"] == 7
        assert claimed["secret"] is None


def test_import_secrets_is_not_user_dispatchable() -> None:
    """Core-row import is host-internal; the manifest must not expose it."""
    import json

    manifest = json.loads(
        (PACKAGE_DIR / "plugin.json").read_text(encoding="utf-8")
    )
    command_names = {
        item["name"] for item in manifest["contributions"]["commands"]
    }
    assert "import_secrets" not in command_names
    assert "_spi_list_keys" not in command_names
    assert "_spi_list_visible_keys" not in command_names
    assert "_spi_import_secrets" not in command_names


def test_count_owned_keys_uses_forwarded_caller_only_when_owner_id_absent() -> None:
    """User calls count their own rows; SPI's explicit NULL still counts shared."""
    from stitch_totp import __main__ as plugin_main

    with tempfile.TemporaryDirectory() as td:
        db = _db(td)
        storage.add_key(db, {"label": "shared", "secret": SECRET_SHARED}, None)
        storage.add_key(db, {"label": "owned-a", "secret": SECRET_OWNED}, 7)
        storage.add_key(db, {"label": "owned-b", "secret": SECRET_OWNED}, 7)

        previous_db = plugin_main.ctx.db_path
        plugin_main.ctx.db_path = db
        try:
            assert plugin_main._handle_count_owned_keys({"caller_user_id": 7}) == 2
            assert plugin_main._handle_count_owned_keys({}) == 1
        finally:
            plugin_main.ctx.db_path = previous_db
