"""Pytest configuration: isolate all tests to a temp SQLite database so backend/war_room.db is never touched."""

import os
import tempfile
from pathlib import Path

_TEST_DB = Path(tempfile.gettempdir()) / "war_room_pytest.db"
os.environ["WAR_ROOM_DB_PATH"] = str(_TEST_DB)
