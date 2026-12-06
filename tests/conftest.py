import pytest

from chawder_app.config import Settings
from chawder_app.storage.database import SqliteDatabase


@pytest.fixture
def db():
    database = SqliteDatabase(":memory:")
    database.migrate()
    return database


@pytest.fixture
def settings():
    return Settings.from_env({})
