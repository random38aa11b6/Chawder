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


@pytest.fixture
def app_settings():
    return Settings.from_env({"VIRUSTOTAL_KEY": "vt-secret-123", "GEMINI_API_KEY": "gem-secret-456",
                              "SESSION_SECRET": "s" * 40, "ADMIN_USERNAME": "admin",
                              "ADMIN_PASSWORD": "correct horse battery"})


@pytest.fixture
def container(db, app_settings):
    from fakes import make_container
    return make_container(db, app_settings)


@pytest.fixture
def app(container):
    from chawder_app.web.app import create_app
    flask_app = create_app(container.settings, container)
    flask_app.testing = True
    return flask_app


@pytest.fixture
def client(app):
    return app.test_client()
