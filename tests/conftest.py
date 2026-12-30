import socket
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent / "fixtures"))


@pytest.fixture(autouse=True)
def isolated_dirs(tmp_path, monkeypatch):
    """Every test gets its own config/cache/log/images folders and never touches the real keychain."""
    for var, sub in (("VMDEPLOY_CONFIG_DIR", "cfg"), ("VMDEPLOY_CACHE_DIR", "cache"), ("VMDEPLOY_LOG_DIR", "logs"),
                     ("VMDEPLOY_IMAGES_DIR", "images")):
        d = tmp_path / sub
        d.mkdir()
        monkeypatch.setenv(var, str(d))
    monkeypatch.setenv("PYTHON_KEYRING_BACKEND", "keyring.backends.fail.Keyring")
    for var in ("VMDEPLOY_PASSWORD", "VMDEPLOY_CLIENT_SECRET", "VMDEPLOY_ACCESS_TOKEN", "VMDEPLOY_ID_TOKEN"):
        monkeypatch.delenv(var, raising=False)
    from vsphere_vm_deployment import logsetup

    monkeypatch.setattr(logsetup, "_runtime_secrets", set())  # one test's passwords are not hidden in another's text
    return tmp_path


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    """No test reaches another computer: one whose stand-in for a server is no longer used fails here, instead of sending
    its request to the real one."""
    real = socket.getaddrinfo

    def getaddrinfo(host, *args, **kwargs):
        if host not in (None, "", "localhost", "127.0.0.1", "::1"):
            pytest.fail(f"This test tried to reach {host}. Tests use servers in memory (fakeweb, faketls).")
        return real(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)


@pytest.fixture(autouse=True)
def every_answer_is_asked_for():
    """A test fails when a question came that nobody expected, and when an answer was never asked for: the program went on
    without the question (terminal.Person)."""
    import terminal

    terminal.nobody_is_there()
    yield
    terminal.every_answer_was_asked_for()


@pytest.fixture
def web(monkeypatch):
    """The web in memory (fakeweb.FakeWeb): nothing is ever sent."""
    from fakeweb import install

    return install(monkeypatch)
