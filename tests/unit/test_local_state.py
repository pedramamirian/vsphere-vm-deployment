"""The files vmdeploy keeps for itself: private, replaced in one step, changed by one run at a time, refused when damaged."""

import os
import stat
import threading
import time

import pytest

from vsphere_vm_deployment import access, localstate, paths
from vsphere_vm_deployment.errors import ConfigError
from vsphere_vm_deployment.profiles import Profile, ProfileStore, UnusableProfile
from vsphere_vm_deployment.trust import TrustStore

posix = pytest.mark.skipif(os.name == "nt", reason="Windows has no such permission bits")


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


@posix
def test_only_this_user_can_read_them(tmp_path, monkeypatch):
    monkeypatch.setenv("VMDEPLOY_CONFIG_DIR", str(tmp_path / "new" / "config"))
    old = os.umask(0)
    try:
        ProfileStore().save(Profile(name="lab", host="vc.example.test"))
        TrustStore().add_cas("vc.example.test:443", ["x"])
        access.record_setup("vc.example.test:443", "svc")
        paths.write_settings({"log_folder": "x"})
    finally:
        os.umask(old)
    folder = paths.config_dir()
    assert mode(folder) == 0o700
    files = {f.name: mode(f) for f in folder.iterdir()}
    assert set(files) == {"profiles.yaml", "trusted_hosts.json", "access_history.json", "settings.json", ".vmdeploy.lock"}
    assert set(files.values()) == {0o600}


def test_a_failed_write_leaves_the_old_file_and_nothing_else(tmp_path, monkeypatch):
    f = tmp_path / "x.json"
    localstate.write(f, "old")
    monkeypatch.setattr(localstate.os, "replace", lambda *a: (_ for _ in ()).throw(OSError("disk error")))
    with pytest.raises(OSError):
        localstate.write(f, "new")
    assert f.read_text(encoding="utf-8") == "old" and [p.name for p in tmp_path.iterdir()] == ["x.json"] or \
        {p.name for p in tmp_path.iterdir() if p.is_file()} == {"x.json"}


def test_two_runs_that_change_the_same_file_keep_both_changes(monkeypatch):
    """Each read the whole file, changed its copy and wrote it back: the later one dropped what the other had saved."""
    real = localstate.read_text

    def slowly(*a, **k):
        text = real(*a, **k)
        time.sleep(0.02)  # the other run comes in between reading and writing
        return text

    monkeypatch.setattr(localstate, "read_text", slowly)
    jobs = [lambda i=i: ProfileStore().save(Profile(name=f"p{i}", host=f"h{i}.example.test")) for i in range(4)]
    jobs += [lambda i=i: TrustStore().add_cas(f"h{i}.example.test:443", ["x"]) for i in range(4)]
    jobs += [lambda i=i: access.record_setup(f"h{i}.example.test:443", "svc", server=f"s{i}", role="r", role_ids={"r": i})
             for i in range(4)]
    threads = [threading.Thread(target=j) for j in jobs]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(ProfileStore().list()) == 4 and len(TrustStore().entries()["cas"]) == 4
    assert len(access.load_history()) == 4 and len(access.load_roles()) == 4


def test_a_run_that_waits_too_long_says_so_and_saves_nothing(monkeypatch):
    monkeypatch.setattr(localstate, "LOCK_WAIT_S", 0.1)
    store = ProfileStore()
    with localstate.changing(store.path), pytest.raises(ConfigError, match="Another vmdeploy run is changing"):
        store.save(Profile(name="lab", host="vc.example.test"))
    assert store.list() == []


@pytest.mark.parametrize("text", ["profiles: [", "- a\n- b\n", "profiles: 3\n", "default: [x]\n", "\x00"])
def test_a_damaged_profiles_file_is_named_and_kept(text):
    store = ProfileStore()
    store.path.write_text(text, encoding="utf-8")
    for use in (store.list, store.default_name, lambda: store.save(Profile(name="a", host="b"))):
        with pytest.raises(ConfigError, match="profiles.yaml is damaged"):
            use()
    assert store.path.read_text(encoding="utf-8") == text


def test_one_unusable_profile_does_not_take_the_others_along():
    store = ProfileStore()
    store.path.write_text("default: good\nprofiles:\n  good: {host: a.example.test}\n  bad: {port: many}\n  7: null\n",
                          encoding="utf-8")
    assert store.get("good").host == "a.example.test"
    with pytest.raises(UnusableProfile, match="Profile 'bad' in .* is not usable: host: Field required"):
        store.get("bad")
    assert store.remove("bad") is False and store.remove("7") is False and [p.name for p in store.list()] == ["good"]


def test_a_file_far_too_large_is_not_read_into_memory(monkeypatch):
    monkeypatch.setattr(localstate, "MAX_BYTES", 100)
    store = TrustStore()
    store.path.write_text(" " * 101, encoding="utf-8")
    with pytest.raises(ConfigError, match="larger than 0 MB"):
        store.entries()


def test_a_damaged_account_history_proves_nothing_and_is_kept(capsys):
    path = access._history_path()
    path.write_text('{"accounts": [', encoding="utf-8")
    assert access.load_history() == [] and access.load_roles() == []
    access.record_setup("vc.example.test:443", "svc")
    assert [e["principal"] for e in access.load_history()] == ["svc"]
    [aside] = path.parent.glob("access_history.json.damaged-*")
    assert aside.read_text(encoding="utf-8") == '{"accounts": [' and aside.name in "".join(capsys.readouterr().err.split())


def test_undoing_a_setup_keeps_what_another_run_recorded_meanwhile():
    """The whole file was put back as it had been before."""
    access.record_setup("vc.example.test:443", "svc", server="s", role="r", role_ids={"r": 1})
    before = access._read_history()
    access.record_setup("vc.example.test:443", "svc", server="s", role="r", role_ids={"r": 2})
    access.record_setup("other.example.test:443", "svc2", server="t", role="r", role_ids={"r": 3})  # the other run
    access._unrecord(before, "vc.example.test:443", "svc", "s", {"r"})
    assert {e["principal"] for e in access.load_history()} == {"svc", "svc2"}
    assert {(r["server"], r["id"]) for r in access.load_roles()} == {("s", 1), ("t", 3)}
