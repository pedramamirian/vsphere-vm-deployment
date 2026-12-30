"""Downloads: where a redirect may lead, and whether a copy from the cache is still the file the server has. The web
is in memory (fakeweb): urllib's own redirect and error handling runs, nothing is sent."""

import hashlib
import json

import pytest

from vsphere_vm_deployment import images, transfer
from vsphere_vm_deployment.errors import ImageError, VmDeployError
from vsphere_vm_deployment.images import resolve

URL = "https://images.example.test/win.iso"


def no_progress(what, total):
    return lambda n: None


def fetch(url, dest, sha256=None):
    return transfer.download(url, dest, expected_sha256=sha256, progress_factory=no_progress)


def by_url(url=URL, **k):
    return resolve("url", url, sha256=k.pop("sha256", None), prompter=None, progress_factory=no_progress, **k)


# ------------------------------------------------------------------------------------------ redirects
@pytest.mark.parametrize("target", ["http://mirror.example.test/win.iso", "ftp://mirror.example.test/win.iso",
                                    "HTTP://images.example.test/win.iso"])
def test_a_download_is_not_redirected_from_https_to_an_unencrypted_address(web, tmp_path, target):
    """Followed without a word: the image came over a connection that anyone on the way can change."""
    web.serve(URL, code=302, Location=target)
    web.serve(target, b"changed on the way")
    with pytest.raises(VmDeployError, match="not HTTPS"):
        fetch(URL, tmp_path / "win.iso")
    assert web.urls == [URL] and list(tmp_path.glob("win*")) == []


@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
def test_https_to_https_is_followed_and_a_later_downgrade_is_not(web, tmp_path, code):
    web.serve(URL, code=code, Location="https://cdn.example.test/a/win.iso")
    web.serve("https://cdn.example.test/a/win.iso", b"ISO")
    fetch(URL, tmp_path / "win.iso")
    assert (tmp_path / "win.iso").read_bytes() == b"ISO"
    web.serve("https://cdn.example.test/a/win.iso", code=code, Location="http://cdn.example.test/win.iso")
    with pytest.raises(VmDeployError, match="cdn.example.test/a/win.iso redirects to http://cdn"):
        fetch(URL, tmp_path / "second.iso")


def test_plain_http_may_lead_to_https_and_a_relative_redirect_stays_on_https(web, tmp_path):
    web.serve("http://images.example.test/win.iso", code=301, Location=URL)
    web.serve(URL, code=302, Location="/v2/win.iso")
    web.serve("https://images.example.test/v2/win.iso", b"ISO")
    fetch("http://images.example.test/win.iso", tmp_path / "win.iso")
    assert web.urls[-1] == "https://images.example.test/v2/win.iso"


def test_the_checksums_a_publisher_gives_are_never_read_over_plain_http(web):
    web.serve(images.SIMPLESTREAMS_URL, code=302, Location="http://mirror.example.test/index.json")
    web.serve("http://mirror.example.test/index.json", b'{"products": {}}')
    with pytest.raises(VmDeployError, match="not HTTPS"):
        transfer.http_get_json(images.SIMPLESTREAMS_URL)
    assert web.urls == [images.SIMPLESTREAMS_URL]


def test_an_answer_that_is_not_json_is_an_error_not_a_bug(web):
    web.serve(images.SIMPLESTREAMS_URL, b"<html>Sign in to the guest network</html>")
    with pytest.raises(ImageError, match="did not answer with the expected data"):
        transfer.http_get_json(images.SIMPLESTREAMS_URL)


def test_credentials_are_never_sent_on_to_another_address(web):
    from vsphere_vm_deployment.auth import idp_token

    token_url = "https://idp.example.test/token"
    for target in ("http://idp.example.test/token", "https://elsewhere.example.test/token"):
        web.serve(token_url, code=302, Location=target)
        web.serve(target, b'{"access_token": "synthetic-token"}')
        with pytest.raises(VmDeployError, match="Credentials are not sent on"):
            idp_token(token_url, "client", grant="client_credentials", client_secret="synthetic-secret")
    assert set(web.urls) == {token_url}


def test_where_an_unchecked_image_finally_came_from_is_said(web):
    web.serve(URL, code=302, Location="https://cdn.example.test/win.iso?sig=synthetic-signature")
    web.serve("https://cdn.example.test/win.iso?sig=synthetic-signature", b"ISO")
    img = by_url()
    assert "downloaded from cdn.example.test" in img.integrity and "synthetic-signature" not in img.integrity
    assert img.integrity.startswith("no checksum supplied") and not img.verified


# ------------------------------------------------------------------------------------------ copies in the cache
def test_a_file_that_changed_on_the_server_is_downloaded_again_and_said(web):
    """The copy in the cache was used for ever, without asking, although a change was promised to be reported."""
    web.serve(URL, b"release 1", ETag='"one"')
    assert by_url().path.read_bytes() == b"release 1"
    web.serve(URL, b"release 2", ETag='"two"')
    img = by_url()
    assert img.path.read_bytes() == b"release 2" and "DIFFERENT" in img.integrity
    assert img.sha256 == hashlib.sha256(b"release 2").hexdigest()
    assert len(img.warnings) == 1 and "is not the file that this URL gave" in img.warnings[0]


@pytest.mark.parametrize("version", [{"ETag": '"one"'}, {"ETag": 'W/"one"'},
                                     {"Last_Modified": "Thu, 01 Oct 2026 10:00:00 GMT"}])
def test_an_unchanged_file_is_not_downloaded_again(web, version):
    web.serve(URL, b"release 1", **version)
    first = by_url()
    received = []
    img = resolve("url", URL, sha256=None, prompter=None, hash_progress_factory=no_progress,
                  progress_factory=lambda what, total: received.append(what) or (lambda n: None))
    assert img.sha256 == first.sha256 and received == [] and img.warnings == []
    assert "which the server says has not changed" in img.integrity and not img.verified
    assert len(web.requests) == 2


def test_a_server_that_ignores_the_question_but_names_the_same_file_is_not_downloaded_from(web):
    web.serve(URL, b"release 1", ETag='"one"')
    by_url()
    web.pages[URL]["ignores_conditions"] = True
    received = []
    img = resolve("url", URL, sha256=None, prompter=None, hash_progress_factory=no_progress,
                  progress_factory=lambda what, total: received.append(what) or (lambda n: None))
    assert received == [] and "has not changed" in img.integrity


def test_a_date_alone_does_not_vouch_for_another_file(web):
    """"Not modified since" for a URL that leads to another, older file now: that is not the file in the cache."""
    old = "Thu, 01 Oct 2026 10:00:00 GMT"
    web.serve(URL, code=302, Location="https://images.example.test/v2/win.iso")
    web.serve("https://images.example.test/v2/win.iso", b"release 2", Last_Modified=old)
    web.serve("https://images.example.test/v1/win.iso", b"release 1", Last_Modified=old)
    by_url()
    web.serve(URL, code=302, Location="https://images.example.test/v1/win.iso")
    assert by_url().path.read_bytes() == b"release 1"


@pytest.mark.parametrize("problem", ["offline", "HTTP 503", "no version"])
def test_a_copy_that_could_not_be_compared_is_used_but_never_called_checked(web, problem):
    web.serve(URL, b"release 1", **({} if problem == "no version" else {"ETag": '"one"'}))
    first = by_url()
    if problem == "offline":
        web.pages[URL]["raises"] = OSError("no route to host")
    elif problem == "HTTP 503":
        web.pages[URL]["code"] = 503
    img = by_url()
    assert img.sha256 == first.sha256 and not img.verified
    assert "NOT compared with the server's file" in img.integrity
    assert len(img.warnings) == 1 and "could not be checked" in img.warnings[0] and "--refresh" in img.warnings[0]


def test_a_redirect_to_plain_http_is_not_taken_for_an_unreachable_server(web):
    web.serve(URL, b"release 1", ETag='"one"')
    by_url()
    web.serve(URL, code=302, Location="http://mirror.example.test/win.iso")
    with pytest.raises(VmDeployError, match="not HTTPS"):
        by_url()


def test_a_copy_that_was_altered_on_this_computer_is_not_used(web):
    web.serve(URL, b"release 1", ETag='"one"')
    path = by_url().path
    path.write_bytes(b"something else")
    assert by_url().path.read_bytes() == b"release 1"
    images._meta_path(path).write_text("{ not json", encoding="utf-8")  # nor one nothing is recorded about
    img = by_url()
    assert img.path.read_bytes() == b"release 1" and len(web.requests) == 3
    assert json.loads(images._meta_path(path).read_text(encoding="utf-8"))["etag"] == '"one"'


def test_a_newer_file_that_does_not_arrive_in_full_is_an_error_not_the_old_copy(web):
    web.serve(URL, b"release 1", ETag='"one"')
    path = by_url().path
    web.serve(URL, b"release 2", ETag='"two"')
    web.pages[URL]["length"] = 1000
    with pytest.raises(ImageError, match="Download failed"):
        by_url()
    assert path.read_bytes() == b"release 1" and not path.with_name(path.name + ".part").exists()


def test_a_known_sha256_decides_alone_and_refresh_downloads_again(web):
    web.serve(URL, b"release 1", ETag='"one"')
    sha = hashlib.sha256(b"release 1").hexdigest()
    by_url(sha256=sha)
    img = by_url(sha256=sha)
    assert len(web.requests) == 1 and img.verified and img.warnings == []  # the right file, whatever is online now
    by_url(sha256=sha, refresh=True)
    assert len(web.requests) == 2 and web.requests[1].get_header("If-none-match") is None


def test_a_retry_deploys_the_file_of_its_first_run_while_it_is_here(web):
    """The other VMs of the batch have that image. Asking the server would replace the copy by a newer release."""
    from types import SimpleNamespace as NS

    from vsphere_vm_deployment.batch import BatchDeployment
    from vsphere_vm_deployment.deploy import Deployment

    web.serve(URL, b"release 1", ETag='"one"')
    first = by_url().sha256
    web.serve(URL, b"release 2", ETag='"two"')
    img = by_url(same_as=first.upper())
    assert img.sha256 == first and len(web.requests) == 1 and not img.verified
    assert "the copy that the earlier run deployed" in img.integrity
    assert by_url(same_as="0" * 64).path.read_bytes() == b"release 2"  # it is not here any more: the server's file
    assert BatchDeployment._earlier_image_sha256(NS(retry_doc={"image_sha256": first})) == first
    assert BatchDeployment._earlier_image_sha256(NS(retry_doc=None)) is None is Deployment._earlier_image_sha256(None)


def test_a_datastore_file_without_a_modification_time_is_read_again(tmp_path, monkeypatch):
    """Its copy was used as "unchanged since" although nothing said so."""
    from types import SimpleNamespace as NS

    from vsphere_vm_deployment import deploy as d
    from vsphere_vm_deployment import isolib

    reads, notes = [], []
    monkeypatch.setattr(d, "check_local_space", lambda *a: None)
    monkeypatch.setattr(isolib, "_stat", lambda conn, dc, full: (3, modified))
    monkeypatch.setattr(transfer, "read_stream", lambda dec, url, sink, **k: reads.append(url) or sink(b"new"))
    fake = NS(conn=None, view=NS(note=lambda step, text, **k: notes.append(text)),
              _datacenter_of=lambda name: NS(obj=None), _datastore_http=lambda full: (None, "/folder/a.iso", {}))

    def read():
        return d.Deployment._read_datastore_file(fake, "[ds1] iso/a.iso", no_progress, dest=tmp_path / "a.iso")

    modified = None
    read()
    (tmp_path / "a.iso").write_bytes(b"old")
    assert read().read_bytes() == b"new" and len(reads) == 2
    assert any("gave no modification time" in n for n in notes)
    modified = "2026-10-01T00:00:00+00:00"
    read()
    read()
    assert len(reads) == 3 and any("unchanged since" in n for n in notes)
    (tmp_path / "a.iso").write_bytes(b"bad")  # the same size and time on the datastore, but not what was read
    assert read().read_bytes() == b"new" and len(reads) == 4
