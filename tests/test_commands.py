import os
import urllib.error
from collections import OrderedDict

import pytest

import cf_remote.commands
import cf_remote.packages
from cf_remote.commands import _iterate_over_packages
from cf_remote.packages import BUILDCACHE_URLS
from cf_remote.utils import CFRChecksumError, CFRExitError, CFRUserError

BASE = "https://example.com/"
PIPELINE = "jenkins-pr-pipeline-15269"
PIPELINE_URL = BUILDCACHE_URLS[0] + PIPELINE + "/"
PIPELINE_DEB = (
    PIPELINE_URL + "PACKAGES_HUB_x86_64_linux_ubuntu_24/"
    "cfengine-nova-hub_3.30.0a-1.ubuntu24_amd64.deb"
)
PIPELINE_RPM = (
    PIPELINE_URL + "PACKAGES_x86_64_linux_redhat_9/"
    "cfengine-nova-3.30.0a-1.el9.x86_64.rpm"
)


def deb_url(version):
    return BASE + "cfengine-nova-hub_{}-1.ubuntu24_amd64.deb".format(version)


def rpm_url(version):
    return BASE + "cfengine-nova-{}-1.el9.x86_64.rpm".format(version)


def release_data(version, branch, **extra):
    data = {
        "version": version,
        "lts_branch": branch,
        "URL": BASE + version + ".json",
    }
    data.update(extra)
    return data


def fake_get_json(url):
    if url.endswith("/releases.json"):
        return {
            "lts_branches": [
                {"branch_name": "3.27", "supported_until": "9999-12"},
                {"branch_name": "3.24", "supported_until": "9999-12"},
                {"branch_name": "3.18", "supported_until": "2000-01"},
            ],
            "releases": [
                release_data("3.27.0", "3.27", latestLTS=True),
                release_data("3.24.1", "3.24"),
                release_data("3.18.5", "3.18"),
            ],
        }
    version = url[len(BASE) : -len(".json")]
    # Use OrderedDict like the real get_json(), since plain dicts are
    # unordered on Python < 3.7 and the artifact order would vary.
    artifacts = OrderedDict()
    artifacts["Hub"] = [
        {
            "URL": deb_url(version),
            "Title": "Ubuntu 24",
            "Arch": "x86_64",
            "SHA256": "a" * 64,
        }
    ]
    artifacts["Agents"] = [
        {"URL": rpm_url(version), "Title": "RHEL 9", "Arch": "x86_64"}
    ]
    return {"artifacts": artifacts}


def fake_fetch_text(url):
    pages = {
        PIPELINE_URL: '<a href="PACKAGES_HUB_x86_64_linux_ubuntu_24/">x</a>'
        '<a href="PACKAGES_x86_64_linux_redhat_9/">x</a>',
    }
    for package in (PIPELINE_DEB, PIPELINE_RPM):
        directory, filename = package.rsplit("/", 1)
        pages[directory + "/sha256sums.txt"] = "b" * 64 + "  " + filename + "\n"
    if url not in pages:
        raise urllib.error.HTTPError(url, 404, "Not Found", None, None)
    return pages[url]


@pytest.fixture(autouse=True)
def downloads(monkeypatch, tmp_path):
    """Replace all network access, and return the list of downloads made"""
    calls = []

    def fake_download(url, checksum=None, insecure=False):
        calls.append((url, checksum, insecure))
        path = tmp_path / os.path.basename(url)
        path.write_text(url)
        return str(path)

    monkeypatch.setattr(cf_remote.packages, "get_json", fake_get_json)
    monkeypatch.setattr(cf_remote.packages, "_fetch_text", fake_fetch_text)
    monkeypatch.setattr(cf_remote.commands, "download_package", fake_download)
    return calls


def printed_urls(capsys):
    lines = capsys.readouterr().out.splitlines()
    return [line for line in lines if line.startswith("https://")]


@pytest.mark.parametrize(
    "version, expected", [(None, "3.27.0"), ("3.27.0", "3.27.0"), ("3.24.1", "3.24.1")]
)
def test_list_release(capsys, downloads, version, expected):
    assert _iterate_over_packages(version=version) == 0
    assert printed_urls(capsys) == [deb_url(expected), rpm_url(expected)]
    assert downloads == []


def test_list_filters_on_tags(capsys):
    assert _iterate_over_packages(["hub", "ubuntu24"], "3.24.1") == 0
    assert printed_urls(capsys) == [deb_url("3.24.1")]


def test_unknown_version():
    with pytest.raises(CFRExitError):
        _iterate_over_packages(version="9.9.9")


def test_expired_version(capsys):
    with pytest.raises(CFRUserError):
        _iterate_over_packages(version="3.18.5")
    assert printed_urls(capsys) == []

    assert _iterate_over_packages(version="3.18.5", allow_expired=True) == 0
    assert printed_urls(capsys) == [deb_url("3.18.5"), rpm_url("3.18.5")]


def test_list_pipeline(capsys, monkeypatch, downloads):
    # Pipelines are not releases, so the release data should not be needed
    def unexpected_get_json(url):
        raise AssertionError("Unexpected request for " + url)

    monkeypatch.setattr(cf_remote.packages, "get_json", unexpected_get_json)

    assert _iterate_over_packages(version=PIPELINE) == 0
    assert printed_urls(capsys) == [PIPELINE_DEB, PIPELINE_RPM]

    assert _iterate_over_packages(["hub"], PIPELINE) == 0
    assert printed_urls(capsys) == [PIPELINE_DEB]
    assert downloads == []


def test_unknown_pipeline():
    with pytest.raises(CFRExitError):
        _iterate_over_packages(version="jenkins-pr-pipeline-1")


@pytest.mark.parametrize(
    "version, url, checksum",
    [("3.24.1", deb_url("3.24.1"), "a" * 64), (PIPELINE, PIPELINE_DEB, "b" * 64)],
)
def test_download(tmp_path, downloads, version, url, checksum):
    output_dir = tmp_path / "output"
    result = _iterate_over_packages(
        ["hub"], version, download=True, output_dir=str(output_dir), insecure=True
    )
    assert result == 0
    assert downloads == [(url, checksum, True)]
    assert (output_dir / os.path.basename(url)).read_text() == url


def test_download_checksum_error(monkeypatch):
    def bad_download(url, checksum=None, insecure=False):
        raise CFRChecksumError("Mismatch")

    monkeypatch.setattr(cf_remote.commands, "download_package", bad_download)
    assert _iterate_over_packages(["hub"], "3.24.1", download=True) == 1
