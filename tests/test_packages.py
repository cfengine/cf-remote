import urllib.error

import cf_remote.packages
from cf_remote.packages import (
    BUILDCACHE_URLS,
    BuildcacheRelease,
    Release,
    is_pipeline_name,
)
from cf_remote.utils import read_json


def test_release():
    json_data = read_json("tests/master-releases.json")
    data = {
        "URL": "test-release-url",
        "version": "master",
        "lts_branch": "test-lts-branch",
        "data": json_data,
    }
    release = Release(data)
    release.init_download()
    found = release.find(["arm64", "ubuntu20"])
    assert (
        found[0].filename
        == "cfengine-nova-hub_3.21.0a.138df3742~21749.debian11_arm64.deb"
    )
    assert "hub" in found[0].tags

    found = release.find(["aarch64", "ubuntu22"])
    assert (
        found[0].filename
        == "cfengine-nova-hub_3.21.0a.138df3742~21749.ubuntu22_arm64.deb"
    )
    assert "hub" in found[0].tags
    assert (
        found[1].filename == "cfengine-nova_3.21.0a.138df3742~21749.ubuntu22_arm64.deb"
    )
    assert "hub" not in found[1].tags

    found = release.find(["arm64", "debian11"])
    assert (
        found[0].filename
        == "cfengine-nova-hub_3.21.0a.138df3742~21749.debian11_arm64.deb"
    )
    assert "hub" in found[0].tags
    assert (
        found[1].filename == "cfengine-nova_3.21.0a.138df3742~21749.debian11_arm64.deb"
    )
    assert "hub" not in found[1].tags


def test_is_pipeline_name():
    assert is_pipeline_name("jenkins-pr-pipeline-15269")
    assert is_pipeline_name("jenkins-master-nightly-pipeline-541")
    assert is_pipeline_name("jenkins-community-nightly-3.24.x-474")
    assert is_pipeline_name("jenkins-3.27.x-nightly-pipeline-205")
    assert not is_pipeline_name("3.27.0")
    assert not is_pipeline_name("master")
    assert not is_pipeline_name("jenkins-pr-pipeline")
    assert not is_pipeline_name("jenkins-pr-pipeline-1/../x")
    assert not is_pipeline_name(None)
    assert not is_pipeline_name(True)


def test_buildcache_release(monkeypatch):
    base = BUILDCACHE_URLS[0] + "jenkins-pr-pipeline-15269/"
    pages = {
        base: '<a href="/packages/">Parent</a>'
        '<a href="PACKAGES_HUB_x86_64_linux_ubuntu_24/">x</a>'
        '<a href="PACKAGES_arm_64_linux_redhat_9/">x</a>'
        '<a href="PACKAGES_x86_64_mingw/">x</a>'
        '<a href="tarballs/">x</a>'
        '<a href="vagrant/">x</a>',
        base
        + "PACKAGES_HUB_x86_64_linux_ubuntu_24/sha256sums.txt": "a" * 64
        + "  cfengine-nova-hub_3.30.0a.beedb376f~15269.ubuntu24_amd64.deb\n"
        + "b" * 64
        + "  cfengine-nova-hub-3.30.0a.beedb376f~15269.amd64.pkg.tar.gz\n",
        # No sha256sums.txt here, falls back to the directory listing
        base + "PACKAGES_arm_64_linux_redhat_9/": '<a href="?C=N;O=D">Name</a>'
        '<a href="cfengine-nova-3.30.0a.beedb376f-15269.el9.aarch64.rpm">x</a>'
        '<a href="core-commitID">x</a>',
        base
        + "PACKAGES_x86_64_mingw/sha256sums.txt": "c" * 64
        + "  cfengine-nova-3.30.0a-15269-x86_64.msi\n",
        base
        + "tarballs/sha256sums.txt": "d" * 64
        + "  cfengine-masterfiles-3.30.0a.32d213c0a-1.pkg.tar.gz\n",
    }

    def fake_fetch(url):
        if url not in pages:
            raise urllib.error.HTTPError(url, 404, "Not Found", None, None)
        return pages[url]

    monkeypatch.setattr(cf_remote.packages, "_fetch_text", fake_fetch)

    release = BuildcacheRelease("jenkins-pr-pipeline-15269")
    assert release.exists()
    assert release.url == base
    assert len(release.artifacts) == 5

    found = release.find(["hub", "64", "x86_64", "ubuntu24"], ".deb")
    assert len(found) == 1
    assert found[0].filename == (
        "cfengine-nova-hub_3.30.0a.beedb376f~15269.ubuntu24_amd64.deb"
    )
    assert found[0].checksum == "a" * 64
    assert found[0].url == (
        base + "PACKAGES_HUB_x86_64_linux_ubuntu_24/"
        "cfengine-nova-hub_3.30.0a.beedb376f~15269.ubuntu24_amd64.deb"
    )

    found = release.find(["agent", "64", "arm64", "el9"], ".rpm")
    assert [a.filename for a in found] == [
        "cfengine-nova-3.30.0a.beedb376f-15269.el9.aarch64.rpm"
    ]
    assert found[0].checksum is None

    found = release.find(["windows"], ".msi")
    assert [a.filename for a in found] == ["cfengine-nova-3.30.0a-15269-x86_64.msi"]

    found = release.find(["masterfiles"])
    assert [a.filename for a in found] == [
        "cfengine-masterfiles-3.30.0a.32d213c0a-1.pkg.tar.gz"
    ]

    missing = BuildcacheRelease("jenkins-pr-pipeline-1")
    assert not missing.exists()
    assert missing.find(["hub"]) == []
