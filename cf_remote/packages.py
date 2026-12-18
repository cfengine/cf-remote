import re
import urllib.error
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from os.path import basename, splitext, expanduser, abspath
from typing import Union

from cf_remote.web import get_json, urlopen_retry
from cf_remote.utils import CFRExitError, is_in_past, canonify
from cf_remote import log


class Artifact:
    def __init__(self, data, filename=None):
        if filename and not data:
            data = {}
            data["URL"] = abspath(expanduser(filename))
            data["Title"] = ""
            data["Arch"] = None
            if "sparc" in filename.lower():
                data["Arch"] = "spar"
        self.data = data
        self.url = data["URL"]
        self.title = data["Title"]
        self.arch = canonify(data["Arch"]) if data["Arch"] else None

        self.filename = basename(self.url)
        self.extension = splitext(self.filename)[1]

        self.tags = ["any"]
        self.create_tags()

        self.checksum = data.get("SHA256")

    def create_tags(self):
        if self.arch:
            self.add_tag(self.arch)
        self.add_tag(self.extension[1:])

        look_for_tags = [
            "Windows",
            "CentOS",
            "Red Hat",
            "Debian",
            "Ubuntu",
            "SLES",
            "Solaris",
            "AIX",
            "HPUX",
            "HP-UX",
            "nova",
            "community",
            "masterfiles",
            "OSX",
            "OS X",
            "OS-X",
        ]
        for tag in look_for_tags:
            tag = tag.lower()
            filename = self.filename
            if tag in filename:
                self.add_tag(tag)
        if "hp-ux" in self.tags:
            self.add_tag("hpux")
            self.tags.remove("hp-ux")
        if "os-x" in self.tags:
            self.add_tag("osx")
            self.tags.remove("os-x")
        if "os_x" in self.tags:
            self.add_tag("osx")
            self.tags.remove("os_x")
        if "x86" in self.tags:
            self.add_tag("32")
        if "x86_64" in self.tags:
            self.add_tag("64")
        if "i686" in self.tags:
            self.add_tag("32")

        self.add_tags_from_filename(self.filename)

    def add_tag(self, string):
        assert type(string) is str

        canonified = canonify(string)
        if canonified not in self.tags:
            self.tags.append(canonified)

    def add_tags_from_filename(self, filename):
        parts = re.split(r"[-_.]", filename)
        # parts = self.filename.split("-_.")
        for part in parts:
            part = part.strip()
            if part == "x86":
                continue
            if (
                part == "amd64"
                or part == "x86_64"
                or part == "arm64"
                or part == "aarch64"
            ):
                self.add_tag("64")
            try:
                _ = int(part)
            except ValueError:
                self.add_tag(part)
        if "hub" in self.tags:
            self.add_tag("policy_server")
        else:
            self.add_tag("client")
            self.add_tag("agent")

        # suse15 is equivalent to opensuse-leap and opensuse-leap15
        if "suse15" in self.tags:
            self.add_tag("opensuse-leap15")
            self.add_tag("opensuse-leap")

        # We don't build for Fedora, so we need to map the distro to the correct packages
        if "el9" in self.tags:
            self.add_tag("fedora40")
            log.debug("Mapping fedora40 host tag to el9 package tag")

        parts = filename.split(".")
        if "x86_64" in parts:
            self.add_tag("x86_64")
            self.add_tag("64")
        if "amd64" in parts:
            self.add_tag("amd64")
            self.add_tag("64")
        if "arm64" in parts:
            self.add_tag("aarch64")
        if "aarch64" in parts:
            self.add_tag("arm64")
            self.add_tag("64")
        log.debug(
            "After looking at filename {}, tags for this package are {}".format(
                filename, self.tags
            )
        )

    def __str__(self):
        return self.filename + " ({})".format(" ".join(self.tags))

    def __repr__(self):
        return str(self)


def filter_artifacts(artifacts, tags, extension):
    if extension:
        artifacts = [a for a in artifacts if a.extension == extension]
    log.debug("Looking for host tags: {}".format(tags))
    log.debug("In artifacts: {}".format(artifacts))
    for tag in tags or []:
        tag = canonify(tag)
        new_artifacts = [a for a in artifacts if tag in a.tags]
        # Have to force evaluation using list comprehension,
        # since we are overwriting artifacts
        if len(new_artifacts) > 0:
            artifacts = new_artifacts
        log.debug(
            "Artifacts filtered on canonified tag {} are {}".format(tag, new_artifacts)
        )

    log.debug("Found artifacts: {}".format(artifacts))
    return artifacts


class Release:
    def __init__(self, data):
        self.data = data
        self.version = data["version"]
        self.url = data["URL"]
        self.lts = data["lts_branch"] if "lts_branch" in data else None
        self.extended_data = data["data"] if "data" in data else None
        self.artifacts = []
        self.default = False

    def init_download(self):
        if self.extended_data is None:
            self.extended_data = get_json(self.url)
        artifacts = self.extended_data["artifacts"]
        self.artifacts = []
        for header in artifacts:
            for blob in artifacts[header]:
                artifact = Artifact(blob)
                artifact.add_tag(header)
                self.artifacts.append(artifact)

    def find(self, tags, extension=None):
        if self.extended_data is None:
            self.init_download()
        return filter_artifacts(self.artifacts, tags, extension)

    def __str__(self):
        string = self.version
        if self.lts:
            string += " LTS"
        # string = "{}: {}".format(version, self.url)
        if self.default:
            string += " (default)"
        return string


class Releases:
    def __init__(self, edition: Union[str, None] = "enterprise"):
        if edition is None:
            edition = "enterprise"
        assert edition in ["community", "enterprise"]
        self.url = "https://cfengine.com/release-data/{}/releases.json".format(edition)
        self.data = get_json(self.url)
        self.supported_branches = []
        self.expired_branches = []
        for branch in self.data["lts_branches"]:
            expires = branch["supported_until"]
            expires += "-25"
            # Branch expires 25th day of month
            # This is exact enough and avoids problems with leap years
            if not is_in_past(expires):
                self.supported_branches.append(branch["branch_name"])
            else:
                log.info(
                    "LTS branch {} expired on {}".format(branch["branch_name"], expires)
                )
                self.expired_branches.append(branch["branch_name"])

        self.releases = []
        self.expired_releases = []
        for release in self.data["releases"]:
            rel = Release(release)
            if "status" in release and release["status"] == "unsupported":
                continue
            if (
                (release["version"] != "master")
                and ("lts_branch" not in release)
                and ("latest_stable" not in release)
            ):
                continue
            if (
                "lts_branch" in release
                and release["lts_branch"] in self.expired_branches
            ):
                self.expired_releases.append(rel)
                continue
            if (
                "lts_branch" in release
                and release["lts_branch"] not in self.supported_branches
            ):
                continue
            if "latestLTS" in release and release["latestLTS"] is True:
                self.default = rel
                rel.default = True
            self.releases.append(rel)

    def pick_version(self, version):
        for release in self.data["releases"]:
            if "version" in release and version == release["version"]:
                return Release(release)
            if "lts_branch" in release and version == release["lts_branch"]:
                return Release(release)
        return None

    def show_expired(self):
        return ", ".join(str(x.version) for x in self.expired_releases)

    def __str__(self):
        return ", ".join(str(x.version) for x in self.releases)


BUILDCACHE_URLS = [
    "https://buildcache.cfengine.com/packages/build-in-container/",
    "https://buildcache.cfengine.com/packages/testing-pr/",
]

# Jenkins pipeline names look like jenkins-pr-pipeline-15269,
# jenkins-master-nightly-pipeline-541 or jenkins-community-nightly-3.24.x-474
PIPELINE_RE = re.compile(r"^jenkins-[A-Za-z0-9._-]+-[0-9]+$")

# Just the build number of a pipeline, e.g. 15269
BUILD_NUMBER_RE = re.compile(r"^[0-9]+$")

# Subdirectories of a pipeline, e.g. PACKAGES_HUB_x86_64_linux_debian_12
PACKAGES_DIR_RE = re.compile(
    r"^PACKAGES_(?P<hub>HUB_)?(?P<arch>x86_64|arm_64|[A-Za-z0-9]+)_(?P<platform>.+)$"
)

HREF_RE = re.compile(r'href="([^"?/][^"]*)"')

# Files in a pipeline which are packages (skips core-commitID, sha256sums.txt)
PACKAGE_FILE_RE = re.compile(r"\.(deb|rpm|msi|gz|pkg|bff|depot|p5p|dmg|zip)$")


def is_pipeline_name(version) -> bool:
    return type(version) is str and PIPELINE_RE.match(version) is not None


def is_build_number(version) -> bool:
    return type(version) is str and BUILD_NUMBER_RE.match(version) is not None


def is_buildcache_version(version) -> bool:
    """Whether version refers to a pipeline on buildcache, and not a release"""
    return is_pipeline_name(version) or is_build_number(version)


def _fetch_text(url):
    with urlopen_retry(url) as r:
        return r.read().decode("utf-8")


def _list_directory(url):
    """Return (subdirectories, files) of an Apache-style directory index"""
    hrefs = [urllib.parse.unquote(h) for h in HREF_RE.findall(_fetch_text(url))]
    dirs = [h.rstrip("/") for h in hrefs if h.endswith("/")]
    files = [h for h in hrefs if not h.endswith("/")]
    return dirs, files


def _list_package_directories(url):
    """Return the subdirectories of a pipeline which can have packages in them"""
    directories, _ = _list_directory(url)
    return sorted(d for d in directories if d != "vagrant")


def _tags_from_directory(directory):
    """Tags implied by the buildcache directory a package was found in"""
    if directory == "tarballs":
        return ["tarballs"]
    match = PACKAGES_DIR_RE.match(directory)
    if not match:
        return [directory]
    tags = []
    if match.group("hub"):
        tags.append("hub")
    arch = match.group("arch")
    if arch == "x86_64":
        tags += ["x86_64", "amd64", "64"]
    elif arch == "arm_64":
        tags += ["arm64", "aarch64", "64"]
    else:
        tags.append(arch)
    platform = match.group("platform")
    if platform == "mingw":
        tags.append("windows")
        return tags
    parts = platform.split("_")  # e.g. linux_debian_12
    if len(parts) == 3 and parts[0] == "linux":
        distro, major = parts[1], parts[2]
        tags += [distro + major, distro]
        if distro == "redhat":
            tags += ["el" + major, "rhel" + major, "rhel"]
    else:
        tags += parts
    return tags


class BuildcacheRelease:
    """Packages built by a Jenkins pipeline, found on buildcache.cfengine.com

    Has the same interface as Release, so it can be used in its place.

    The pipeline is either a full name (jenkins-pr-pipeline-15269) or only the
    build number (15269), which is replaced by the full name once it is found.
    """

    def __init__(self, pipeline, url=None):
        assert is_buildcache_version(pipeline)
        self.version = pipeline
        self.url = url
        self.lts = None
        self.default = False
        self.artifacts = []
        self.extended_data = None

    def _find_name(self):
        """Search all of BUILDCACHE_URLS for a pipeline with our build number

        Different jobs can have the same build number, so this raises an error
        if it is ambiguous. The same pipeline being in more than one place is
        fine, _find_url() decides which one to use.
        """
        names = set()
        for base in BUILDCACHE_URLS:
            directories, _ = _list_directory(base)
            for name in directories:
                if is_pipeline_name(name) and name.endswith("-" + self.version):
                    names.add(name)
        if len(names) > 1:
            raise CFRExitError(
                "Build number {} matches multiple Jenkins pipelines, specify one of: {}".format(
                    self.version, ", ".join(sorted(names))
                )
            )
        return names.pop() if names else None

    def _find_url(self):
        if is_build_number(self.version):
            name = self._find_name()
            if name is None:
                return None
            self.version = name

        # Old pipelines have their packages removed, but not necessarily from
        # all locations at once. Only use an empty one if there is nothing else.
        empty_url = None
        for base in BUILDCACHE_URLS:
            url = base + self.version + "/"
            try:
                directories = _list_package_directories(url)
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    log.debug(
                        "Pipeline '{}' not found in '{}'".format(self.version, base)
                    )
                    continue
                raise
            if directories:
                return url
            log.debug("Pipeline '{}' is empty in '{}'".format(self.version, base))
            if empty_url is None:
                empty_url = url
        return empty_url

    def _artifacts_in(self, directory):
        if self.url is None:
            self.url = self._find_url()
        if self.url is None:
            return []
        # Python < 3.7 escapes "~" incorrectly according to RFC 2396 so allow for that
        url = self.url + urllib.parse.quote(directory, safe="/~") + "/"
        checksums = {}
        try:
            for line in _fetch_text(url + "sha256sums.txt").splitlines():
                parts = line.split()
                if len(parts) == 2:
                    checksums[parts[1].lstrip("*")] = parts[0]
            filenames = list(checksums)
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise
            log.debug("No sha256sums.txt in '{}', listing directory".format(url))
            _, filenames = _list_directory(url)

        artifacts = []
        for filename in sorted(filenames):
            if not PACKAGE_FILE_RE.search(filename):
                continue
            data = {
                # Python < 3.7 escapes "~" incorrectly according to RFC 2396 so allow for that
                "URL": url + urllib.parse.quote(filename, safe="/~"),
                "Title": directory,
                "Arch": None,
                "SHA256": checksums.get(filename),
            }
            artifact = Artifact(data)
            for tag in _tags_from_directory(directory):
                artifact.add_tag(tag)
            artifacts.append(artifact)
        return artifacts

    def init_download(self):
        if self.url is None:
            self.url = self._find_url()
        if self.url is None:
            self.extended_data = {}
            self.artifacts = []
            return
        directories = _list_package_directories(self.url)
        with ThreadPoolExecutor(max_workers=8) as executor:
            results = executor.map(self._artifacts_in, directories)
        self.artifacts = [a for artifacts in results for a in artifacts]
        self.extended_data = {"directories": directories}

    def exists(self):
        if self.extended_data is None:
            self.init_download()
        return self.url is not None

    def find(self, tags, extension=None):
        if self.extended_data is None:
            self.init_download()
        return filter_artifacts(self.artifacts, tags, extension)

    def __str__(self):
        return "{} ({})".format(self.version, self.url)
