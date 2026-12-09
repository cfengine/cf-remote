import os
import fcntl
import hashlib
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import json
import tempfile
from collections import OrderedDict
from cf_remote.utils import (
    is_different_checksum,
    read_json,
    write_json,
    mkdir,
)
from cf_remote import log
from cf_remote.paths import cf_remote_dir, cf_remote_packages_dir
from cf_remote.utils import CFRChecksumError

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

# Community and Enterprise each build their own masterfiles package. Both have
# the same filename and identical contents, but the checksums differ since the
# tarballs have different timestamps. Packages are cached by filename, so the
# package cached for one edition does not match the checksum expected by the
# other. These pairs (community, enterprise) are known to be interchangeable.
EQUIVALENT_CHECKSUMS = {
    "cfengine-masterfiles-3.27.3-1.pkg.tar.gz": {
        "ba3b060d8805c7be913dac7ec15b11817eb4ec585b8061a9f894fc8ef69be0be",
        "20e1cecfe1a7e879af0fa6153c51ef22e4752584b04514d0360778ee2a6904c8",
    },
    "cfengine-masterfiles-3.27.2-1.pkg.tar.gz": {
        "7c3a7b44440bf933b670943dbb6a24fa85255cb568d41dde416a2279830a1976",
        "0d1a309f4e03ed1b7daf3aed6524cb0762e236e61d481378988cc0dd53708c15",
    },
    "cfengine-masterfiles-3.27.1-1.pkg.tar.gz": {
        "de20eb8aefa077486c4bb0db5aaf32ac3477d2aa9a320c1f13245aaeb7ab942e",
        "7b86df2c24b0a06d1dfac0355cec59325d79ce5cee29b19bc59f064f70fd8ae9",
    },
    "cfengine-masterfiles-3.27.0-1.pkg.tar.gz": {
        "9c2fafebf8f0cb8ed70b4b3f3c445d0501de88abd7b7f0260083b4dd27724788",
        "5474c4a5730a4c8cc6ff52eac79c6d8dbc7ead23126c7a4e8b3406123e0326cf",
    },
    "cfengine-masterfiles-3.24.6-1.pkg.tar.gz": {
        "395f00d4a2214d61dc58adbe4661484647125a500ad4a870860c7b2b546f9450",
        "3d5b4dfd998e0b30267be5a82bafd56cfde2d50aa9eb8b99be5e633c713aca5e",
    },
    "cfengine-masterfiles-3.24.5-1.pkg.tar.gz": {
        "7ca0ba9261ae47498369bdf61f858ea558cb2d82158ff62d630df51f6e53907b",
        "93faaa4becc40a46deed0e41f5d21fa4d829111cce7d582dd990d29791c22c2f",
    },
    "cfengine-masterfiles-3.24.4-1.pkg.tar.gz": {
        "15dc1a0af3c0dfa46ccf1c68619f9c5db0ceda4d06db5be357ca275ad7acb7e0",
        "150cbaf68488b13731b0d9c98517ec30cc34e768e638dbb186721a27025d5d4d",
    },
    "cfengine-masterfiles-3.24.3-1.pkg.tar.gz": {
        "50cee08f6a57e42a07d2cdd591a00ce1edc9ec7461b6b688a46f572a9f7352f1",
        "e015f3f5c9fcc582d2d6c43873b034fec9ed3df675b198388e16346d3b482818",
    },
    "cfengine-masterfiles-3.24.2-1.pkg.tar.gz": {
        "531c14c127304df43c39d5fe1a819e3d30ceed3b9b8a4db6fa440c42d7a1253a",
        "8ced84602c14da5b6736b3b0bfda4be22f574c2702f9af5a788fae7245ff02e1",
    },
    "cfengine-masterfiles-3.24.1-1.pkg.tar.gz": {
        "9e770bf8d2e640aee76056e20233ccfabebb4d890bd819bbc8326345e0baed27",
        "6a8803889934d910d8326d03c76ef8daa2deb638cab199c472156cb1edcc380a",
    },
    "cfengine-masterfiles-3.24.0-1.pkg.tar.gz": {
        "6c6805c33c1be8e23146cb832f8a4dc5bfb13517b0cbc928ecdbbf5955f32fa7",
        "8a23bbd1d84b3bd03e133cfd050b81c9ebfcdb6d44ab2a79789af2bb2c70e772",
    },
}


def is_equivalent_checksum(filename: str, expected: str, content: bytes) -> bool:
    """Whether content is a known interchangeable build of the expected file"""

    equivalent = EQUIVALENT_CHECKSUMS.get(filename, set())
    digest = hashlib.sha256(content).hexdigest()
    return expected in equivalent and digest in equivalent


# Attempts and seconds to wait before retrying a transient error.
# The delay is doubled between each attempt.
ATTEMPTS = 3
DELAY = 2

# Seconds before cached JSON is considered stale and fetched again.
MAX_AGE = 3600


def is_transient_error(error: BaseException) -> bool:
    """Decide whether a failed request is worth retrying

    408 Request Timeout, 429 Too Many Requests and the 5xx server errors can
    all succeed if we simply ask again. Everything else is treated as
    permanent, retrying it would only delay the failure.
    """

    if not isinstance(error, urllib.error.HTTPError):
        return False
    return error.code in (408, 429) or error.code >= 500


def urlopen_retry(url: str, attempts: int = ATTEMPTS, delay: float = DELAY):
    """urlopen(), retrying requests which fail with a transient error"""

    assert attempts >= 1

    while True:
        try:
            return urllib.request.urlopen(url)
        except Exception as e:
            attempts -= 1
            if attempts < 1 or not is_transient_error(e):
                raise
            log.warning(
                "Failed to fetch '{}' ({}), retrying in {} seconds ({} attempts left)".format(
                    url, e, delay, attempts
                )
            )
            time.sleep(delay)
            delay *= 2


def json_cache_path(url: str) -> str:
    # The basename alone is not unique, enterprise and community both have a
    # releases.json, so name the file after the whole path of the URL.
    filename = urllib.parse.urlparse(url).path.strip("/").replace("/", "_")
    return os.path.join(cf_remote_dir("json", in_cache=True), filename)


def is_cache_recent(path: str, max_age: int) -> bool:
    """Whether the file was written less than max_age seconds ago"""

    try:
        return time.time() - os.path.getmtime(path) < max_age
    except OSError:
        return False


def get_json(url: str, max_age: int = MAX_AGE):
    """Get JSON from a URL, using a cached copy when possible

    A cached copy younger than max_age seconds is used without contacting the
    server at all. An older copy is only used if the server cannot be reached
    due to a transient error, since stale release data beats no release data.
    """

    path = json_cache_path(url)

    if is_cache_recent(path, max_age):
        cached = read_json(path)
        if cached is not None:
            log.debug("Using recently cached '{}'".format(path))
            return cached

    try:
        with urlopen_retry(url) as r:
            assert r.status >= 200 and r.status < 300
            data = json.loads(r.read().decode(), object_pairs_hook=OrderedDict)
    except Exception as e:
        cached = read_json(path)
        if cached is None or not is_transient_error(e):
            raise
        log.warning(
            "Failed to fetch '{}' ({}), falling back on '{}'".format(url, e, path)
        )
        return cached

    log.debug("Saving '{}' to '{}'".format(url, path))
    write_json(path, data)

    return data


def has_downloaded_package(path, filename, checksum, insecure):
    # Use "ab" to prevent truncation of the file in case it is already being
    # downloaded by a different thread.
    with open(path, "ab+") as f:
        # Get an exclusive lock. If the file size is != 0 then it's already
        # downloaded, otherwise we download.
        fcntl.flock(f.fileno(), fcntl.LOCK_SH)
        st = os.stat(path)
        if st.st_size != 0:
            print("Package '{}' already downloaded".format(path))

            f.seek(0)
            content = f.read()
            if checksum and is_different_checksum(checksum, content):
                if is_equivalent_checksum(filename, checksum, content):
                    log.debug(
                        "Downloaded file '{}' is a known equivalent of checksum '{}'".format(
                            filename, checksum
                        )
                    )
                    fcntl.flock(f.fileno(), fcntl.LOCK_UN)
                    return True
                log.warning(
                    "Downloaded file '{}' does not match expected checksum '{}'. ".format(
                        filename, checksum
                    )
                )
                if insecure:
                    log.warning("Continuing due to insecure flag")
                    fcntl.flock(f.fileno(), fcntl.LOCK_UN)
                    return True
            else:
                fcntl.flock(f.fileno(), fcntl.LOCK_UN)
                return True

        fcntl.flock(f.fileno(), fcntl.LOCK_UN)
    return False


def download_package(url, path=None, checksum=None, insecure=False):
    assert path is None or type(path) is str and len(path) > 0

    if checksum and not SHA256_RE.match(checksum):
        raise CFRChecksumError(
            "Invalid checksum or unsupported checksum algorithm: '%s'" % checksum
        )

    if not path:
        filename = os.path.basename(url)
        directory = cf_remote_packages_dir()
        mkdir(directory)
        path = os.path.join(directory, filename)

    assert type(path) is str and len(path) > 0
    filename = os.path.basename(path)
    assert type(filename) is str and len(filename) > 0

    if has_downloaded_package(path, filename, checksum, insecure):
        return path

    print("Downloading package: '{}'".format(path))
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))
    answer = urlopen_retry(url).read()
    os.write(fd, answer)
    os.close(fd)

    if checksum and is_different_checksum(checksum, answer):

        if not insecure:
            log.debug("Mismatching checksums. Removing '{}'".format(tmp))
            os.remove(tmp)
            raise CFRChecksumError(
                "Temp file '{}' does not match expected checksum '{}'.".format(
                    tmp, checksum
                )
            )
        else:
            log.warning(
                "Downloaded file '{}' does not match expected checksum '{}'. Continuing due to insecure flag".format(
                    filename, checksum
                )
            )
    else:
        log.debug("Matching checksums. Renaming '{}' to '{}'".format(tmp, path))

    with open(path, "a") as f:
        fd = f.fileno()

        fcntl.flock(fd, fcntl.LOCK_EX)
        os.rename(tmp, path)
        fcntl.flock(fd, fcntl.LOCK_UN)

    return path
