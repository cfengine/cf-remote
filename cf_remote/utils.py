import hashlib
import os
import shutil
import glob
import sys
import re
import json
import getpass
import tempfile
from collections import OrderedDict
from cf_remote import log
from datetime import datetime

try:
    import fcntl
except ImportError:  # Windows: no flock(), files are used unlocked there
    fcntl = None


class CFRExitError(Exception):
    """Generic exception to use for making the program exit with an error."""

    pass


class CFRUserError(Exception):
    """Exception for when the user did something wrong, such as specifying a file which does not exist."""

    pass


class CFRProgrammerError(Exception):
    """Exception to use for cases where we as developers made a mistake.
    Situations which should never happen - similar to assertions.
    """

    pass


class CFRChecksumError(Exception):
    pass


def is_in_past(date):
    now = datetime.now()
    date = datetime.strptime(date, "%Y-%m-%d")
    return now > date


def cache(func):
    """Memoization decorator similar to functools.cache (Python 3.9+)"""
    memo = {}

    def wrapper(*args, **kwargs):
        kwargs = OrderedDict(sorted(kwargs.items()))
        key = str({"args": args, "kwargs": kwargs})
        if key not in memo:
            memo[key] = func(*args, **kwargs)
        return memo[key]

    return wrapper


def canonify(string):
    legal = "abcdefghijklmnopqrstuvwxyz0123456789-_"
    string = string.strip()
    string = string.lower()
    string = string.replace(".", "_")
    string = string.replace(" ", "_")
    results = []
    for c in string:
        if c in legal:
            results.append(c)
    return "".join(results)


def exit_success():
    sys.exit(0)


def mkdir(path):
    if not os.path.exists(path):
        log.info("Creating directory: '{}'".format(path))
        os.makedirs(path)
    else:
        log.debug("Directory already exists: '{}'".format(path))


def ls(path):
    return os.listdir(path)


def read_file(path):
    try:
        with open(path, "r") as f:
            return f.read()
    except FileNotFoundError:
        return None


def save_file(path, data):
    try:
        directory = os.path.dirname(path) or "."
        mkdir(directory)
        fd, tmp_path = tempfile.mkstemp(dir=directory, prefix=".tmp-")
        try:
            with os.fdopen(fd, "w") as f:
                f.write(data)
            os.replace(tmp_path, path)
        except Exception:
            os.remove(tmp_path)
            raise
    except PermissionError:
        raise CFRExitError("No permission to write to '{}'.".format(path))


def pretty(data):
    return json.dumps(data, indent=2)


def is_package_url(string):
    return bool(re.match(r"https?://.+/.+\.(rpm|deb|msi|tar\.gz|tgz)", string))


def get_package_name(url):
    assert is_package_url(url)
    return url.rsplit("/", 1)[-1]


def parse_json(text):
    return json.loads(text, object_pairs_hook=OrderedDict)


def read_json(path):
    try:
        with open(path, "r") as f:
            return parse_json(f.read())
    except FileNotFoundError:
        return None


def write_json(path, data):
    data = pretty(data)
    return save_file(path, data)


def os_release(inp):
    if not inp:
        log.debug("Cannot parse os-release file (empty)")
        return None
    d = OrderedDict()
    for line in inp.splitlines():
        line = line.strip()
        if "=" not in line:
            continue
        key, sep, value = line.partition("=")
        assert "=" not in key
        if len(value) > 1 and value[0] == value[-1] and value[0] in ["'", '"']:
            value = value[1:-1]
        d[key] = value
    return d


def parse_version(string):
    if not string:
        return None
    # 'CFEngine Core 3.12.1 \n CFEngine Enterprise 3.12.1'
    #                ^ split and use this part for version number
    words = string.split()
    if len(words) < 3:
        return None
    version_number = words[2]
    edition = words[1]
    if edition == "Core":
        edition = "Community"
    if "Enterprise" in string:
        edition = "Enterprise"
    return "{} ({})".format(version_number, edition)


def parse_systeminfo(data):
    # TODO: This is not great, it misses a lot of the nested data
    lines = [s.strip() for s in data.split("\n") if s.strip()]
    data = OrderedDict()
    for line in lines:
        sections = line.split(":")
        key = sections[0].strip()
        value = ":".join(sections[1:]).strip()
        data[key] = value
    return data


def column_print(data):
    width = 0
    for key in data:
        if len(key) > width:
            width = len(key)

    for key, value in data.items():
        fill = " " * (width - len(key))
        print("{}{} : {}".format(key, fill, value))


def is_file_string(string):
    return string and string.startswith(("./", "~/", "/", "../"))


def expand_list_from_file(string):
    assert is_file_string(string)

    location = os.path.expanduser(string)
    if not os.path.exists(location):
        raise CFRExitError("Hosts file '{}' does not exist".format(location))
    if not os.path.isfile(location):
        raise CFRExitError("'{}' is not a file".format(location))
    if not os.access(location, os.R_OK):
        raise CFRExitError("Cannot read '{}' - Permission denied".format(location))

    with open(location, "r") as f:
        hosts = [line.strip() for line in f if line.strip()]

    return hosts


def strip_user(host):
    """Strips the 'user@' info from a host spec"""
    idx = host.find("@")
    if idx != -1:
        return host[(idx + 1) :]
    return host


def lock_file(fd, exclusive=False):
    if fcntl:
        fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)


def unlock_file(fd):
    if fcntl:
        fcntl.flock(fd, fcntl.LOCK_UN)


def whoami():
    return getpass.getuser()


def print_progress_dot(*args):
    print(".", end="")
    sys.stdout.flush()  # STDOUT is line-buffered


# atomic copy, see lock-free whack-a-mole algorithm
# https://www.cl.cam.ac.uk/techreports/UCAM-CL-TR-697.pdf#page=66
def copy_file(input_path, output_path):
    assert not input_path.endswith("/")

    output_filename = os.path.basename(output_path)
    if not output_filename:
        output_filename = os.path.basename(input_path)

    output_dirname = os.path.dirname(output_path)
    tmp_fd, tmp_path = tempfile.mkstemp(
        ".tmp", "{}-".format(output_filename), output_dirname
    )

    # copy input content to tmp

    with open(input_path, "r") as input_file:
        input_fd = input_file.fileno()

        lock_file(input_fd)
        shutil.copy(input_path, tmp_path)
        unlock_file(input_fd)

    # rename tmp to tmp.mole

    my_mole = "{}.mole".format(tmp_path)
    os.rename(tmp_path, my_mole)
    os.close(tmp_fd)

    glob_pattern = "{}-*.tmp.mole".format(output_filename)
    moles = glob.glob(os.path.join(output_dirname, glob_pattern))
    for mole in moles:
        mole = os.path.join(output_dirname, mole)
        if mole == my_mole:
            continue

        mole_to_whack, my_mole = sorted((mole, my_mole))
        try:
            os.remove(mole_to_whack)
        except OSError:
            pass
    try:
        with open(output_path, "a") as output_file:
            output_fd = output_file.fileno()

            lock_file(output_fd, exclusive=True)
            os.rename(my_mole, output_path)
            unlock_file(output_fd)
    except OSError:
        pass


def is_different_checksum(checksum, content):
    assert type(content) is bytes

    digest = hashlib.sha256(content).digest().hex()
    return checksum != digest


def error_and_none(msg):
    log.error(msg)
    return None


def parse_envfile(text):

    if not text:
        return error_and_none("Missing env file")

    data = OrderedDict()
    lines = text.splitlines()
    for line in lines:
        if line.strip() == "":
            return error_and_none(
                "Invalid env file format: Empty or whitespace only line"
            )

        if "=" not in line:
            return error_and_none("Invalid env file format: '=' missing")

        key, _, val = line.partition("=")

        if not key:
            return error_and_none("Invalid env file format: Key missing")

        if not re.fullmatch(r"[A-Z][A-Z0-9]*(\_[A-Z0-9]+)*", key):
            return error_and_none("Invalid env file format: Invalid key")

        if not (val.startswith('"') and val.endswith('"')):
            return error_and_none(
                "Invalid env file format: value must start and end with double quotes"
            )

        val = val[1:-1]  # Remove double quotes on each side

        if has_unescaped_character(val, '"'):
            return error_and_none("Invalid env file format: quotes not escaped")

        data[key] = val.encode("utf-8").decode("unicode_escape")

    return data


def has_unescaped_character(string, char):
    previous = None
    for current in string:
        if current == char and previous != "\\":
            return True
        previous = current
    return False


def copytree_merge(src, dst, ignore=None):
    """Backwards-compatible replacement for shutil.copytree(src, dst, dirs_exist_ok=True)"""
    os.makedirs(dst, exist_ok=True)
    names = os.listdir(src)
    ignored_names = ignore(src, names) if ignore else set()
    for name in names:
        if name in ignored_names:
            continue
        src_path = os.path.join(src, name)
        dst_path = os.path.join(dst, name)
        if os.path.isdir(src_path):
            copytree_merge(src_path, dst_path, ignore=ignore)
        else:
            shutil.copy2(src_path, dst_path)


def migrate_config_paths():
    old_dir = os.path.expanduser("~/.cfengine/cf-remote/")
    conf_dir = os.path.expanduser("~/.config/cfengine/cf-remote/")
    cache_dir = os.path.expanduser("~/.cache/cfengine/cf-remote/")
    if not os.path.exists(os.path.dirname(old_dir)):
        return  # nothing to migrate
    copytree_merge(
        old_dir,
        conf_dir,
        ignore=shutil.ignore_patterns("json", "packages"),
    )
    print("MIGRATION: config files have been moved to '%s'" % conf_dir)

    for sub in ("json", "packages"):
        src = os.path.join(old_dir, sub)
        if os.path.isdir(src):
            copytree_merge(src, os.path.join(cache_dir, sub))
    print("MIGRATION: cache files have been moved to '%s'" % cache_dir)

    shutil.rmtree(old_dir)
    print("REMOVED: %s" % old_dir)
    print("CREATED: %s and  %s " % (cache_dir, conf_dir))
