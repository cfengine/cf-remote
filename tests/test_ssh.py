import shlex

import pytest

from cf_remote import ssh
from cf_remote.aramid import ExecutionResult
from cf_remote.ssh import auto_connect, ssh_cmd
from cf_remote.utils import CFRUserError

# for debugging, uncomment the following two lines
# from cf_remote import log
# log.set_level("debug")


@auto_connect
def whoami(host, *, users=None, connection=None):
    ssh_cmd(connection, "whoami")


@auto_connect
def nope(host, *, users=None, connection=None):
    ssh_cmd(connection, "nope")


def test_ssh_localhost():
    whoami("localhost")


def test_failed_command():
    nope("localhost")


def test_switch_user_default():
    assert (
        ssh.SwitchUser().wrap("cf-agent -K") == "LC_ALL=C sudo -n bash -c 'cf-agent -K'"
    )


def test_switch_user_with_password():
    # With a password to send, sudo has to read it from standard input
    switch_user = ssh.SwitchUser(password="hunter2")
    assert (
        switch_user.wrap("cf-agent -K")
        == "LC_ALL=C sudo -S -p '' bash -c 'cf-agent -K'"
    )


def test_switch_user_command_overrides_default():
    switch_user = ssh.SwitchUser(command="doas -n /bin/sh -c")
    assert (
        switch_user.wrap("cf-agent -K") == "LC_ALL=C doas -n /bin/sh -c 'cf-agent -K'"
    )

    # ... also when a password is given, then it's up to the user to make the
    # command read it from standard input
    switch_user = ssh.SwitchUser(command="doas -n /bin/sh -c", password="hunter2")
    assert (
        switch_user.wrap("cf-agent -K") == "LC_ALL=C doas -n /bin/sh -c 'cf-agent -K'"
    )


def test_switch_user_settings_do_not_leak_between_connections():
    # Two hosts in the same run can be reached with different settings, and
    # one of these cannot change what another one already answers
    plain = ssh.SwitchUser()
    with_password = ssh.SwitchUser(password="hunter2")

    assert plain.password is None
    assert plain.command == "sudo -n bash -c"
    assert with_password.password == "hunter2"
    assert with_password.command == "sudo -S -p '' bash -c"


def test_switch_user_pins_the_locale():
    # The hint about a missing password is decided by what the command said, so
    # every way of switching user has to say it in the language matched for
    for switch_user in (
        ssh.SwitchUser(),
        ssh.SwitchUser(password="hunter2"),
        ssh.SwitchUser(command="doas /bin/sh -c"),
    ):
        assert switch_user.wrap("cf-agent -K").startswith(ssh.SWITCH_USER_LOCALE + " ")

    # ... and it has to be LC_ALL, since that is the one an LC_ALL already set
    # on the host cannot override
    assert ssh.SWITCH_USER_LOCALE == "LC_ALL=C"


def test_switch_user_survives_quotes_in_the_command():
    # A command carrying quotes of its own must not end the wrapping early.
    # Splitting it back the way a shell would proves it arrives in one piece.
    switch_user = ssh.SwitchUser()
    for cmd in ("echo it's fine", 'echo "double"', "echo 'mixed \"quotes\"'"):
        assert shlex.split(switch_user.wrap(cmd))[-1] == cmd


def _password_file(tmp_path, content, mode=0o600):
    path = tmp_path / "password"
    path.write_text(content)
    path.chmod(mode)
    return str(path)


def test_password_file_drops_the_trailing_newline(tmp_path):
    path = _password_file(tmp_path, "hunter2\n")
    assert ssh.read_switch_user_password(path) == "hunter2"


def test_password_file_keeps_the_rest_of_the_line(tmp_path):
    # A password may well end in a space, only the editor's newline goes
    path = _password_file(tmp_path, "hunter2 \r\nignored second line\n")
    assert ssh.read_switch_user_password(path) == "hunter2 "


def test_password_file_readable_by_others_is_refused(tmp_path):
    path = _password_file(tmp_path, "hunter2\n", mode=0o644)
    with pytest.raises(CFRUserError, match="readable by others"):
        ssh.read_switch_user_password(path)


def test_missing_password_file_is_refused(tmp_path):
    with pytest.raises(CFRUserError, match="does not exist"):
        ssh.read_switch_user_password(str(tmp_path / "nope"))


class FakeConnection:
    ssh_host = "somehost"
    needs_sudo = True
    switch_user_needs_password = False

    def __init__(self, retcode=0, switch_user=None):
        self.retcode = retcode
        self.commands = []
        self.switch_user = switch_user or ssh.SwitchUser()

    def run(self, command, hide=False, stdin_input=None):
        self.commands.append((command, stdin_input))
        return ExecutionResult(command, self.retcode, "", "")


def test_no_password_means_no_asking():
    connection = FakeConnection()
    assert connection.switch_user.needs_password_on(connection) is False
    assert connection.commands == []


def test_root_is_never_asked():
    # Nothing to switch to, so no round trip and nothing to send
    connection = FakeConnection(switch_user=ssh.SwitchUser(password="hunter2"))
    connection.needs_sudo = False

    assert connection.switch_user.needs_password_on(connection) is False
    assert connection.commands == []


def test_asking_never_attempts_authentication():
    # A failed attempt is what pam_faillock counts, so this must not make one
    switch_user = ssh.SwitchUser(password="hunter2")

    connection = FakeConnection(retcode=1, switch_user=switch_user)
    assert switch_user.needs_password_on(connection) is True
    assert connection.commands == [("sudo -n true", None)]

    connection = FakeConnection(retcode=0, switch_user=switch_user)
    assert switch_user.needs_password_on(connection) is False
    assert connection.commands == [("sudo -n true", None)]


def test_password_goes_on_standard_input():
    connection = FakeConnection(switch_user=ssh.SwitchUser(password="hunter2"))
    connection.switch_user_needs_password = True

    ssh.ssh_sudo(connection, "id -un")
    assert connection.commands == [
        ("LC_ALL=C sudo -S -p '' bash -c 'id -un'", "hunter2\n")
    ]


def test_password_is_withheld_where_it_isnt_needed():
    # Otherwise it ends up on the standard input of the command instead
    connection = FakeConnection(switch_user=ssh.SwitchUser(password="hunter2"))
    connection.switch_user_needs_password = False

    ssh.ssh_sudo(connection, "id -un")
    assert connection.commands == [("LC_ALL=C sudo -S -p '' bash -c 'id -un'", None)]


def test_own_switch_user_command_is_asked_with_empty_input():
    # Assuming it wants a password would hand the password to whatever runs
    # when it doesn't, so ask, with nothing it could mistake for one
    switch_user = ssh.SwitchUser(command="doas /bin/sh -c", password="hunter2")

    connection = FakeConnection(retcode=0, switch_user=switch_user)
    assert switch_user.needs_password_on(connection) is False
    assert connection.commands == [("LC_ALL=C doas /bin/sh -c true", "")]

    connection = FakeConnection(retcode=1, switch_user=switch_user)
    assert switch_user.needs_password_on(connection) is True


def _failure(stderr):
    return ExecutionResult("some command", 1, "", stderr)


def test_switch_user_hint_suggests_ask_pass():
    result = _failure("sudo: a terminal is required to read the password")
    hint = ssh._switch_user_hint(FakeConnection(), result)
    assert hint is not None
    assert "--ask-pass" in hint
    assert "somehost" in hint


def test_switch_user_hint_reports_rejected_password():
    connection = FakeConnection(switch_user=ssh.SwitchUser(password="hunter2"))
    result = _failure("Sorry, try again.\nsudo: 1 incorrect password attempt")
    hint = ssh._switch_user_hint(connection, result)
    assert hint is not None
    assert "rejected" in hint


def test_switch_user_hint_reports_password_that_was_never_sent():
    # Asking said no password was needed, but the command disagreed
    connection = FakeConnection(switch_user=ssh.SwitchUser(password="hunter2"))
    result = _failure("sudo: a password is required")
    hint = ssh._switch_user_hint(connection, result)
    assert hint is not None
    assert "none was sent" in hint


def test_switch_user_hint_ignores_unrelated_failures():
    result = _failure("dpkg: error processing archive")
    assert ssh._switch_user_hint(FakeConnection(), result) is None


def test_copying_uses_the_ssh_key(monkeypatch):
    hosts = []

    def put(put_hosts, src, dst=None, echo=True):
        hosts.extend(put_hosts)
        return {put_hosts[0]: [ExecutionResult("put", 0, "", "")]}

    monkeypatch.setattr(ssh.aramid, "put", put)
    connection = object.__new__(ssh.Connection)  # without connecting
    connection._ssh_control_master = None
    connection.ssh_host, connection.ssh_user, connection.ssh_port = "hub", "user", 22
    connection._connect_kwargs = {"key_filename": "/keys/hub"}

    assert connection.put("/tmp/masterfiles.tgz", hide=True) == 0
    assert hosts[0].extra_ssh_args == ["-i", "/keys/hub"]


def test_control_master_uses_the_ssh_key(monkeypatch):
    started = []

    class Master:
        def __init__(self, args, **kwargs):
            started.append(args)

        def poll(self):
            return 0  # exited, so commands run without it

    def execute(hosts, command, **kwargs):
        return {hosts[0]: [ExecutionResult(command, 0, "1000\n", "")]}

    monkeypatch.setattr(ssh, "_check_reachable", lambda host, port: None)
    monkeypatch.setattr(ssh.subprocess, "Popen", Master)
    monkeypatch.setattr(ssh.aramid, "execute", execute)

    ssh.Connection("hub", "user", connect_kwargs={"key_filename": "/keys/hub"})

    args = started[0]
    assert args[args.index("-i") + 1] == "/keys/hub"
    assert args[-1] == "user@hub"  # after it, -i would be the remote command


def test_windows_connects_without_a_control_master(monkeypatch):
    def no_popen(*args, **kwargs):
        raise AssertionError("started a Control Master")

    ssh_args = []

    def execute(hosts, command, **kwargs):
        ssh_args.extend(hosts[0].extra_ssh_args)
        return {hosts[0]: [ExecutionResult(command, 0, "1000\n", "")]}

    monkeypatch.setattr(ssh.sys, "platform", "win32")
    monkeypatch.setattr(ssh, "_check_reachable", lambda host, port: None)
    monkeypatch.setattr(ssh.subprocess, "Popen", no_popen)
    monkeypatch.setattr(ssh.aramid, "execute", execute)

    connection = ssh.Connection("hub", "user")

    assert connection.run("true").retcode == 0
    assert not any("ControlPath" in arg for arg in ssh_args)
