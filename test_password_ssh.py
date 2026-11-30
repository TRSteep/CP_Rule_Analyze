"""Password SSH/API regression tests. All accounts, servers and data are synthetic."""
import argparse
import contextlib
import io
import json
import logging
import sys
import re
import shlex
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

import collect_checkpoint as c
import ssh_password as a
import test_checkpoint as old
import paramiko

SSH_PASSWORD = 'SSH test-only p@ss'
API_PASSWORD = 'API test-only $() ; \\ ! " % пароль'


def settings():
    return {'ssh': {'host': '127.0.0.1', 'port': 22, 'username': 'limited-ssh', 'host_key_sha256': ''},
            'api': {'username': 'separate-api-reader', 'password': API_PASSWORD,
                    'management': '127.0.0.1', 'port': 443, 'domain': 'Domain One'},
            'shell': {'mode': 'auto', 'expert_password': '', 'mgmt_cli': '/bin/mgmt_cli'},
            'export': {'packages': [], 'layers': [], 'hits_from': '2026-01-01',
                       'hits_to': '2026-11-27T12:00', 'hits_target': '', 'all_objects': True,
                       'object_types': ['hosts'], 'page_size': 5, 'timeout': 5,
                       'retries': 0, 'output': 'snapshots'}}


class Terminal:
    """Minimal simulated SMS shell; never executes OS commands."""
    def __init__(self, clish=False, deny_expert=False, fail_login=False, fail_echo=False):
        self.buffer = b'limited@sms> ' if clish else b'limited@sms:~$ '
        self.closed = False
        self.commands, self.secrets = [], []
        self.waiting = None
        self.clish, self.deny_expert = clish, deny_expert
        self.fail_login, self.fail_echo = fail_login, fail_echo
        self.logged_in = self.logged_out = self.removed = self.echo_off = False
        self.api_requests = []

    def settimeout(self, value):
        pass

    def recv_ready(self):
        return bool(self.buffer)

    def recv(self, size):
        value, self.buffer = self.buffer[:min(size, 137)], self.buffer[min(size, 137):]
        return value

    def exit_status_ready(self):
        return self.closed

    def sendall(self, value):
        line = value.decode('utf-8').rstrip('\n')
        if self.waiting:
            self.secrets.append(line)
            token = self.waiting
            self.waiting = None
            if token == 'expert':
                self.buffer += b'[Expert@sms]# '
                return
            self.logged_in = line == API_PASSWORD and not self.fail_login
            data = {'sid': 'synthetic-SID', 'uid': old.uid(900), 'url': 'https://127.0.0.1/web_api'} if self.logged_in else {
                'code': 'generic_err_login_failed', 'message': 'Rejected password: ' + line}
            self.reply(token, json.dumps(data).encode(), 0 if self.logged_in else 1)
            return
        self.commands.append(line)
        if line == 'expert':
            if self.deny_expert:
                self.buffer += b'Expert permission denied\r\nlimited@sms> '
            else:
                self.waiting = 'expert'
                self.buffer += b'Enter expert password: '
            return
        token = re.search(r'CP_BEGIN_([a-f0-9]{32})', line).group(1)
        self.buffer += ('\r\nCP_BEGIN_' + token + '\r\n').encode()
        if 'CP_INPUT_' in line:
            self.assert_echo()
            self.waiting = token
            self.buffer += ('\r\nCP_INPUT_' + token + '\r\n').encode()
            self.api_login_command = line
            return
        if 'stty -echo' in line:
            self.echo_off = not self.fail_echo
            self.reply(token, b'', 0 if self.echo_off else 1)
            return
        if 'rm -f --' in line:
            self.removed = True
            self.reply(token, b'', 0)
            return
        if ' logout ' in line:
            self.logged_out = True
            self.reply(token, b'{"message":"OK"}', 0)
            return
        if 'mkdir -m 700' in line:
            self.reply(token, b'', 0)
            return
        words = shlex.split(line)
        index = words.index('show')
        command = words[index + 1]
        self.api_requests.append(command)
        if command == 'session':
            self.reply(token, json.dumps({'uid': old.uid(900), 'type': 'session',
                'domain': {'name': 'Domain One'}, 'user-name': 'separate-api-reader'}).encode(), 0)
            return
        if command == 'package':
            data = {'uid': old.uid(90), 'name': 'Office',
                    'access-layers': [{'uid': old.uid(99), 'name': 'Network'}]}
        else:
            if command == 'object':
                requested = words[words.index('uid') + 1]
                self.reply(token, json.dumps({'object': next(x for x in old.fixture_objects() if x['uid'] == requested)}).encode(), 0)
                return
            offset = int(words[words.index('offset') + 1])
            limit = int(words[words.index('limit') + 1])
            key, items = 'objects', old.fixture_objects()
            if command == 'packages':
                key, items = 'packages', [{'uid': old.uid(90), 'name': 'Office'}]
            elif command == 'access-rulebase':
                key, items = 'rulebase', [old.fixture_rule(1), old.fixture_rule(2)]
            chosen = items[offset:offset + limit]
            data = {'from': offset + 1, 'to': offset + len(chosen), 'total': len(items), key: chosen}
            if command == 'access-rulebase':
                data['objects-dictionary'] = old.fixture_objects()
            if command == 'object':
                requested = words[words.index('uid') + 1]
                data = {'object': next(x for x in old.fixture_objects() if x['uid'] == requested)}
        self.reply(token, json.dumps(data).encode(), 0)

    def assert_echo(self):
        if not self.echo_off:
            raise AssertionError('A secret was requested before echo was disabled')

    def reply(self, token, output, code):
        self.buffer += output + ('\r\nCP_END_' + token + ':' + str(code) + '\r\n[Expert@sms]# ').encode()

    def close(self):
        self.closed = True


class ShellTests(unittest.TestCase):
    def test_two_accounts_single_channel_and_no_secrets_in_commands(self):
        channel = Terminal()
        shell = a.Shell(channel, 1)
        shell.prepare()
        with tempfile.TemporaryDirectory() as temp:
            conn = a.PasswordSSH(settings(), temp, 1)
            conn.shell = shell
            conn.login(API_PASSWORD)
            self.assertEqual(conn.call('show-hosts', limit=5, offset=0)['total'], 12)
            conn.close()
        self.assertTrue(channel.logged_out)
        self.assertTrue(channel.removed)
        self.assertEqual(channel.secrets, [API_PASSWORD])
        self.assertIn('separate-api-reader', channel.api_login_command)
        self.assertNotIn('limited-ssh', channel.api_login_command)
        for command in channel.commands:
            self.assertNotIn(API_PASSWORD, command)
            self.assertNotIn(SSH_PASSWORD, command)
            self.assertNotIn('-r true', command)
            self.assertNotIn('sudo ', command)
            self.assertNotIn('su -', command)

    def test_expert_is_optional_and_denied_access_is_not_bypassed(self):
        terminal = Terminal(clish=True)
        shell = a.Shell(terminal, 1)
        shell.prepare(expert_password='synthetic-expert')
        self.assertTrue(shell.ready)
        self.assertEqual(terminal.secrets, ['synthetic-expert'])
        denied = Terminal(clish=True, deny_expert=True)
        with self.assertRaisesRegex(a.ConnectionError, 'denied'):
            a.Shell(denied, 1).prepare()
        self.assertFalse(denied.secrets)

    def test_echo_failure_prevents_api_password(self):
        terminal = Terminal(fail_echo=True)
        with self.assertRaisesRegex(a.ConnectionError, 'echo'):
            a.Shell(terminal, 1).prepare()
        self.assertFalse(terminal.secrets)

    def test_failed_login_is_redacted_and_cleanup_runs(self):
        terminal = Terminal(fail_login=True)
        conn = a.PasswordSSH(settings(), '.', 1)
        conn.shell = a.Shell(terminal, 1)
        conn.shell.prepare()
        try:
            with self.assertRaises(a.ConnectionError) as result:
                conn.login(API_PASSWORD)
            self.assertNotIn(API_PASSWORD, str(result.exception))
            self.assertIn('generic_err_login_failed', str(result.exception))
        finally:
            conn.close()
        self.assertTrue(terminal.removed)

    def test_configuration_validation_does_not_display_password(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'settings.json'
            cfg = settings()
            path.write_text(json.dumps(cfg), encoding='utf-8')
            loaded, args = c.load_settings(path)
            self.assertEqual(loaded['api']['password'], API_PASSWORD)
            self.assertEqual(args.ssh_target, 'limited-ssh@127.0.0.1')
            self.assertEqual(args.output.resolve(), (Path(temp) / 'snapshots').resolve())
            self.assertNotIn(API_PASSWORD, repr(vars(args)))
            cfg['ssh']['password'] = SSH_PASSWORD
            path.write_text(json.dumps(cfg), encoding='utf-8')
            loaded, args = c.load_settings(path)
            self.assertEqual(loaded['ssh']['password'], SSH_PASSWORD)
            self.assertNotIn(SSH_PASSWORD, repr(vars(args)))

    def test_timeout_and_closed_channel(self):
        terminal = Terminal()
        shell = a.Shell(terminal, 0.01)
        terminal.buffer = b''
        with self.assertRaisesRegex(a.ConnectionError, 'timeout'):
            shell.read_until(re.compile(b'never'), 0.01)
        terminal.closed = True
        with self.assertRaisesRegex(a.ConnectionError, 'closed'):
            shell.read_until(re.compile(b'never'))

    def test_main_prompts_only_ssh_password_when_api_secret_is_configured(self):
        with tempfile.TemporaryDirectory() as temp:
            cfg = settings()
            path = Path(temp) / 'settings.json'
            path.write_text(json.dumps(cfg), encoding='utf-8')
            terminal = Terminal()
            conn = a.PasswordSSH(cfg, temp, 1)
            conn.shell = a.Shell(terminal, 1)
            conn.shell.prepare()
            captured = io.StringIO()
            with patch.object(sys, 'argv', ['collect_checkpoint.py', '--config', str(path)]), \
                    patch('getpass.getpass', return_value=SSH_PASSWORD) as prompt, \
                    patch.object(a, 'PasswordSSH', return_value=conn), \
                    patch.object(conn, 'connect') as connect, \
                    contextlib.redirect_stdout(captured), contextlib.redirect_stderr(captured):
                self.assertEqual(c.main(), 0)
            prompt.assert_called_once()
            connect.assert_called_once_with(SSH_PASSWORD)
            self.assertNotIn(API_PASSWORD, captured.getvalue())
            self.assertNotIn(SSH_PASSWORD, captured.getvalue())
            self.assertTrue(terminal.logged_out and terminal.removed)

    def test_password_sources_matrix(self):
        for stored_ssh, stored_api in [(True, True), (True, False), (False, True), (False, False)]:
            with self.subTest(stored_ssh=stored_ssh, stored_api=stored_api), tempfile.TemporaryDirectory() as temp:
                cfg = settings()
                cfg['ssh']['password'] = SSH_PASSWORD if stored_ssh else ''
                cfg['api']['password'] = API_PASSWORD if stored_api else ''
                path = Path(temp) / 'settings.json'
                path.write_text(json.dumps(cfg), encoding='utf-8')
                terminal = Terminal()
                conn = a.PasswordSSH(cfg, temp, 1)
                conn.shell = a.Shell(terminal, 1)
                conn.shell.prepare()
                prompts = []
                def ask(message):
                    prompts.append(message)
                    return SSH_PASSWORD if 'SSH' in message else API_PASSWORD
                captured = io.StringIO()
                with patch.object(sys, 'argv', ['collect_checkpoint.py', '--config', str(path)]), \
                        patch('getpass.getpass', side_effect=ask), \
                        patch.object(a, 'PasswordSSH', return_value=conn), \
                        patch.object(conn, 'connect') as connect, \
                        patch.object(conn, 'login', wraps=conn.login) as login, \
                        contextlib.redirect_stdout(captured), contextlib.redirect_stderr(captured):
                    self.assertEqual(c.main(), 0)
                connect.assert_called_once_with(SSH_PASSWORD)
                login.assert_called_once_with(API_PASSWORD)
                self.assertEqual(len(prompts), int(not stored_ssh) + int(not stored_api))
                if not stored_ssh:
                    self.assertIn('SSH', prompts[0])
                    self.assertIn(cfg['ssh']['username'], prompts[0])
                    self.assertIn(cfg['ssh']['host'], prompts[0])
                if not stored_api:
                    self.assertIn('Management API (mgmt_cli login)', prompts[-1])
                    self.assertIn(cfg['api']['username'], prompts[-1])
                for secret in (SSH_PASSWORD, API_PASSWORD):
                    self.assertNotIn(secret, captured.getvalue())
                    self.assertNotIn(secret, '\n'.join(terminal.commands))
                self.assertEqual(json.loads(path.read_text(encoding='utf-8')), cfg)
                self.assertTrue(terminal.logged_out and terminal.removed)

    def test_missing_empty_and_null_passwords_mean_prompt(self):
        for value in ('missing', '', None):
            with self.subTest(value=value), tempfile.TemporaryDirectory() as temp:
                cfg = settings()
                for section in ('ssh', 'api'):
                    if value == 'missing':
                        cfg[section].pop('password', None)
                    else:
                        cfg[section]['password'] = value
                path = Path(temp) / 'settings.json'
                path.write_text(json.dumps(cfg), encoding='utf-8')
                loaded, args = c.load_settings(path)
                self.assertEqual(loaded['ssh']['password'], '')
                self.assertEqual(loaded['api']['password'], '')

    def test_invalid_passwords_are_rejected_without_echoing_values(self):
        for section in ('ssh', 'api'):
            for value in (42, False, ['synthetic-secret'], {'secret': 'synthetic-secret'}, 'secret\nsecond'):
                with self.subTest(section=section, value_type=type(value).__name__), tempfile.TemporaryDirectory() as temp:
                    cfg = settings()
                    cfg[section]['password'] = value
                    path = Path(temp) / 'settings.json'
                    path.write_text(json.dumps(cfg), encoding='utf-8')
                    with self.assertRaises(ValueError) as error:
                        c.load_settings(path)
                    self.assertIn(section + '.password', str(error.exception))
                    self.assertNotIn('synthetic-secret', str(error.exception))
                    self.assertNotIn('second', str(error.exception))

    def test_transport_rejects_write_commands(self):
        conn = a.PasswordSSH(settings(), '.', 1)
        conn.session_ready = True
        for command in ['publish', 'add-host', 'show-hosts; publish']:
            with self.assertRaises(ValueError):
                conn.call(command)


class LocalServer(paramiko.ServerInterface):
    def __init__(self, terminal):
        self.terminal = terminal
        self.auth_attempts = []
        self.shell_event = threading.Event()

    def get_allowed_auths(self, username):
        return 'password'

    def check_auth_password(self, username, password):
        self.auth_attempts.append((username, password))
        return paramiko.AUTH_SUCCESSFUL if (username, password) == ('limited-ssh', SSH_PASSWORD) else paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == 'session' else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, *args):
        return True

    def check_channel_shell_request(self, channel):
        self.shell_event.set()
        return True


class SSHIntegrationTests(unittest.TestCase):
    def setUp(self):
        logger = logging.getLogger('paramiko.transport')
        level = logger.level
        logger.setLevel(logging.CRITICAL)
        self.addCleanup(logger.setLevel, level)

    def start_server(self, terminal):
        listener = socket.socket()
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        listener.settimeout(5)
        port = listener.getsockname()[1]
        key = paramiko.RSAKey.generate(2048)
        server = LocalServer(terminal)
        done, errors = threading.Event(), []
        def worker():
            transport = None
            try:
                sock, _ = listener.accept()
                transport = paramiko.Transport(sock)
                transport.add_server_key(key)
                transport.start_server(server=server)
                channel = transport.accept(5)
                if channel is None:
                    return
                if not server.shell_event.wait(5):
                    return
                channel.sendall(terminal.buffer)
                terminal.buffer = b''
                pending = b''
                while not done.is_set() and transport.is_active():
                    if channel.recv_ready():
                        block = channel.recv(65536)
                        if not block:
                            break
                        pending += block
                        while b'\n' in pending:
                            line, pending = pending.split(b'\n', 1)
                            terminal.sendall(line + b'\n')
                            if terminal.buffer:
                                channel.sendall(terminal.buffer)
                                terminal.buffer = b''
                    elif channel.closed:
                        break
                    else:
                        done.wait(0.005)
            except (EOFError, OSError, paramiko.SSHException):
                pass
            except Exception as exc:
                errors.append(exc)
            finally:
                if transport:
                    transport.close()
                listener.close()
        thread = threading.Thread(target=worker, daemon=True)
        thread.start()
        self.addCleanup(lambda: (done.set(), thread.join(6)))
        return port, key, server, errors

    def test_real_password_ssh_socket_api_login_collection_and_cleanup(self):
        terminal = Terminal()
        port, key, server, errors = self.start_server(terminal)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            cfg = settings()
            cfg['ssh'].update(port=port, host_key_sha256=a.fingerprint(key))
            path = root / 'settings.json'
            path.write_text(json.dumps(cfg), encoding='utf-8')
            cfg, args = c.load_settings(path)
            conn = a.PasswordSSH(cfg, root, 5, confirm=lambda _: self.fail('Pinned key must not prompt'))
            try:
                conn.connect(SSH_PASSWORD)
                conn.login(API_PASSWORD)
                with contextlib.redirect_stdout(io.StringIO()):
                    coll = c.Collector(args, transport=conn)
                    self.assertEqual(coll.run(), 0, coll.m['errors'])
                manifest = (coll.root / 'manifest.json').read_text()
                self.assertNotIn(API_PASSWORD, manifest)
                self.assertNotIn(SSH_PASSWORD, manifest)
                self.assertNotIn('synthetic-SID', manifest)
                self.assertTrue((root / 'known_hosts').is_file())
                self.assertEqual(len(old.b.Snapshot(coll.root).rules), 2)
            finally:
                conn.close()
            self.assertFalse(conn.cleanup_warnings)
        self.assertEqual(server.auth_attempts, [('limited-ssh', SSH_PASSWORD)])
        self.assertTrue(terminal.logged_in and terminal.logged_out and terminal.removed)
        self.assertFalse(errors)

    def test_wrong_fingerprint_stops_before_password_authentication(self):
        port, key, server, errors = self.start_server(Terminal())
        with tempfile.TemporaryDirectory() as temp:
            cfg = settings()
            cfg['ssh'].update(port=port, host_key_sha256='SHA256:' + 'A' * 43)
            conn = a.PasswordSSH(cfg, temp, 5)
            try:
                with self.assertRaisesRegex(a.ConnectionError, 'fingerprint'):
                    conn.connect(SSH_PASSWORD)
            finally:
                conn.close()
        self.assertFalse(server.auth_attempts)

    def test_first_connection_confirms_and_saves_host_key(self):
        port, key, server, errors = self.start_server(Terminal())
        with tempfile.TemporaryDirectory() as temp:
            cfg = settings()
            cfg['ssh']['port'] = port
            prompts = []
            conn = a.PasswordSSH(cfg, temp, 5, confirm=lambda message: (prompts.append(message), 'yes')[1])
            try:
                conn.connect(SSH_PASSWORD)
            finally:
                conn.close()
            self.assertEqual(len(prompts), 1)
            self.assertIn('Trust key', prompts[0])
            self.assertTrue((Path(temp) / 'known_hosts').is_file())
        self.assertEqual(len(server.auth_attempts), 1)

    def test_pin_is_checked_before_auth_even_with_known_key(self):
        port, key, server, errors = self.start_server(Terminal())
        with tempfile.TemporaryDirectory() as temp:
            known = paramiko.HostKeys()
            known.add('[127.0.0.1]:%d' % port, key.get_name(), key)
            known.save(str(Path(temp) / 'known_hosts'))
            cfg = settings()
            cfg['ssh'].update(port=port, host_key_sha256='SHA256:' + 'A' * 43)
            conn = a.PasswordSSH(cfg, temp, 5)
            try:
                with self.assertRaisesRegex(a.ConnectionError, 'fingerprint'):
                    conn.connect(SSH_PASSWORD)
            finally:
                conn.close()
        self.assertFalse(server.auth_attempts)

    def test_ssh_bad_password_has_no_api_login(self):
        terminal = Terminal()
        port, key, server, errors = self.start_server(terminal)
        with tempfile.TemporaryDirectory() as temp:
            cfg = settings()
            cfg['ssh'].update(port=port, host_key_sha256=a.fingerprint(key))
            conn = a.PasswordSSH(cfg, temp, 5)
            try:
                with self.assertRaisesRegex(a.ConnectionError, 'authentication failed'):
                    conn.connect('wrong-test-password')
            finally:
                conn.close()
        self.assertFalse(terminal.secrets)


if __name__ == '__main__':
    unittest.main(verbosity=2)
