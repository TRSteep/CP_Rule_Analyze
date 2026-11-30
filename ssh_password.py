"""Password SSH transport; API credentials are supplied via stdin/environment."""
import base64
import getpass
import hashlib
import hmac
import json
import re
import secrets
import shlex
import time
from pathlib import Path

class ConnectionError(ValueError):
    """Safe error: terminal output and credentials must never be attached."""


def fingerprint(key):
    return 'SHA256:' + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip('=')


def one_line(value, label, allow_empty=False):
    if not isinstance(value, str) or (not value and not allow_empty) or any(c in value for c in '\r\n\x00'):
        raise ValueError('Invalid ' + label + ': use a single line')
    return value


def parse_response(raw, operation):
    try:
        data = json.loads(raw.decode('utf-8-sig').strip())
    except (ValueError, UnicodeError):
        raise ConnectionError(operation + ': invalid/truncated JSON; terminal output is not logged') from None
    if not isinstance(data, dict):
        raise ConnectionError(operation + ': expected JSON object')
    if data.get('code'):
        code = str(data['code'])
        code = code if re.fullmatch(r'[A-Za-z0-9_.-]{1,120}', code) else 'error'
        raise ConnectionError('API ' + code + ' (' + operation + '); check API account permissions/domain')
    return data


class Shell:
    """One PTY channel; echo is disabled before any API secret is sent."""
    PROMPT = re.compile(rb'(?:^|\n)[^\r\n]{0,240}[#$>] ?(?:\x1b\[[0-9;]*[A-Za-z])*$', re.M)
    PASSWORD = rb'(?i:password)[^:\r\n]*:\s*'

    def __init__(self, channel, timeout=180):
        self.channel = channel
        self.timeout = timeout
        self.pending = b''
        self.ready = False
        channel.settimeout(timeout)

    def read_until(self, pattern, timeout=None):
        deadline = time.monotonic() + (timeout or self.timeout)
        buffer, self.pending = self.pending, b''
        while True:
            match = pattern.search(buffer)
            if match:
                self.pending = buffer[match.end():]
                return buffer[:match.start()], match
            if len(buffer) > 128 * 1024 * 1024:
                raise ConnectionError('SSH response exceeds 128 MiB; reduce page size')
            if self.channel.recv_ready():
                block = self.channel.recv(65536)
                if not block:
                    raise ConnectionError('SSH channel closed')
                buffer += block
            elif getattr(self.channel, 'closed', False) or self.channel.exit_status_ready():
                raise ConnectionError('SSH channel closed before command completed')
            elif time.monotonic() >= deadline:
                raise ConnectionError('SSH response timeout; check shell/API availability')
            else:
                time.sleep(0.02)

    def prepare(self, mode='auto', expert_password='', password_prompt=getpass.getpass):
        _, prompt = self.read_until(self.PROMPT, min(self.timeout, 30))
        text = re.sub(rb'\x1b\[[0-9;]*[A-Za-z]', b'', prompt.group()).rstrip()
        if text.endswith(b'>'):
            if mode == 'bash':
                raise ConnectionError('Clish detected; shell.mode=auto/expert requires permitted Expert access')
            self.channel.sendall(b'expert\n')
            pattern = re.compile(self.PASSWORD + b'|' + self.PROMPT.pattern, re.M)
            _, match = self.read_until(pattern, min(self.timeout, 30))
            if re.search(self.PASSWORD, match.group()):
                password = expert_password or password_prompt('Expert password (SMS): ')
                one_line(password, 'Expert password')
                self.channel.sendall((password + '\n').encode('utf-8'))
                _, match = self.read_until(self.PROMPT, min(self.timeout, 30))
                password = None
            text = re.sub(rb'\x1b\[[0-9;]*[A-Za-z]', b'', match.group()).rstrip()
            if text.endswith(b'>'):
                raise ConnectionError('Expert access denied; SSH user must be allowed to run mgmt_cli in a shell')
        _, rc = self.execute('stty -echo && { unset HISTFILE; if [ -n "$BASH_VERSION" ]; then set +o history; fi; export LC_ALL=C; umask 077; }', bootstrap=True)
        if rc:
            raise ConnectionError('Cannot disable terminal echo/prepare shell; no API password was sent')
        self.ready = True

    def execute(self, command, input_line=None, bootstrap=False):
        if not bootstrap and not self.ready:
            raise ConnectionError('SSH shell is not ready')
        if input_line is not None:
            one_line(input_line, 'secret input')
        token = secrets.token_hex(16)
        begin, end, ready = ('CP_BEGIN_' + token, 'CP_END_' + token, 'CP_INPUT_' + token)
        if input_line is not None:
            command = "printf '\\n%s\\n' " + shlex.quote(ready) + '; ' + command
        wrapped = "printf '\\n%s\\n' " + shlex.quote(begin) + '; { ' + command + '; }; __cp_rc=$?; '
        wrapped += "printf '\\n%s:%s\\n' " + shlex.quote(end) + ' "$__cp_rc"\n'
        self.channel.sendall(wrapped.encode('utf-8'))
        self.read_until(re.compile(rb'(?m)^' + begin.encode() + rb'\r?$'))
        if input_line is not None:
            self.read_until(re.compile(rb'(?m)^' + ready.encode() + rb'\r?$'))
            self.channel.sendall((input_line + '\n').encode('utf-8'))
        output, match = self.read_until(re.compile(rb'(?m)^' + end.encode() + rb':([0-9]+)\r?$'))
        return output.strip(), int(match.group(1))


class PasswordSSH:
    def __init__(self, config, base, timeout=180, confirm=input, password_prompt=getpass.getpass):
        self.config, self.base, self.timeout = config, Path(base), timeout
        self.confirm, self.password_prompt = confirm, password_prompt
        self.client = self.shell = None
        self.directory = self.sid_file = None
        self.login_started = self.session_ready = False
        self.cleanup_warnings = []

    def connect(self, ssh_password):
        import paramiko
        cfg = self.config['ssh']
        expected = cfg.get('host_key_sha256', '').strip()
        known = self.base / 'known_hosts'
        self.client = paramiko.SSHClient()
        if known.exists():
            self.client.load_host_keys(str(known))
        if expected:
            identifier = cfg["host"] if cfg["port"] == 22 else "[%s]:%d" % (cfg["host"], cfg["port"])
            if identifier in self.client.get_host_keys():
                del self.client.get_host_keys()[identifier]
        owner = self
        class HostKeyPolicy(paramiko.MissingHostKeyPolicy):
            def missing_host_key(self, client, hostname, key):
                actual = fingerprint(key)
                if expected:
                    if not hmac.compare_digest(actual, expected):
                        raise ConnectionError('SMS SSH fingerprint mismatch; password was not sent')
                else:
                    print('SMS SSH key: %s (%s)' % (hostname, key.get_name()))
                    print(actual)
                    reply = owner.confirm('Verify fingerprint with SMS administrator. Trust key? [yes/NO]: ')
                    if reply.strip().lower() != 'yes':
                        raise ConnectionError('SMS SSH key was not accepted; password was not sent')
                client.get_host_keys().add(hostname, key.get_name(), key)
                client.save_host_keys(str(known))
        self.client.set_missing_host_key_policy(HostKeyPolicy())
        try:
            self.client.connect(hostname=cfg['host'], port=cfg['port'], username=cfg['username'],
                                password=ssh_password, allow_agent=False, look_for_keys=False,
                                timeout=min(self.timeout, 30), auth_timeout=min(self.timeout, 60),
                                banner_timeout=min(self.timeout, 30))
            if expected and not hmac.compare_digest(fingerprint(self.client.get_transport().get_remote_server_key()), expected):
                raise ConnectionError('SMS SSH fingerprint mismatch')
            self.client.get_transport().set_keepalive(30)
            self.shell = Shell(self.client.invoke_shell(width=512, height=48), self.timeout)
            cfg_shell = self.config['shell']
            self.shell.prepare(cfg_shell['mode'], cfg_shell.get('expert_password', ''), self.password_prompt)
        except ConnectionError:
            raise
        except paramiko.AuthenticationException:
            raise ConnectionError('SSH authentication failed; check SSH username/password and permitted login method') from None
        except paramiko.BadHostKeyException:
            raise ConnectionError('SMS SSH host key changed; check SMS identity before updating known_hosts') from None
        except (paramiko.SSHException, OSError, EOFError):
            raise ConnectionError('SSH connection failed; check SMS address, port and shell access') from None
        finally:
            ssh_password = None

    def login(self, api_password):
        one_line(api_password, 'API password')
        self.directory = '/tmp/cp-export-' + secrets.token_hex(16)
        _, rc = self.shell.execute('umask 077; mkdir -m 700 -- ' + shlex.quote(self.directory))
        if rc:
            self.directory = None
            raise ConnectionError('Cannot create private API session directory on SMS')
        self.sid_file = self.directory + '/session.json'
        api = self.config['api']
        argv = [self.config['shell']['mgmt_cli'], 'login', 'user', api['username'],
                '-m', api['management'], '--port', str(api['port'])]
        if api.get('domain'):
            argv.extend(['domain', api['domain']])
        argv.extend(['--format', 'json'])
        command = 'unset MGMT_CLI_SESSION_ID MGMT_CLI_USER MGMT_CLI_DOMAIN MGMT_CLI_MANAGEMENT MGMT_CLI_CLIENT_CERTIFICATE; '
        command += 'IFS= read -r MGMT_CLI_PASSWORD && export MGMT_CLI_PASSWORD && '
        command += shlex.join(argv) + ' > ' + shlex.quote(self.sid_file)
        command += '; __cp_login_rc=$?; unset MGMT_CLI_PASSWORD; '
        command += 'if [ -f ' + shlex.quote(self.sid_file) + ' ]; then cat -- ' + shlex.quote(self.sid_file) + '; fi; '
        command += '(exit "$__cp_login_rc")'
        self.login_started = True
        try:
            raw, rc = self.shell.execute(command, input_line=api_password)
            if rc:
                try:
                    parse_response(raw, 'login')
                except ConnectionError as exc:
                    if str(exc).startswith('API '):
                        raise
                raise ConnectionError('API login failed (mgmt_cli exit %d); check API credentials/domain and mgmt_cli path' % rc)
            data = parse_response(raw, 'login')
            if not isinstance(data.get('sid'), str) or not data['sid']:
                raise ConnectionError('API login did not return a session ID')
            self.session_ready = True
        except ConnectionError as exc:
            if str(exc).startswith('API '):
                self.login_started = False
            raise
        finally:
            api_password = None

    def call(self, command, **payload):
        if not self.session_ready:
            raise ConnectionError('No active API session')
        if not re.fullmatch(r'show-[a-z0-9-]+', command):
            raise ValueError('Only show-* collection commands are allowed')
        argv = [self.config['shell']['mgmt_cli'], '-s', self.sid_file, 'show', command[5:]]
        for key, value in payload.items():
            argv.extend([key.replace('_', '-'), str(value).lower() if isinstance(value, bool) else str(value)])
        argv.extend(['--format', 'json'])
        for value in argv:
            one_line(value, 'mgmt_cli argument')
        raw, rc = self.shell.execute(shlex.join(argv))
        if rc:
            try:
                parse_response(raw, command)
            except ConnectionError as exc:
                if str(exc).startswith('API '):
                    raise
            raise ConnectionError(command + ': mgmt_cli exit %d (check API rights/path/session)' % rc)
        return parse_response(raw, command)

    def close(self):
        try:
            if self.shell:
                self.shell.timeout = min(self.timeout, 10)
                self.shell.channel.settimeout(min(self.timeout, 10))
            if self.shell and self.shell.ready and self.sid_file and self.login_started:
                try:
                    _, rc = self.shell.execute(shlex.join([self.config['shell']['mgmt_cli'], 'logout', '-s', self.sid_file, '--format', 'json']))
                    if rc:
                        self.cleanup_warnings.append('API logout failed; session may remain until timeout')
                except (ValueError, OSError, EOFError):
                    self.cleanup_warnings.append('API logout could not be confirmed')
            if self.shell and self.directory:
                if not re.fullmatch(r'/tmp/cp-export-[a-f0-9]{32}', self.directory):
                    self.cleanup_warnings.append('Session cleanup refused: unexpected path')
                else:
                    try:
                        _, rc = self.shell.execute('rm -f -- ' + shlex.quote(self.directory + '/session.json') + '; rmdir -- ' + shlex.quote(self.directory))
                        if rc:
                            self.cleanup_warnings.append('Private session directory cleanup failed')
                    except (ValueError, OSError, EOFError):
                        self.cleanup_warnings.append('Session file cleanup could not be confirmed')
        finally:
            if self.shell:
                self.shell.pending = b''
                self.shell.channel.close()
            if self.client:
                self.client.close()
            self.session_ready = False
