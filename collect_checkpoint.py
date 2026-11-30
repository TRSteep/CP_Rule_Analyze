#!/usr/bin/env python3
"""Check Point collector v9.1.1: password SSH + separate API login."""
import argparse
import gzip
import hashlib
import json
import re
import shlex
import subprocess
import sys
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE))
sys.path.insert(0, str(BASE / "_vendor"))

TYPES = ('hosts networks address-ranges groups groups-with-exclusion dns-domains '
         'services-tcp services-udp service-groups services-icmp services-icmp6 '
         'services-other services-sctp services-rpc services-dce-rpc times time-groups '
         'dynamic-objects security-zones wildcards simple-gateways simple-clusters '
         'checkpoint-hosts interoperable-devices').split()
REF_FIELDS = ('members', 'include', 'except', 'source', 'destination', 'service', 'time',
              'action', 'inline-layer', 'install-on', 'applications-or-sites')
UUID = re.compile(r'^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$')


def write_json(path, value):
    temp = path.with_suffix(path.suffix + '.tmp')
    temp.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding='utf-8')
    temp.replace(path)


def walk_rules(items):
    for obj in items:
        if obj.get('type') == 'access-rule' or ('source' in obj and 'destination' in obj):
            yield obj
        yield from walk_rules(obj.get('rulebase', []))


class Collector:
    def __init__(self, args, transport=None):
        self.a = args
        self.transport = transport
        self.root = args.output / datetime.now().strftime('snapshot-%Y%m%d-%H%M%S-%f')
        self.root.mkdir(parents=True)
        self.m = {'format': 'checkpoint-portable-v8', 'complete': False,
                  'started': datetime.now(timezone.utc).isoformat(), 'files': [],
                  'errors': [], 'warnings': [], 'layers': [], 'collections': [],
                  'hits': {'from': args.hits_from, 'to': args.hits_to,
                           'target': args.hits_target or 'API default targets'},
                  'source': {'ssh': args.ssh_target, 'domain_label': args.domain_label},
                  'scope': {'object_types': getattr(args, 'object_types', ''),
                            'general_catalogue': getattr(args, 'all_objects', False),
                            'packages': getattr(args, 'package', None),
                            'layers': getattr(args, 'layer', None)}}
        self.objects = {}
        self.refs = set()
        self.rules = []
        self.save_manifest()

    def save_manifest(self):
        write_json(self.root / 'manifest.json', self.m)

    def call(self, command, **payload):
        if not command.startswith('show-'):
            raise ValueError('Only show-* commands are allowed')
        if self.transport is not None:
            error = ''
            for attempt in range(self.a.retries + 1):
                try:
                    return self.transport.call(command, **payload)
                except (ValueError, OSError, EOFError) as exc:
                    error = str(exc)
                    if 'API ' in error or attempt == self.a.retries:
                        break
                    time.sleep(min(2 ** attempt, 8))
            raise ValueError(command + ': ' + error)
        argv = [self.a.mgmt_cli, '-s', self.a.sid_file, 'show', command[5:]]
        for key, value in payload.items():
            argv.extend([key.replace('_', '-'), str(value).lower() if isinstance(value, bool) else str(value)])
        argv.extend(['--format', 'json'])
        if self.a.ssh_target:
            argv = ['ssh', '-T', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
                    '-o', 'ConnectTimeout=20', '--', self.a.ssh_target, shlex.join(argv)]
        error = ''
        for attempt in range(self.a.retries + 1):
            try:
                result = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        timeout=self.a.timeout, check=False)
                # Do not log stderr/stdout: responses may contain sensitive data.
                if result.returncode:
                    raise ValueError('CLI/SSH exit code %s (check SSH, SID, API rights)' % result.returncode)
                data = json.loads(result.stdout.decode('utf-8-sig'))
                if not isinstance(data, dict):
                    raise ValueError('Expected JSON object')
                if data.get('code'):
                    raise ValueError('API %s: %s' % (data['code'], data.get('message', '')))
                return data
            except (ValueError, UnicodeError, subprocess.TimeoutExpired) as exc:
                error = str(exc)
                if 'API ' in error:
                    break
                if attempt < self.a.retries:
                    time.sleep(min(2 ** attempt, 8))
        raise ValueError(command + ': ' + error)

    def store(self, relative, data, kind, **meta):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        with gzip.open(path, 'wt', encoding='utf-8') as out:
            json.dump(data, out, ensure_ascii=False, separators=(',', ':'))
        self.m['files'].append({'path': relative, 'kind': kind,
                                'sha256': hashlib.sha256(path.read_bytes()).hexdigest(), **meta})
        if kind != 'metadata':
            self.ingest(data)
        self.save_manifest()

    def ingest(self, data):
        if isinstance(data, list):
            for item in data:
                self.ingest(item)
        elif isinstance(data, dict):
            if data.get('uid') and data.get('type') not in ('access-rule', 'access-section', 'access-layer'):
                uid = data['uid']
                old = self.objects.get(uid, {})
                if len(data) > len(old):
                    self.objects[uid] = data
            for field in REF_FIELDS:
                def references(value):
                    if isinstance(value, str) and UUID.fullmatch(value):
                        self.refs.add(value)
                    elif isinstance(value, dict):
                        if value.get('uid'):
                            self.refs.add(value['uid'])
                    elif isinstance(value, list):
                        for item in value:
                            references(item)
                references(data.get(field))
            for key in ('objects', 'object', 'objects-dictionary', 'members', 'include', 'except', 'rulebase', 'applications-or-sites'):
                if key in data:
                    self.ingest(data[key])

    def pages(self, command, field, folder, kind, **payload):
        offset, total, limit = 0, None, self.a.page_size
        all_items = []
        while True:
            try:
                data = self.call(command, limit=limit, offset=offset, details_level='full', **payload)
            except ValueError as exc:
                if 'API ' in str(exc) or limit <= 1:
                    raise
                limit = max(1, limit // 2)
                print('%s: retry with page size %d' % (command, limit), flush=True)
                continue
            items = data.get(field)
            if not isinstance(items, list):
                raise ValueError(command + ': missing ' + field)
            current_total = data.get('total')
            end = data.get('to')
            start = data.get('from')
            if type(current_total) is not int or current_total < 0:
                raise ValueError(command + ': missing/invalid integer total; completeness cannot be checked')
            if total is not None and total != current_total:
                raise ValueError(command + ': total changed during export; repeat using stable policy')
            total = current_total
            if total == 0:
                # A successful, explicitly empty first page proves an empty collection.
                # Some API replies omit/null from/to for this case. Keep raw JSON intact.
                if items or offset != 0:
                    raise ValueError(command + ': inconsistent empty collection (objects/offset with total=0)')
                if ((start is not None and (type(start) is not int or start not in (0, 1))) or
                        (end is not None and (type(end) is not int or end != 0))):
                    raise ValueError(command + ': inconsistent page boundaries with total=0')
                start, end = 0, 0
            else:
                if type(end) is not int or type(start) is not int:
                    def describe(value):
                        if value is None:
                            return 'missing/null'
                        return str(value) if type(value) is int else type(value).__name__
                    metadata = ', '.join(k + '=' + describe(data.get(k)) for k in ('from', 'to', 'total'))
                    raise ValueError(command + ': missing integer from/to for nonempty collection; ' + metadata +
                                     '; completeness cannot be checked')
                if not items or start != offset + 1 or end <= offset or end > total or end > offset + limit:
                    raise ValueError(command + ': gap/overlap or invalid page boundaries')
            if field != 'rulebase' and total and len(items) != end - offset:
                raise ValueError(command + ': page size does not match metadata')
            self.store('%s/%09d.json.gz' % (folder, offset), data, kind, command=command,
                       offset=offset, end=end, total=total, **({'layer': payload['uid']} if kind == 'rules' else {}))
            all_items.extend(items)
            print('%s: %d/%d' % (command, end, total), flush=True)
            if end >= total:
                break
            offset = end
        self.m['collections'].append({'command': command, 'folder': folder, 'total': total})
        return all_items

    def run(self):
        try:
            session = self.call('show-session')
            self.m['domain'] = session.get('domain', {})
            self.store('session.json.gz', session, 'metadata')
            for endpoint in self.a.object_types.split(','):
                endpoint = endpoint.strip()
                if not re.fullmatch('[a-z0-9-]+', endpoint):
                    raise ValueError('Invalid object type')
                try:
                    self.pages('show-' + endpoint, 'objects', 'objects/' + endpoint, 'objects')
                except ValueError as exc:
                    # Preserve failures visibly; default exit code 2, never silent success.
                    self.m['errors'].append(str(exc))
                    self.save_manifest()
            if self.a.all_objects:
                self.pages('show-objects', 'objects', 'objects/all', 'objects')
            pending = deque()
            if self.a.layer:
                pending.extend({'uid': x, 'name': x, 'packages': []} for x in self.a.layer)
            else:
                packages = ([{'name': x} for x in self.a.package] if self.a.package else
                            self.pages('show-packages', 'packages', 'metadata/packages', 'metadata'))
                layer_map = {}
                for package in packages:
                    key = 'uid' if package.get('uid') else 'name'
                    data = self.call('show-package', **{key: package[key]})
                    uid = data.get('uid', str(len(layer_map)))
                    self.store('metadata/package-%s.json.gz' % safe_id(uid), data, 'metadata')
                    for layer in data.get('access-layers', []):
                        item = layer_map.setdefault(layer['uid'], {**layer, 'packages': []})
                        item['packages'].append(data.get('name', package[key]))
                pending.extend(layer_map.values())
            done = set()
            while pending:
                layer = pending.popleft()
                layer_id = layer['uid']
                if layer_id in done:
                    existing = next(x for x in self.m['layers'] if x['uid'] == layer_id)
                    existing['packages'] = list(dict.fromkeys(existing.get('packages', []) + layer.get('packages', [])))
                    existing.setdefault('parents', []).extend(layer.get('parents', []))
                    continue
                # --layer accepts UID, avoiding ambiguous duplicate names across packages.
                done.add(layer_id)
                hit_payload = {'show-hits': True, 'use-object-dictionary': True,
                               'hits-settings.from-date': self.a.hits_from,
                               'hits-settings.to-date': self.a.hits_to}
                if self.a.hits_target:
                    hit_payload['hits-settings.target'] = self.a.hits_target
                items = self.pages('show-access-rulebase', 'rulebase', 'rules/' + safe_id(layer_id),
                                   'rules', uid=layer_id, **hit_payload)
                self.m['layers'].append(layer)
                for rule in walk_rules(items):
                    self.rules.append(rule)
                    inline = rule.get('inline-layer')
                    if inline:
                        ref = inline if isinstance(inline, dict) else {'uid': inline, 'name': inline}
                        pending.append({**ref, 'packages': layer.get('packages', []), 'parents': [{'layer': layer_id, 'rule': rule['uid'], 'number': rule.get('rule-number')}]})
            if not done:
                raise ValueError('No access layers found. Supply --package or --layer (UID).')
            # Fetch referenced built-ins, apps and group members not present in the typed pages.
            tried = set()
            while True:
                todo = sorted(uid for uid in self.refs - tried - done
                              if uid not in self.objects or is_stub(self.objects[uid]))
                if not todo:
                    break
                for uid in todo:
                    tried.add(uid)
                    try:
                        self.store('objects/references/%s.json.gz' % safe_id(uid),
                                   self.call('show-object', uid=uid, details_level='full'), 'objects')
                    except ValueError as exc:
                        self.m['errors'].append(str(exc) + ' [UID ' + uid + ']')
                print('Additional referenced objects: %d' % len(tried), flush=True)
            self.m['rule_count'] = len(self.rules)
            self.m['object_count'] = len(self.objects)
            self.m['complete'] = not self.m['errors']
        except (ValueError, OSError, KeyboardInterrupt) as exc:
            self.m['errors'].append(str(exc) or 'Interrupted')
        finally:
            self.m['finished'] = datetime.now(timezone.utc).isoformat()
            self.save_manifest()
        for number, error in enumerate(self.m['errors'], 1):
            print('ERROR %d/%d: %s' % (number, len(self.m['errors']), error), flush=True)
        print('Snapshot: %s\nComplete: %s; errors: %d' %
              (self.root, self.m['complete'], len(self.m['errors'])))
        return 0 if self.m['complete'] else 2


def is_stub(obj):
    return not any(k in obj for k in ('ipv4-address', 'ipv6-address', 'subnet4', 'subnet6',
                   'ipv4-address-first', 'ipv6-address-first', 'members', 'include', 'port',
                   'protocol', 'icmp-type', 'end', 'end-never', 'url-list', 'primary-category'))


def safe_id(value):
    if not re.fullmatch(r'[a-zA-Z0-9_-]+', value):
        raise ValueError('Unsafe UID/path')
    return value



def load_settings(path):
    from types import SimpleNamespace
    from ssh_password import one_line
    try:
        config = json.loads(path.read_text(encoding='utf-8-sig'))
    except json.JSONDecodeError as exc:
        raise ValueError('settings.json: invalid JSON at line %d, column %d (check quotes/backslashes)' % (exc.lineno, exc.colno)) from None
    if not isinstance(config, dict):
        raise ValueError('settings.json must contain a JSON object')
    for section in ('ssh', 'api', 'shell', 'export'):
        if not isinstance(config.get(section), dict):
            raise ValueError('Missing settings section: ' + section)
    ssh, api, shell, exp = (config[x] for x in ('ssh', 'api', 'shell', 'export'))
    if ssh.get('password') is None:
        ssh['password'] = ''
    for section, key in ((ssh, 'host'), (ssh, 'username'), (api, 'username')):
        one_line(section.get(key), key)
    if ssh['host'] in ('SMS_IP', 'SMS_HOST', 'CHANGE_ME'):
        raise ValueError('Fill ssh.host in settings.json with the actual SMS IP/address')
    if any(c.isspace() for c in ssh['host']) or ssh['host'].startswith('-'):
        raise ValueError('Invalid ssh.host')
    for section, default in ((ssh, 22), (api, 443)):
        section.setdefault('port', default)
        if type(section['port']) is not int or not 1 <= section['port'] <= 65535:
            raise ValueError('SSH/API port must be an integer from 1 to 65535')
    api.setdefault('management', '127.0.0.1')
    api.setdefault('domain', '')
    if api.get('password') is None:
        api['password'] = ''
    shell.setdefault('mode', 'auto')
    shell.setdefault('expert_password', '')
    shell.setdefault('mgmt_cli', 'mgmt_cli')
    if shell['mode'] not in ('auto', 'bash', 'expert'):
        raise ValueError('shell.mode must be auto, bash or expert')
    for label, value in [('api.management', api['management']), ('shell.mgmt_cli', shell['mgmt_cli'])]:
        one_line(value, label)
    for label, value in [('api.domain', api['domain']), ('ssh.password', ssh['password']),
                         ('api.password', api['password']),
                         ('shell.expert_password', shell['expert_password'])]:
        one_line(value, label, allow_empty=True)
    pin = ssh.get('host_key_sha256', '')
    if not isinstance(pin, str) or (pin and not re.fullmatch(r'SHA256:[A-Za-z0-9+/]{43}', pin)):
        raise ValueError('ssh.host_key_sha256 must be empty or a SHA256:... fingerprint')
    for key in ('packages', 'layers'):
        exp.setdefault(key, [])
        if not isinstance(exp[key], list) or any(not isinstance(x, str) or not x for x in exp[key]):
            raise ValueError('export.' + key + ' must be an array of names/UIDs')
        for value in exp[key]:
            one_line(value, key)
    for key, default, low, high in [('page_size', 100, 1, 500), ('timeout', 180, 1, 3600), ('retries', 2, 0, 10)]:
        exp.setdefault(key, default)
        if type(exp[key]) is not int or not low <= exp[key] <= high:
            raise ValueError('Invalid export.' + key)
    exp.setdefault('all_objects', True)
    if type(exp['all_objects']) is not bool:
        raise ValueError('export.all_objects must be true or false')
    exp.setdefault('hits_target', '')
    one_line(exp['hits_target'], 'export.hits_target', allow_empty=True)
    end = exp.get('hits_to') or datetime.now().isoformat(timespec='minutes')
    begin = exp.get('hits_from')
    try:
        if not isinstance(begin, str) or not isinstance(end, str) or datetime.fromisoformat(begin) >= datetime.fromisoformat(end):
            raise ValueError()
    except (TypeError, ValueError):
        raise ValueError('Use ISO dates in export.hits_from/hits_to; from must precede to') from None
    exp.setdefault('output', 'snapshots')
    one_line(exp['output'], 'export.output')
    output = Path(exp['output'])
    if not output.is_absolute():
        output = path.resolve().parent / output
    types = exp.get('object_types', TYPES)
    if not isinstance(types, list) or not types or any(not isinstance(x, str) or not re.fullmatch('[a-z0-9-]+', x) for x in types):
        raise ValueError('export.object_types must be a nonempty list of API collection names')
    args = SimpleNamespace(output=output, hits_from=begin, hits_to=end, hits_target=exp['hits_target'] or None,
                           ssh_target=ssh['username'] + '@' + ssh['host'], domain_label=api['domain'],
                           object_types=','.join(types), page_size=exp['page_size'], retries=exp['retries'],
                           timeout=exp['timeout'], all_objects=exp['all_objects'], package=exp['packages'] or None,
                           layer=exp['layers'] or None, mgmt_cli=shell['mgmt_cli'], sid_file='')
    return config, args


def main():
    import getpass
    from ssh_password import PasswordSSH
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--config', type=Path, default=BASE / 'settings.json')
    p.add_argument('--check-config', action='store_true', help='Validate settings without SSH or displaying passwords')
    options = p.parse_args()
    transport, collector = None, None
    code = 2
    try:
        config, args = load_settings(options.config)
        if options.check_config:
            print('Settings OK. SSH and API accounts are separate. Passwords are not displayed.')
            return 0
        transport = PasswordSSH(config, options.config.resolve().parent, args.timeout)
        ssh_password = config['ssh']['password'] or getpass.getpass(
            'Пароль SSH для УЗ "%s" на SMS %s: ' % (config['ssh']['username'], config['ssh']['host']))
        try:
            transport.connect(ssh_password)
        finally:
            ssh_password = None
            config['ssh']['password'] = ''
        api_password = config['api']['password'] or getpass.getpass(
            'Пароль Management API (mgmt_cli login) для УЗ "%s": ' % config['api']['username'])
        try:
            transport.login(api_password)
        finally:
            api_password = None
            config['api']['password'] = ''
            config['shell']['expert_password'] = ''
        print('SSH connected. API login successful. Starting read-only export...', flush=True)
        collector = Collector(args, transport=transport)
        code = collector.run()
    except (ValueError, OSError, EOFError):
        # Only our sanitized errors are displayed; no terminal transcript/config dump.
        exc = sys.exc_info()[1]
        print('ERROR: ' + str(exc), file=sys.stderr)
    except KeyboardInterrupt:
        print('Interrupted. Closing the API and SSH sessions...', file=sys.stderr)
        code = 130
    except Exception:
        print('ERROR: unexpected SSH/runtime error; terminal output and secrets were not logged', file=sys.stderr)
    finally:
        if transport:
            transport.close()
            for warning in transport.cleanup_warnings:
                print('WARNING: ' + warning, file=sys.stderr)
            if collector and transport.cleanup_warnings:
                collector.m['warnings'].extend(transport.cleanup_warnings)
                collector.save_manifest()
    return code


if __name__ == '__main__':
    sys.exit(main())
