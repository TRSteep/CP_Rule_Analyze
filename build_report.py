#!/usr/bin/env python3
"""Compact Check Point XLSX report v9.1.6. Python 3.9+, no pip or Excel required."""
import argparse
import gzip
import hashlib
import ipaddress
import json
import math
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from xml.sax.saxutils import escape, quoteattr
from zipfile import ZipFile, ZIP_DEFLATED

BASE = Path(__file__).resolve().parent
SNAPSHOT_NAME_FORMATS = ('snapshot-%Y%m%d-%H%M%S-%f', 'snapshot-%Y%m%d-%H%M%S')

HEADERS = ['Number', 'UID', 'Rulename', 'Hits', 'SRC objects', 'SRC Explain',
           'DST objects', 'DST Explain', 'App objects', 'App Explain', 'Time', 'Comments',
           'Layer', 'Packages', 'Action', 'Enabled', 'Created', 'Notes']
WIDTHS = [9, 37, 28, 12, 27, 35, 27, 35, 27, 35, 23, 42, 26, 26, 18, 10, 23, 40]
GROUPS = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 5, 5, 5, 5, 5, 0, 5]
PALETTE = [('24476A', 'F0F4F8'), ('286858', 'EAF4EE'), ('3C608F', 'EBF2FA'),
           ('71528E', 'F3EDF8'), ('8B601F', 'FCF3DF'), ('545D68', 'F2F3F5')]
NS = 'http://schemas.openxmlformats.org/spreadsheetml/2006/main'
RNS = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships'


def unique(values):
    return list(dict.fromkeys(values))


def refkey(ref):
    return str(ref.get('uid') or ref.get('name') or '') if isinstance(ref, dict) else str(ref)


def aslist(value):
    return value if isinstance(value, list) else ([] if value in (None, '') else [value])


def column(i):
    result = ''
    while i:
        i, r = divmod(i - 1, 26)
        result = chr(65 + r) + result
    return result


def chunks(text, size=30000):
    raw = str(text).encode('utf-16-le', errors='replace')
    while raw:
        part = raw[:size * 2]
        if len(part) >= 2 and 0xD800 <= int.from_bytes(part[-2:], 'little') <= 0xDBFF:
            part = part[:-2]
        yield part.decode('utf-16-le')
        raw = raw[len(part):]


def xml_text(value):
    text = re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]', '\ufffd', str(value))
    text = re.sub(r'_x([0-9a-fA-F]{4})_', r'_x005F_x\1_', text)
    return escape(text)


class Catalog:
    def __init__(self):
        self.objects = {}
        self.names = defaultdict(set)
        self.cache = {}
        self.conflicts = set()

    def ingest(self, data):
        if isinstance(data, list):
            for obj in data:
                self.ingest(obj)
        elif isinstance(data, dict):
            uid = data.get('uid')
            if uid and data.get('type') not in ('access-rule', 'access-section', 'access-layer'):
                old = self.objects.setdefault(uid, {})
                for key, value in data.items():
                    if value is None:
                        continue
                    equivalent_ref = key in ('include', 'except') and key in old and [refkey(x) for x in aslist(old[key])] == [refkey(x) for x in aslist(value)]
                    if key in old and old[key] != value and not equivalent_ref and key in (
                            'ipv4-address', 'ipv6-address', 'subnet4', 'subnet6', 'mask-length4',
                            'mask-length6', 'subnet-mask', 'port', 'end', 'end-never', 'include', 'except'):
                        self.conflicts.add('Conflicting %s for %s' % (key, uid))
                    if key == 'members' and isinstance(value, list) and isinstance(old.get(key), list):
                        if {refkey(v) for v in value} != {refkey(v) for v in old[key]}:
                            self.conflicts.add('Conflicting members for ' + uid)
                    if key not in old or len(json.dumps(value)) > len(json.dumps(old[key])):
                        old[key] = value
                if old.get('name'):
                    self.names[old['name']].add(uid)
            for field in ('objects', 'object', 'objects-dictionary', 'members', 'include', 'except',
                          'rulebase', 'applications-or-sites'):
                if field in data:
                    self.ingest(data[field])

    def lookup(self, ref):
        key = refkey(ref)
        if key in self.objects:
            return key
        found = self.names.get(key, set())
        return next(iter(found)) if len(found) == 1 else None

    def label(self, ref):
        obj = self.objects.get(self.lookup(ref), {})
        return obj.get('name') or (ref.get('name') if isinstance(ref, dict) else '') or refkey(ref)

    def expand(self, ref, mode, trail=()):
        key = self.lookup(ref)
        label = self.label(ref)
        if label.lower() in ('any', '*any'):
            return ('Any',), ()
        if label.lower() in ('anytime', 'any time') and mode == 'time':
            return ('NEVER',), ()
        if not key:
            if mode == 'address':
                try:
                    return (str(ipaddress.ip_network(label, strict=False)) if '/' in label else
                            str(ipaddress.ip_address(label)),), ()
                except ValueError:
                    pass
            return ('UNKNOWN: ' + label,), ('Unresolved/ambiguous object: ' + label,)
        if key in trail or len(trail) >= 100:
            return ('UNKNOWN: cycle ' + label,), ('Group cycle/depth: ' + label,)
        cached = self.cache.get((key, mode))
        if cached is not None:
            return cached
        obj = self.objects[key]
        kind = obj.get('type', '').lower()
        notes, values = [], []
        if kind == 'group-with-exclusion' or 'except' in obj:
            for field, prefix in (('include', 'INCLUDE: '), ('except', 'EXCEPT: ')):
                refs = aslist(obj.get(field))
                if not refs:
                    notes.append('Missing %s in exclusion group %s' % (field, label))
                for member in refs:
                    expanded, errors = self.expand(member, mode, trail + (key,))
                    values.extend(prefix + x for x in expanded)
                    notes.extend(errors)
            notes.append('INCLUDE minus EXCEPT; expression preserved: ' + label)
        elif 'members' in obj or 'applications-or-sites' in obj:
            members = obj.get('members', obj.get('applications-or-sites'))
            if not isinstance(members, list):
                return ('UNKNOWN: ' + label,), ('Invalid group members: ' + label,)
            if not members:
                notes.append('Empty group: ' + label)
                values.append('EMPTY GROUP: ' + label)
            for member in members:
                expanded, errors = self.expand(member, mode, trail + (key,))
                values.extend(expanded)
                notes.extend(errors)
        elif 'group' in kind:
            values.append('UNKNOWN: ' + label)
            notes.append('Group members missing: ' + label)
        elif mode == 'address':
            values, notes = address_values(obj)
        elif mode == 'service':
            values, notes = service_values(obj)
        else:
            values, notes = time_values(obj)
        result = (tuple(unique(values)), tuple(unique(notes)))
        if not any('cycle' in x for x in notes):
            self.cache[(key, mode)] = result
        return result


def address_values(obj):
    values, notes = [], []
    label = obj.get('name', obj['uid'])
    kind = obj.get('type', '').lower()
    for version in (4, 6):
        subnet = obj.get('subnet%d' % version)
        address = subnet or obj.get('ipv%d-address' % version)
        if address:
            mask = obj.get('mask-length%d' % version)
            if mask is None or mask == '':
                mask = obj.get('subnet-mask') if version == 4 else None
            try:
                if subnet or kind == 'network':
                    if '/' not in str(address):
                        if mask in ('', None):
                            raise ValueError('Missing mask')
                        address = str(address) + '/' + str(mask)
                    values.append(str(ipaddress.ip_network(address, strict=False)))
                else:
                    values.append(str(ipaddress.ip_address(address)))
            except ValueError:
                notes.append('Missing/invalid IPv%d address or network mask: %s' % (version, label))
        first = obj.get('ipv%d-address-first' % version)
        last = obj.get('ipv%d-address-last' % version)
        if first or last:
            try:
                begin, end = ipaddress.ip_address(first), ipaddress.ip_address(last)
                if begin.version != end.version or int(begin) > int(end):
                    raise ValueError('Invalid range')
                values.append('%s-%s' % (begin, end))
            except ValueError:
                notes.append('Invalid address range: ' + label)
    if not values:
        values.append('%s: %s' % (kind.upper() or 'OBJECT', label))
        if not notes:
            notes.append('No static IP/network representation: ' + label)
    return values, notes


def service_values(obj):
    kind = obj.get('type', '').lower()
    name = obj.get('name', obj['uid'])
    proto = {'service-tcp': 'TCP', 'service-udp': 'UDP', 'service-sctp': 'SCTP',
             'service-icmp': 'ICMP', 'service-icmp6': 'ICMPv6'}.get(kind)
    if 'application' in kind or 'site' in kind:
        return ['APPLICATION: ' + name] + ['URL: ' + str(x) for x in obj.get('url-list', [])], [
            'Application/URL identification has no fixed TCP/UDP port: ' + name]
    if kind in ('service-rpc', 'service-dce-rpc'):
        program = obj.get('program-number', obj.get('interface-uuid', 'unknown'))
        return [kind.upper() + ': ' + str(program)], ['Dynamic RPC ports: ' + name]
    if not proto:
        raw = str(obj.get('ip-protocol', obj.get('protocol', ''))).upper()
        proto = {'6': 'TCP', '17': 'UDP', '132': 'SCTP', '1': 'ICMP', '58': 'ICMPv6',
                 '47': 'GRE', '50': 'ESP', '51': 'AH'}.get(raw, raw)
    notes = []
    if kind == 'service-other' and proto:
        match = str(obj.get('match', '')).strip()
        return ['IP protocol ' + proto + (' [match=' + match + ']' if match else '')], []
    if proto in ('TCP', 'UDP', 'SCTP'):
        port = str(obj.get('port', '')).strip()
        if not port:
            return ['UNKNOWN PORT: ' + name], ['Service port missing: ' + name]
        result = [x.strip() + '/' + proto for x in re.split('[,;\n]+', port) if x.strip()]
        src = obj.get('source-port')
        if src and str(src) not in ('0-65535', '1-65535', 'Any', 'any'):
            result = [x + ' [src=' + str(src) + ']' for x in result]
        if obj.get('match-by-protocol-signature'):
            notes.append('Protocol signature also applies: ' + name)
        return result, notes
    if proto:
        suffix = ['%s=%s' % (f, obj[f]) for f in ('icmp-type', 'icmp-code', 'match') if f in obj and obj[f] not in ('', None)]
        return [proto + (': ' + ', '.join(suffix) if suffix else '')], notes
    return ['SERVICE: ' + name], ['Protocol/port representation unavailable: ' + name]


def parse_end(value):
    if isinstance(value, str):
        return datetime.fromisoformat(value.replace('Z', '+00:00')).replace(tzinfo=None)
    if not isinstance(value, dict):
        raise ValueError('Missing end')
    if value.get('iso-8601'):
        return parse_end(value['iso-8601'])
    if value.get('date') and value.get('time'):
        for fmt in ('%d-%b-%Y', '%Y-%m-%d', '%Y.%m.%d', '%d.%m.%Y'):
            try:
                day = datetime.strptime(str(value['date']), fmt)
                hour, minute = map(int, value['time'].replace(',', ':').split(':'))
                return day.replace(hour=hour, minute=minute)
            except ValueError:
                pass
    raise ValueError('No end date/time in gateway wall-clock format')


def time_values(obj):
    name = obj.get('name', obj['uid'])
    if obj.get('end-never') is True or name.lower() in ('any', 'anytime'):
        values = ['NEVER']
    else:
        try:
            values = [parse_end(obj.get('end')).strftime('%Y.%m.%d %H:%M')]
        except (ValueError, TypeError, OverflowError):
            return ['UNKNOWN: ' + name], ['End date unavailable: ' + name]
    notes = []
    recurrence, hours = obj.get('recurrence', {}), obj.get('hours-ranges', [])
    if any(x.get('enabled') for x in hours if isinstance(x, dict)) or (recurrence and recurrence != {'pattern': 'Daily'}):
        notes.append('Time schedule also applies (%s): %s' % (name, json.dumps({'recurrence': recurrence, 'hours-ranges': hours}, ensure_ascii=False)))
    return values, notes

class Snapshot:
    def __init__(self, root, allow_incomplete=False):
        self.root = root.resolve()
        self.manifest = json.loads((root / 'manifest.json').read_text(encoding='utf-8-sig'))
        if not isinstance(self.manifest, dict) or self.manifest.get('format') != 'checkpoint-portable-v8':
            raise ValueError('Unsupported snapshot format')
        if not self.manifest.get('complete') and not allow_incomplete:
            raise ValueError('Snapshot incomplete. Inspect manifest.json or explicitly use --allow-incomplete.')
        self.catalog = Catalog()
        self.layers = {x['uid']: x for x in self.manifest['layers']}
        self.root_layers = set()
        self.rules = []
        seen, paths = set(), set()
        pages = defaultdict(list)
        for item in self.manifest['files']:
            path = (self.root / item['path']).resolve()
            if self.root not in path.parents or path in paths:
                raise ValueError('Unsafe/duplicate snapshot path')
            paths.add(path)
            raw = path.read_bytes()
            if hashlib.sha256(raw).hexdigest() != item['sha256']:
                raise ValueError('Checksum mismatch: ' + item['path'])
            data = json.loads(gzip.decompress(raw).decode('utf-8'))
            if item['kind'] == 'metadata':
                self.root_layers.update(refkey(layer) for layer in aslist(data.get('access-layers')) if refkey(layer))
            else:
                self.catalog.ingest(data)
            if 'offset' in item:
                pages[str(path.parent)].append(item)
            if item['kind'] == 'rules':
                layer = item['layer']
                for rule, section in walk_rules(data.get('rulebase', [])):
                    key = layer, rule.get('uid')
                    if not key[1] or key in seen:
                        raise ValueError('Duplicate/missing rule UID in layer ' + layer)
                    seen.add(key)
                    self.rules.append((layer, section, rule))
        for group in pages.values():
            offset, total = 0, group[0]['total']
            for page in sorted(group, key=lambda x: x['offset']):
                if page['offset'] != offset or page['total'] != total or page['end'] < offset:
                    raise ValueError('Page gap/overlap/changed total in snapshot')
                offset = page['end']
            if offset != total and self.manifest.get('complete'):
                raise ValueError('Incomplete page coverage')
        if self.catalog.conflicts:
            raise ValueError('; '.join(sorted(self.catalog.conflicts)))
        if self.manifest.get('complete') and len(self.rules) != self.manifest.get('rule_count'):
            raise ValueError('Rule count does not match manifest')
        if not self.rules:
            raise ValueError('No access rules in snapshot')


def walk_rules(items, section=''):
    for obj in items:
        if obj.get('type') == 'access-rule' or ('source' in obj and 'destination' in obj):
            yield obj, section
        if obj.get('rulebase'):
            yield from walk_rules(obj['rulebase'], obj.get('name', section))


class RuleNumbers:
    """Resolve GUI numbers from parent rules without changing rule identity or rows."""
    def __init__(self, snapshot):
        self.rules = {(layer, rule['uid']): rule for layer, _, rule in snapshot.rules}
        self.parents = defaultdict(dict)
        self.issues = defaultdict(list)
        self.cache = {}
        self.roots = set(getattr(snapshot, 'root_layers', ()))
        layers = set(snapshot.layers)
        # Raw rule links also work with snapshots missing manifest parent metadata.
        for layer, _, rule in snapshot.rules:
            layers.add(layer)
            child = rule.get('inline-layer')
            if child:
                child = refkey(child)
                layers.add(child)
                self.parents[child][(layer, rule['uid'])] = None
        for child, layer in snapshot.layers.items():
            for parent in aslist(layer.get('parents')):
                self.parents.setdefault(child, {})
                if not isinstance(parent, dict) or not parent.get('layer') or not parent.get('rule'):
                    self.issues[child].append('Number: invalid parent link in snapshot for ' + child)
                    continue
                key = (refkey(parent['layer']), refkey(parent['rule']))
                if self.parents[child].get(key) is None:
                    self.parents[child][key] = parent.get('number')
        # Unreferenced layers are roots of the exported context. Package metadata
        # additionally identifies ordered roots that are also used as inline layers.
        self.roots.update(layers - set(self.parents))

    @staticmethod
    def segments(value):
        if type(value) is int and value > 0:
            return (value,)
        if isinstance(value, str) and re.fullmatch(r'[1-9][0-9]*(?:\.[1-9][0-9]*)*', value):
            return tuple(map(int, value.split('.')))
        return None

    def prefixes(self, layer, trail=()):
        if layer in trail or len(trail) >= 100:
            return (), ('Number: inline layer cycle/depth at ' + layer,)
        if layer in self.cache:
            return self.cache[layer]
        paths = [()] if layer in self.roots else []
        notes = list(self.issues.get(layer, ()))
        for (parent_layer, parent_uid), saved_number in self.parents.get(layer, {}).items():
            parent_rule = self.rules.get((parent_layer, parent_uid))
            local = self.segments(parent_rule.get('rule-number')) if parent_rule else None
            if local is None:
                local = self.segments(saved_number)
                if local is not None:
                    notes.append('Number: parent rule unavailable; using manifest number for ' + parent_uid)
            if local is None:
                notes.append('Number: parent rule number unavailable for %s / %s' % (parent_layer, parent_uid))
                continue
            prefixes, errors = self.prefixes(parent_layer, trail + (layer,))
            paths.extend(prefix + local for prefix in prefixes)
            notes.extend(errors)
        result = (tuple(sorted(set(paths))), tuple(unique(notes)))
        if not any('cycle/depth' in note for note in notes):
            self.cache[layer] = result
        return result

    def number(self, layer, rule):
        raw = rule.get('rule-number', '')
        local = self.segments(raw)
        if local is None:
            return raw, ['Number: local rule number missing or invalid']
        prefixes, notes = self.prefixes(layer)
        notes = list(notes)
        if not prefixes:
            return raw, unique(notes + ['Number: full parent path unavailable; showing local rule number'])
        paths = sorted({prefix + local for prefix in prefixes})
        if len(paths) > 1:
            notes.append('Number: shared layer has multiple paths; one row retains all GUI numbers')
        if len(paths) == 1 and prefixes == ((),):
            return raw, unique(notes)
        # Inline numbers are identifiers, never decimals (12.10 must stay 12.10).
        return '\n'.join('.'.join(map(str, path)) for path in paths), unique(notes)


def rule_creation_time(rule):
    """Prefer API wall-clock ISO time; POSIX milliseconds have only UTC context."""
    meta = rule.get('meta-info')
    creation = meta.get('creation-time') if isinstance(meta, dict) else None
    if isinstance(creation, dict):
        iso = creation.get('iso-8601')
        if isinstance(iso, str):
            try:
                parsed = datetime.fromisoformat(iso.replace('Z', '+00:00'))
                if parsed.year >= 1900:
                    return parsed.replace(tzinfo=None), []
            except ValueError:
                pass
        posix = creation.get('posix')
        if type(posix) in (int, float):
            try:
                parsed = datetime.fromtimestamp(posix / 1000, timezone.utc)
                if parsed.year >= 1900:
                    return parsed.replace(tzinfo=None), ['Created: ISO time unavailable; POSIX milliseconds shown in UTC']
            except (ValueError, OverflowError, OSError):
                pass
    return 'N/A', ['Created: creation time missing or invalid in snapshot']


class Report:
    def __init__(self, snapshot, preview):
        self.s = snapshot
        self.c = snapshot.catalog
        self.numbers = RuleNumbers(snapshot)
        self.preview = preview
        self.entries, self.diagnostics = [], []
        self.entry_keys = {}

    def entry(self, key, labels, values, notes):
        if key not in self.entry_keys:
            ident = 'E%06d' % (len(self.entries) + 1)
            self.entry_keys[key] = ident
            self.entries.append({'id': ident, 'objects': labels, 'values': values, 'notes': notes})
        return self.entry_keys[key]

    def explanation(self, refs, mode, negate=False):
        labels = '\n'.join(self.c.label(ref) for ref in refs)
        values, notes = [], []
        for ref in refs:
            expanded, errors = self.c.expand(ref, mode)
            values.extend(expanded)
            notes.extend(errors)
        values, notes = unique(values), unique(notes)
        if not refs:
            values, notes = ['UNKNOWN: empty field'], ['Missing ' + mode + ' field']
        if negate:
            labels = 'NOT (\n' + labels + '\n)'
            values = ['NOT ('] + values + [')']
            notes.append('Negated ' + mode + ' field; NOT applies to the entire set')
        key = (mode, negate, tuple(sorted(refkey(r) for r in refs)))
        ident = self.entry(key, labels, values, notes)
        text = '\n'.join(values[:self.preview])
        if len(values) > self.preview or len(text) > 700:
            text = text[:700] + '\n[Full: %s; values: %d]' % (ident, len(values))
        return labels, text, notes, ident

    def row(self, layer_id, section, rule):
        number, notes = self.numbers.number(layer_id, rule)
        links = {}
        row = [number, rule['uid'], rule.get('name', ''), 'N/A']
        hits = rule.get('hits', {})
        if isinstance(hits, dict) and type(hits.get('value')) is int:
            row[3] = hits['value']
        else:
            notes.append('Hits unavailable; not equivalent to zero')
        for field, mode, position in (('source', 'address', 6), ('destination', 'address', 8), ('service', 'service', 10)):
            labels, text, errors, ident = self.explanation(aslist(rule.get(field)), mode, rule.get(field + '-negate', False))
            row.extend([labels, text])
            notes.extend(errors)
            links[position] = ident
        time_refs = aslist(rule.get('time'))
        values = []
        for ref in time_refs:
            expanded, errors = self.c.expand(ref, 'time')
            values.extend(expanded)
            notes.extend(errors)
        if not time_refs:
            time_value = 'UNKNOWN'
            notes.append('Missing time field')
        elif 'Any' in values or 'NEVER' in values:
            time_value = 'Без срока'
        elif any(x.startswith(('UNKNOWN', 'EMPTY')) for x in values) or not values:
            time_value = 'UNKNOWN'
            notes.append('Cannot establish final expiry of time set')
        else:
            try:
                time_value = max(datetime.strptime(v, '%Y.%m.%d %H:%M') for v in values)
            except ValueError:
                time_value = 'UNKNOWN'
                notes.append('Unsupported time expression')
        if len(time_refs) > 1 or any('members' in self.c.objects.get(self.c.lookup(r), {}) for r in time_refs):
            notes.append('Time is the latest finite expiry of the OR time set; schedules still apply')
        if values:
            time_id = self.entry(('time', tuple(sorted(refkey(r) for r in time_refs))),
                                 '\n'.join(self.c.label(r) for r in time_refs), unique(values), [])
            links[11] = time_id
        row.extend([time_value, rule.get('comments', '')])
        layer = self.s.layers.get(layer_id, {})
        if layer.get('parents'):
            notes.append('Parent rules (OR paths): ' + '; '.join('%s / %s' % (x['layer'], x['rule']) for x in layer['parents']))
        action = self.c.label(rule.get('action', ''))
        if rule.get('inline-layer'):
            action += ' -> ' + self.c.label(rule['inline-layer'])
            notes.append('Inline layer; parent conditions apply')
        if section:
            notes.append('Section: ' + section)
        if not self.s.manifest.get('complete'):
            notes.insert(0, 'INCOMPLETE SNAPSHOT')
        created, creation_notes = rule_creation_time(rule)
        notes.extend(creation_notes)
        row.extend([layer.get('name', layer_id), '\n'.join(layer.get('packages', [])), action,
                    'Yes' if rule.get('enabled', True) else 'No', created, '\n'.join(unique(notes))])
        for index, value in enumerate(row):
            if isinstance(value, str) and (len(value) > min(1200, WIDTHS[index] * self.preview) or value.count('\n') > self.preview + 2):
                ident = links.get(index + 1)
                if ident is None:
                    ident = self.entry(('text', value), HEADERS[index], [value], [])
                short = '\n'.join(value[:int(WIDTHS[index] * 3)].splitlines()[:3])
                row[index] = short + '\n[Full: ' + ident + ']'
                links[index + 1] = ident
        if notes:
            self.diagnostics.append({'layer': layer_id, 'uid': rule['uid'], 'notes': unique(notes)})
        return row, links


def styles_xml():
    fills = ['<fill><patternFill patternType="none"/></fill>', '<fill><patternFill patternType="gray125"/></fill>']
    for dark, light in PALETTE:
        for color in (dark, light):
            fills.append('<fill><patternFill patternType="solid"><fgColor rgb="FF%s"/><bgColor indexed="64"/></patternFill></fill>' % color)
    xfs = ['<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>']
    for group in range(6):
        for header in (True, False):
            xfs.append('<xf numFmtId="0" fontId="%d" fillId="%d" borderId="0" xfId="0" applyFill="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>' % (1 if header else 0, 2 + 2 * group + (0 if header else 1)))
    xfs.append('<xf numFmtId="164" fontId="0" fillId="11" borderId="0" xfId="0" applyFill="1" applyNumberFormat="1" applyAlignment="1"><alignment vertical="top"/></xf>')
    return ('<?xml version="1.0" encoding="UTF-8"?><styleSheet xmlns="%s">' % NS +
            '<numFmts count="1"><numFmt numFmtId="164" formatCode="yyyy.mm.dd hh:mm"/></numFmts>' +
            '<fonts count="2"><font><sz val="10"/><color rgb="FF20252B"/><name val="Calibri"/></font><font><b/><sz val="10"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font></fonts>' +
            '<fills count="%d">%s</fills>' % (len(fills), ''.join(fills)) +
            '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>' +
            '<cellXfs count="%d">%s</cellXfs>' % (len(xfs), ''.join(xfs)) +
            '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>')


def write_xlsx(path, sheets):
    if any(len(rows) > 1048575 for _, _, rows, _, _, _ in sheets):
        raise ValueError('Excel sheet row limit exceeded')
    with ZipFile(path, 'w', ZIP_DEFLATED, compresslevel=6) as z:
        types = ''.join('<Override PartName="/xl/worksheets/sheet%d.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' % i for i in range(1, len(sheets) + 1))
        z.writestr('[Content_Types].xml', '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>' + types + '</Types>')
        z.writestr('_rels/.rels', '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="%s/officeDocument" Target="xl/workbook.xml"/></Relationships>' % RNS)
        z.writestr('xl/workbook.xml', '<workbook xmlns="%s" xmlns:r="%s"><bookViews><workbookView/></bookViews><sheets>%s</sheets></workbook>' % (NS, RNS, ''.join('<sheet name=%s sheetId="%d" r:id="rId%d"/>' % (quoteattr(s[0]), i, i) for i, s in enumerate(sheets, 1))))
        z.writestr('xl/_rels/workbook.xml.rels', '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' + ''.join('<Relationship Id="rId%d" Type="%s/worksheet" Target="worksheets/sheet%d.xml"/>' % (i, RNS, i) for i in range(1, len(sheets) + 1)) + '<Relationship Id="rId%d" Type="%s/styles" Target="styles.xml"/></Relationships>' % (len(sheets) + 1, RNS))
        z.writestr('xl/styles.xml', styles_xml())
        for sheet_index, (name, headers, rows, widths, groups, links) in enumerate(sheets, 1):
            extent = 'A1:%s%d' % (column(len(headers)), len(rows) + 1)
            with z.open('xl/worksheets/sheet%d.xml' % sheet_index, 'w') as out:
                def emit(text):
                    out.write(text.encode('utf-8'))
                emit('<worksheet xmlns="%s"><dimension ref="%s"/><sheetViews><sheetView workbookViewId="0" showGridLines="0"><pane xSplit="2" ySplit="1" topLeftCell="C2" activePane="bottomRight" state="frozen"/><selection pane="bottomRight" activeCell="C2" sqref="C2"/></sheetView></sheetViews><sheetFormatPr defaultRowHeight="20"/><cols>' % (NS, extent))
                for i, width in enumerate(widths, 1):
                    emit('<col min="%d" max="%d" width="%s" customWidth="1"/>' % (i, i, width))
                emit('</cols><sheetData>')
                for r in range(1, len(rows) + 2):
                    values = headers if r == 1 else rows[r - 2]
                    visual_lines = max(sum(max(1, math.ceil(len(line) / max(1, width - 1))) for line in str(v).split('\n')) for v, width in zip(values, widths))
                    height = 32 if r == 1 else min(110, max(21, 15 * visual_lines + 6))
                    emit('<row r="%d" ht="%d" customHeight="1">' % (r, height))
                    for c, value in enumerate(values, 1):
                        style = 1 + 2 * groups[c - 1] + (0 if r == 1 else 1)
                        addr = column(c) + str(r)
                        if isinstance(value, datetime):
                            serial = (value - datetime(1899, 12, 30)) / timedelta(days=1)
                            emit('<c r="%s" s="13"><v>%.10f</v></c>' % (addr, serial))
                        elif type(value) in (int, float):
                            emit('<c r="%s" s="%d"><v>%s</v></c>' % (addr, style, value))
                        else:
                            if len(str(value).encode('utf-16-le', errors='replace')) // 2 > 32767:
                                raise ValueError('Unsplit long cell ' + name + '!' + addr)
                            emit('<c r="%s" s="%d" t="inlineStr"><is><t xml:space="preserve">%s</t></is></c>' % (addr, style, xml_text(value)))
                    emit('</row>')
                emit('</sheetData><autoFilter ref="%s"/>' % extent)
                if links:
                    emit('<hyperlinks>')
                    for addr, location in links.items():
                        emit('<hyperlink ref=%s location=%s display="Open full value"/>' % (quoteattr(addr), quoteattr(location)))
                    emit('</hyperlinks>')
                emit('</worksheet>')

def snapshot_filename_date(snapshot):
    """Keep the collection's calendar date, independent of export time/PC timezone."""
    for fmt in SNAPSHOT_NAME_FORMATS:
        try:
            return datetime.strptime(snapshot.root.name, fmt).strftime('%Y.%m.%d')
        except ValueError:
            pass
    started = snapshot.manifest.get('started')
    if isinstance(started, str):
        try:
            return datetime.fromisoformat(started.replace('Z', '+00:00')).strftime('%Y.%m.%d')
        except ValueError:
            pass
    return None


def build(args):
    snapshot = Snapshot(args.snapshot, args.allow_incomplete)
    report = Report(snapshot, args.preview_lines)
    date = snapshot_filename_date(snapshot)
    if date is None:
        date = 'undated'
        print('WARNING: snapshot date unavailable; XLSX filenames use undated_CP_export_NNN.xlsx', flush=True)
    target = args.output / datetime.now().strftime('report-%Y%m%d-%H%M%S-%f')
    target.mkdir(parents=True)
    produced = []
    try:
        for start in range(0, len(snapshot.rules), args.rows_per_file):
            records, pending_links = [], []
            for layer, section, rule in snapshot.rules[start:start + args.rows_per_file]:
                row, links = report.row(layer, section, rule)
                records.append(row)
                pending_links.append(links)
            wanted = {v for links in pending_links for v in links.values()}
            detail_sheets, addresses = [], {}
            detail_rows = []
            detail_index = 1

            def append_detail(row):
                nonlocal detail_index, detail_rows
                if len(detail_rows) >= 1000000:
                    detail_sheets.append(detail_sheet(detail_index, detail_rows))
                    detail_index += 1
                    detail_rows = []
                location = "'Details_%d'!A%d" % (detail_index, len(detail_rows) + 2)
                detail_rows.append(row)
                return location

            for ident in sorted(wanted):
                entry = report.entries[int(ident[1:]) - 1]
                first = True
                for value in entry['values']:
                    for part in (list(chunks(value)) or ['']):
                        labels = entry['objects'] if first else ''
                        notes = '\n'.join(entry['notes']) if first else ''
                        location = append_detail([ident, labels[:1000], part, notes[:1000]])
                        addresses.setdefault(ident, location)
                        if first:
                            for field, text in (('Objects', labels), ('Notes', notes)):
                                if len(text) > 1000:
                                    for chunk in chunks(text):
                                        append_detail([ident, field, chunk, 'Continuation'])
                        first = False
            if detail_rows:
                detail_sheets.append(detail_sheet(detail_index, detail_rows))
            hyperlinks = {column(c) + str(r): addresses[ident]
                          for r, links in enumerate(pending_links, 2) for c, ident in links.items() if ident in addresses}
            meta = snapshot.manifest
            info = [['Domain', meta.get('domain', {}).get('name') or meta.get('source', {}).get('domain_label', '')],
                    ['Snapshot started', meta.get('started', '')],
                    ['Collection scope', json.dumps(meta.get('scope', {}), ensure_ascii=False)],
                    ['Snapshot complete', 'Yes' if meta['complete'] else 'NO — INCOMPLETE DATA'],
                    ['Rules in this file', len(records)], ['Rules in snapshot', len(snapshot.rules)],
                    ['Hits from', meta['hits']['from']], ['Hits to', meta['hits']['to']],
                    ['Hits target', meta['hits']['target']],
                    ['Time zone', 'Configured gateway wall-clock time; no conversion to workstation time zone'],
                    ['Created', 'Rule meta-info.creation-time; API ISO wall-clock time, no workstation conversion. POSIX-only fallback is UTC and marked in Notes. N/A means missing/invalid snapshot data.'],
                    ['Explain', 'Click Explain to open full list. NOT and INCLUDE/EXCEPT preserve original expressions.'],
                    ['Time', 'Latest expiry for OR time groups. Без срока = unbounded. UNKNOWN = missing data.'],
                    ['Row height', 'Bounded to 110 pt. Formula bar shows the cell; full Explain is in Details.'],
                    ['Context', 'Inline Number uses parent-rule paths (12.3, 12.3.2). Shared layers may have multiple paths. Parent conditions apply.'],
                    ['Errors', '\n'.join(meta.get('errors', [])) or 'None']]
            info = [[key, part] for key, value in info for part in (list(chunks(str(value))) or [''])]
            filename = '%s_CP_export_%03d.xlsx' % (date, start // args.rows_per_file + 1)
            temp = target / (filename + '.tmp')
            write_xlsx(temp, [('Rules', HEADERS, records, WIDTHS, GROUPS, hyperlinks)] + detail_sheets +
                       [('Info', ['Parameter', 'Value'], info, [28, 95], [5, 5], {})])
            temp.replace(target / filename)
            produced.append(filename)
            print('%s: %d rules, %d unique explanations' % (filename, len(records), len(wanted)), flush=True)
        with gzip.open(target / 'explanations.jsonl.gz', 'wt', encoding='utf-8') as out:
            for entry in report.entries:
                out.write(json.dumps(entry, ensure_ascii=False) + '\n')
        with gzip.open(target / 'diagnostics.jsonl.gz', 'wt', encoding='utf-8') as out:
            for row in report.diagnostics:
                out.write(json.dumps(row, ensure_ascii=False) + '\n')
        summary = {'complete': snapshot.manifest['complete'], 'rule_count': len(snapshot.rules),
                   'objects': len(snapshot.catalog.objects), 'workbooks': produced,
                   'explanations': len(report.entries), 'rules_with_notes': len(report.diagnostics)}
        (target / 'report.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding='utf-8')
        print('Result: ' + str(target))
        return 0
    except Exception:
        (target / 'FAILED.txt').write_text('Report generation failed; do not use partial output.\n', encoding='utf-8')
        raise


def detail_sheet(index, rows):
    return ('Details_%d' % index, ['Explain ID', 'Objects / field', 'Value', 'Notes'], rows,
            [16, 36, 65, 70], [0, 5, 5, 5], {})


def snapshot_date(path):
    """Use collection start time, so copying/touching a snapshot cannot make it newer."""
    manifest = path / 'manifest.json'
    try:
        data = json.loads(manifest.read_text(encoding='utf-8-sig'))
        started = data.get('started') if isinstance(data, dict) else None
    except (ValueError, UnicodeError):
        # Keep a malformed but dated latest snapshot in the selection. Snapshot
        # validation must report its error instead of silently choosing an older one.
        started = None
    if isinstance(started, str):
        try:
            return datetime.fromisoformat(started.replace('Z', '+00:00')).astimezone(timezone.utc)
        except ValueError:
            pass
    for fmt in SNAPSHOT_NAME_FORMATS:
        try:
            return datetime.strptime(path.name, fmt).astimezone(timezone.utc)
        except ValueError:
            pass
    raise ValueError('Cannot determine snapshot date: %s; select it explicitly with --snapshot' % path)


def latest_snapshot(directory):
    directory = directory.resolve()
    if not directory.is_dir():
        raise ValueError('Snapshots directory not found: %s; use --snapshot PATH or --snapshots-dir DIR' % directory)
    candidates = [(snapshot_date(path), path.resolve()) for path in directory.iterdir()
                  if path.is_dir() and (path / 'manifest.json').is_file()]
    if not candidates:
        raise ValueError('No snapshots with manifest.json found in %s; use --snapshot PATH or --snapshots-dir DIR' % directory)
    return max(candidates, key=lambda item: (item[0], item[1].name.casefold(), str(item[1])))[1]


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--snapshot', type=Path, help='Snapshot path; default: latest snapshot in --snapshots-dir')
    p.add_argument('--snapshots-dir', type=Path, default=BASE / 'snapshots',
                   help='Directory searched when --snapshot is omitted (default: snapshots next to this script)')
    p.add_argument('--output', type=Path, default=Path('result'))
    p.add_argument('--rows-per-file', type=int, default=5000)
    p.add_argument('--preview-lines', type=int, default=6)
    p.add_argument('--allow-incomplete', action='store_true')
    args = p.parse_args(argv)
    if not 1 <= args.rows_per_file <= 100000 or not 1 <= args.preview_lines <= 30:
        p.error('rows-per-file: 1..100000; preview-lines: 1..30')
    try:
        if args.snapshot is None:
            args.snapshot = latest_snapshot(args.snapshots_dir)
            print('Auto-selected snapshot: ' + str(args.snapshot), flush=True)
        else:
            args.snapshot = args.snapshot.resolve()
            print('Snapshot: ' + str(args.snapshot), flush=True)
        return build(args)
    except (ValueError, OSError, KeyError, TypeError) as exc:
        print('ERROR: ' + str(exc), file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
