"""Offline regression tests, no Check Point server or third-party packages."""
import argparse
import contextlib
import io
import os
import copy
import gzip
import hashlib
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile
import xml.etree.ElementTree as ET

import build_report as b
import collect_checkpoint as c


def uid(number):
    return '00000000-0000-0000-0000-%012d' % number


def fixture_objects():
    return [
        {'uid': uid(1), 'name': 'LAN', 'type': 'network', 'subnet4': '10.20.30.0', 'subnet-mask': '255.255.255.0'},
        {'uid': uid(2), 'name': 'Server', 'type': 'host', 'ipv4-address': '192.0.2.10'},
        {'uid': uid(3), 'name': 'Web', 'type': 'service-tcp', 'port': '443,8000-8010'},
        {'uid': uid(4), 'name': 'DNS', 'type': 'service-udp', 'port': '53'},
        {'uid': uid(5), 'name': 'Apps', 'type': 'service-group', 'members': [uid(3), uid(4)]},
        {'uid': uid(6), 'name': 'Expires', 'type': 'time', 'end-never': False,
         'end': {'iso-8601': '2026-12-31T21:00:00+03:00'}},
        {'uid': uid(7), 'name': 'Any', 'type': 'CpmiAnyObject'},
        {'uid': uid(8), 'name': 'Accept', 'type': 'RulebaseAction'},
        {'uid': uid(9), 'name': 'Sources', 'type': 'group', 'members': [uid(1), uid(2), uid(1)]},
        {'uid': uid(10), 'name': 'V6', 'type': 'network', 'subnet6': '2001:db8::', 'mask-length6': 64},
        {'uid': uid(11), 'name': 'Range', 'type': 'address-range', 'ipv4-address-first': '198.51.100.1', 'ipv4-address-last': '198.51.100.20'},
        {'uid': uid(12), 'name': 'Exclude', 'type': 'group-with-exclusion', 'include': uid(9), 'except': uid(2)},
    ]


def fixture_rule(number=1):
    return {'uid': uid(100 + number), 'type': 'access-rule', 'rule-number': number,
            'name': 'Temporary HTTPS', 'source': [uid(9)], 'destination': [uid(2)],
            'service': [uid(5)], 'time': [uid(6)], 'hits': {'value': 0},
            'comments': '=literal comment', 'enabled': True, 'action': uid(8)}


def snapshot(root, rules=None, objects=None):
    root.mkdir(parents=True, exist_ok=True)
    rule_list = rules or [fixture_rule()]
    data = {'from': 1, 'to': len(rule_list), 'total': len(rule_list), 'rulebase': rule_list,
            'objects-dictionary': objects or fixture_objects()}
    path = root / 'rules.json.gz'
    with gzip.open(path, 'wt', encoding='utf-8') as out:
        json.dump(data, out)
    manifest = {'format': 'checkpoint-portable-v8', 'complete': True, 'errors': [],
                'started': '2026-11-17T12:00:00+00:00',
                'files': [{'path': path.name, 'kind': 'rules', 'layer': uid(99), 'offset': 0,
                           'end': len(rule_list), 'total': len(rule_list),
                           'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}],
                'layers': [{'uid': uid(99), 'name': 'Network', 'packages': ['Office']}],
                'rule_count': len(rule_list), 'hits': {'from': '2026-01-01', 'to': '2026-11-17T12:00', 'target': 'cluster'}}
    (root / 'manifest.json').write_text(json.dumps(manifest), encoding='utf-8')
    return root


def layered_snapshot(root, layer_rules, metadata_parents=None, ordered_roots=None):
    root.mkdir(parents=True, exist_ok=True)
    manifest = {'format': 'checkpoint-portable-v8', 'complete': True, 'errors': [],
                'started': '2026-11-17T12:00:00+00:00',
                'files': [], 'layers': [], 'rule_count': sum(len(v) for v in layer_rules.values()),
                'hits': {'from': '2026-01-01', 'to': '2026-11-27T12:00', 'target': 'cluster'}}
    def store(name, data, item):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with gzip.open(path, 'wt', encoding='utf-8') as out:
            json.dump(data, out)
        manifest['files'].append({'path': name, 'sha256': hashlib.sha256(path.read_bytes()).hexdigest(), **item})
    for layer, rules in layer_rules.items():
        info = {'uid': layer, 'name': layer, 'packages': ['Office']}
        if metadata_parents and layer in metadata_parents:
            info['parents'] = metadata_parents[layer]
        manifest['layers'].append(info)
        store('rules/' + layer + '/000000000.json.gz', {'from': 1, 'to': len(rules), 'total': len(rules),
                                  'rulebase': rules, 'objects-dictionary': fixture_objects()},
              {'kind': 'rules', 'layer': layer, 'offset': 0, 'end': len(rules), 'total': len(rules)})
    if ordered_roots is not None:
        store('package.json.gz', {'access-layers': [{'uid': layer} for layer in ordered_roots]},
              {'kind': 'metadata'})
    (root / 'manifest.json').write_text(json.dumps(manifest), encoding='utf-8')
    return root


class InlineNumberTests(unittest.TestCase):
    ROOT, CHILD, GRANDCHILD = uid(90), uid(91), uid(92)

    def test_existing_snapshot_without_parent_metadata_uses_raw_rule_links(self):
        parent, child = fixture_rule(12), fixture_rule(3)
        parent['inline-layer'] = self.CHILD
        with tempfile.TemporaryDirectory() as temp:
            snap = b.Snapshot(layered_snapshot(Path(temp), {self.ROOT: [parent], self.CHILD: [child]}))
            report = b.Report(snap, 6)
            self.assertEqual(report.row(self.ROOT, '', parent)[0][0], 12)
            row = report.row(self.CHILD, '', child)[0]
            self.assertEqual(row[0], '12.3')
            self.assertEqual(row[1], child['uid'])
            self.assertEqual(len(snap.rules), 2)

    def test_nested_inline_numbers_are_full_paths(self):
        parent, child, grandchild = fixture_rule(12), fixture_rule(3), fixture_rule(2)
        parent['inline-layer'] = {'uid': self.CHILD, 'name': 'Inline'}
        child['inline-layer'] = self.GRANDCHILD
        with tempfile.TemporaryDirectory() as temp:
            snap = b.Snapshot(layered_snapshot(Path(temp), {self.ROOT: [parent], self.CHILD: [child], self.GRANDCHILD: [grandchild]}))
            report = b.Report(snap, 6)
            self.assertEqual(report.row(self.CHILD, '', child)[0][0], '12.3')
            self.assertEqual(report.row(self.GRANDCHILD, '', grandchild)[0][0], '12.3.2')

    def test_shared_layer_keeps_all_parent_paths_in_one_row(self):
        first, second, child = fixture_rule(12), fixture_rule(20), fixture_rule(3)
        first['inline-layer'] = second['inline-layer'] = self.CHILD
        with tempfile.TemporaryDirectory() as temp:
            snap = b.Snapshot(layered_snapshot(Path(temp), {self.ROOT: [first, second], self.CHILD: [child]}))
            row = b.Report(snap, 6).row(self.CHILD, '', child)[0]
            self.assertEqual(row[0], '12.3\n20.3')
            self.assertIn('multiple paths', row[-1])
            self.assertEqual(len(snap.rules), 3)

    def test_distinct_ordered_layers_keep_local_numbers(self):
        first, second = fixture_rule(12), fixture_rule(3)
        with tempfile.TemporaryDirectory() as temp:
            snap = b.Snapshot(layered_snapshot(Path(temp), {self.ROOT: [first], self.CHILD: [second]}))
            report = b.Report(snap, 6)
            self.assertEqual(report.row(self.ROOT, '', first)[0][0], 12)
            self.assertEqual(report.row(self.CHILD, '', second)[0][0], 3)

    def test_package_metadata_preserves_a_layer_used_as_ordered_and_inline(self):
        parent, child = fixture_rule(12), fixture_rule(3)
        parent['inline-layer'] = self.CHILD
        with tempfile.TemporaryDirectory() as temp:
            snap = b.Snapshot(layered_snapshot(Path(temp), {self.ROOT: [parent], self.CHILD: [child]},
                                               ordered_roots=[self.ROOT, self.CHILD]))
            self.assertEqual(b.Report(snap, 6).row(self.CHILD, '', child)[0][0], '3\n12.3')

    def test_nested_shared_prefixes_are_combined(self):
        first, second, child, grandchild = fixture_rule(2), fixture_rule(12), fixture_rule(3), fixture_rule(10)
        first['inline-layer'] = second['inline-layer'] = self.CHILD
        child['inline-layer'] = self.GRANDCHILD
        with tempfile.TemporaryDirectory() as temp:
            snap = b.Snapshot(layered_snapshot(Path(temp), {self.ROOT: [first, second], self.CHILD: [child], self.GRANDCHILD: [grandchild]}))
            self.assertEqual(b.Report(snap, 6).row(self.GRANDCHILD, '', grandchild)[0][0], '2.3.10\n12.3.10')

    def test_parent_metadata_and_raw_link_are_deduplicated(self):
        parent, child = fixture_rule(12), fixture_rule(3)
        parent['inline-layer'] = self.CHILD
        edge = {'layer': self.ROOT, 'rule': parent['uid'], 'number': 12}
        with tempfile.TemporaryDirectory() as temp:
            snap = b.Snapshot(layered_snapshot(Path(temp), {self.ROOT: [parent], self.CHILD: [child]},
                                               metadata_parents={self.CHILD: [edge, edge]}))
            self.assertEqual(b.Report(snap, 6).row(self.CHILD, '', child)[0][0], '12.3')

    def test_missing_parent_number_is_not_invented(self):
        child = fixture_rule(3)
        with tempfile.TemporaryDirectory() as temp:
            snap = b.Snapshot(layered_snapshot(Path(temp), {self.CHILD: [child]}, metadata_parents={
                self.CHILD: [{'layer': self.ROOT, 'rule': uid(999)}]}))
            report = b.Report(snap, 6)
            row = report.row(self.CHILD, '', child)[0]
            self.assertEqual(row[0], 3)
            self.assertTrue(any('full parent path unavailable' in note for note in report.diagnostics[-1]['notes']))

    def test_saved_parent_number_is_a_marked_fallback(self):
        child = fixture_rule(3)
        with tempfile.TemporaryDirectory() as temp:
            snap = b.Snapshot(layered_snapshot(Path(temp), {self.CHILD: [child]}, metadata_parents={
                self.CHILD: [{'layer': self.ROOT, 'rule': uid(999), 'number': 12}]}, ordered_roots=[self.ROOT]))
            row = b.Report(snap, 6).row(self.CHILD, '', child)[0]
            self.assertEqual(row[0], '12.3')
            self.assertIn('parent rule unavailable', row[-1])

    def test_manifest_number_does_not_invent_an_unknown_ancestor_root(self):
        child = fixture_rule(3)
        with tempfile.TemporaryDirectory() as temp:
            snap = b.Snapshot(layered_snapshot(Path(temp), {self.CHILD: [child]}, metadata_parents={
                self.CHILD: [{'layer': self.ROOT, 'rule': uid(999), 'number': 12}]}))
            report = b.Report(snap, 6)
            self.assertEqual(report.row(self.CHILD, '', child)[0][0], 3)
            self.assertTrue(any('full parent path unavailable' in note for note in report.diagnostics[-1]['notes']))

    def test_cycles_do_not_hang_or_create_fake_full_numbers(self):
        first, second = fixture_rule(12), fixture_rule(3)
        first['inline-layer'] = self.CHILD
        second['inline-layer'] = self.ROOT
        with tempfile.TemporaryDirectory() as temp:
            snap = b.Snapshot(layered_snapshot(Path(temp), {self.ROOT: [first], self.CHILD: [second]}))
            row = b.Report(snap, 6).row(self.CHILD, '', second)[0]
            self.assertEqual(row[0], 3)
            self.assertIn('cycle/depth', row[-1])

    def test_section_headers_are_not_number_prefixes(self):
        rule = fixture_rule(3)
        with tempfile.TemporaryDirectory() as temp:
            snap = b.Snapshot(layered_snapshot(Path(temp), {self.ROOT: [rule]}))
            self.assertEqual(b.Report(snap, 6).row(self.ROOT, 'Section 99', rule)[0][0], 3)

    def test_workbook_keeps_dotted_numbers_as_text_and_rule_count(self):
        parent, child = fixture_rule(12), fixture_rule(10)
        parent['inline-layer'] = self.CHILD
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            snap = layered_snapshot(root / 'snapshot', {self.ROOT: [parent], self.CHILD: [child]})
            with contextlib.redirect_stdout(io.StringIO()):
                b.build(argparse.Namespace(snapshot=snap, allow_incomplete=False, output=root / 'out',
                                          preview_lines=6, rows_per_file=10000))
            folder = next((root / 'out').iterdir())
            with ZipFile(folder / '2026.11.17_CP_export_001.xlsx') as z:
                sheet = ET.fromstring(z.read('xl/worksheets/sheet1.xml'))
                ns = {'m': b.NS}
                cell = sheet.find('.//m:c[@r="A3"]', ns)
                self.assertEqual(cell.get('t'), 'inlineStr')
                self.assertEqual(cell.find('m:is/m:t', ns).text, '12.10')
                self.assertEqual(sheet.find('.//m:c[@r="B3"]/m:is/m:t', ns).text, child['uid'])
                self.assertEqual(len(sheet.findall('m:sheetData/m:row', ns)), 3)
            self.assertEqual(json.loads((folder / 'report.json').read_text())['rule_count'], 2)


class LatestSnapshotTests(unittest.TestCase):
    def dated(self, parent, name, started, complete=True, rule_number=1):
        path = snapshot(parent / name, rules=[fixture_rule(rule_number)])
        manifest = json.loads((path / 'manifest.json').read_text(encoding='utf-8'))
        if started is not None:
            manifest['started'] = started
        else:
            manifest.pop('started', None)
        manifest['complete'] = complete
        (path / 'manifest.json').write_text(json.dumps(manifest), encoding='utf-8')
        return path.resolve()

    def test_latest_uses_collection_date_not_copy_modification_time(self):
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp)
            old = self.dated(parent, 'snapshot-20261201-120000-000000', '2026-12-01T12:00:00Z')
            new = self.dated(parent, 'snapshot-20261203-120000-000000', '2026-12-03T12:00:00Z')
            os.utime(old, (2000000000, 2000000000))
            os.utime(old / 'manifest.json', (2000000000, 2000000000))
            (parent / 'snapshot-20991231-235959-000000').mkdir()
            self.assertEqual(b.latest_snapshot(parent), new)

    def test_manifest_dates_are_compared_with_time_zones(self):
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp)
            self.dated(parent, 'snapshot-20261203-150000-000000', '2026-12-03T15:00:00+03:00')
            later = self.dated(parent, 'renamed-snapshot', '2026-12-03T13:00:00Z')
            self.assertEqual(b.latest_snapshot(parent), later)
            self.assertEqual(b.snapshot_date(later), datetime(2026, 12, 3, 13, tzinfo=timezone.utc))

    def test_missing_or_invalid_started_falls_back_to_folder_date(self):
        for started in (None, 'invalid-date'):
            with self.subTest(started=started), tempfile.TemporaryDirectory() as temp:
                parent = Path(temp)
                self.dated(parent, 'snapshot-20261201-120000', started)
                newer = self.dated(parent, 'snapshot-20261203-120000-000001', started)
                self.assertEqual(b.latest_snapshot(parent), newer)

    def test_missing_directory_and_no_snapshot_have_clear_errors(self):
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp)
            with self.assertRaisesRegex(ValueError, 'Snapshots directory not found'):
                b.latest_snapshot(parent / 'absent')
            with self.assertRaisesRegex(ValueError, 'No snapshots with manifest.json'):
                b.latest_snapshot(parent)
            output = io.StringIO()
            with contextlib.redirect_stderr(output):
                self.assertEqual(b.main(['--snapshots-dir', str(parent)]), 2)
            self.assertIn('--snapshot PATH', output.getvalue())

    def test_explicit_snapshot_has_priority_and_does_not_scan(self):
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp)
            old = self.dated(parent, 'old', '2026-12-01T12:00:00Z')
            self.dated(parent, 'new', '2026-12-03T12:00:00Z')
            with patch.object(b, 'latest_snapshot', side_effect=AssertionError('must not scan')) as choose, \
                    patch.object(b, 'build', return_value=0) as build, contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(b.main(['--snapshot', str(old), '--snapshots-dir', str(parent)]), 0)
            choose.assert_not_called()
            self.assertEqual(build.call_args.args[0].snapshot, old)

    def test_no_snapshot_flag_uses_snapshots_next_to_script(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            selected = self.dated(base / 'snapshots', 'latest', '2026-12-03T12:00:00Z')
            output = io.StringIO()
            with patch.object(b, 'BASE', base), patch.object(b, 'build', return_value=0) as build, \
                    contextlib.redirect_stdout(output):
                self.assertEqual(b.main([]), 0)
            self.assertEqual(build.call_args.args[0].snapshot, selected)
            self.assertIn('Auto-selected snapshot: ' + str(selected), output.getvalue())

    def test_latest_incomplete_is_not_replaced_by_older_complete_snapshot(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            parent = base / 'snapshots'
            self.dated(parent, 'old', '2026-12-01T12:00:00Z', rule_number=1)
            selected = self.dated(parent, 'new', '2026-12-03T12:00:00Z', complete=False, rule_number=2)
            arguments = ['--snapshots-dir', str(parent), '--output', str(base / 'result'), '--rows-per-file', '10000']
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                self.assertEqual(b.main(arguments), 2)
            self.assertIn(str(selected), stdout.getvalue())
            self.assertIn('Snapshot incomplete', stderr.getvalue())
            self.assertFalse((base / 'result').exists())
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(b.main(arguments + ['--allow-incomplete']), 0)
            result = next((base / 'result').iterdir())
            self.assertFalse(json.loads((result / 'report.json').read_text())['complete'])
            with ZipFile(result / '2026.12.03_CP_export_001.xlsx') as z:
                sheet = ET.fromstring(z.read('xl/worksheets/sheet1.xml'))
                ns = {'m': b.NS}
                self.assertEqual(sheet.find('.//m:c[@r="B2"]/m:is/m:t', ns).text, fixture_rule(2)['uid'])
                self.assertIn('INCOMPLETE SNAPSHOT', z.read('xl/worksheets/sheet1.xml').decode('utf-8'))

    def test_corrupt_latest_manifest_is_not_silently_skipped(self):
        for content in ('{broken', '[]', 'null'):
            with self.subTest(content=content), tempfile.TemporaryDirectory() as temp:
                parent = Path(temp)
                self.dated(parent, 'snapshot-20260101-120000-000000', '2026-01-01T12:00:00Z')
                bad = parent / 'snapshot-20261203-120000-000000'
                bad.mkdir()
                (bad / 'manifest.json').write_text(content, encoding='utf-8')
                self.assertEqual(b.latest_snapshot(parent), bad.resolve())
                output = io.StringIO()
                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                    self.assertEqual(b.main(['--snapshots-dir', str(parent)]), 2)
                self.assertIn(str(bad.resolve()), output.getvalue())

    def test_snapshot_without_any_date_requires_explicit_selection(self):
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp)
            self.dated(parent, 'undated', None)
            with self.assertRaisesRegex(ValueError, 'select it explicitly with --snapshot'):
                b.latest_snapshot(parent)


class ResolutionTests(unittest.TestCase):
    def setUp(self):
        self.cat = b.Catalog()
        self.cat.ingest(fixture_objects())

    def test_network_masks_ipv6_ranges_and_deduplication(self):
        values, notes = self.cat.expand(uid(9), 'address')
        self.assertEqual(set(values), {'10.20.30.0/24', '192.0.2.10'})
        self.assertFalse(notes)
        self.assertEqual(self.cat.expand(uid(10), 'address')[0], ('2001:db8::/64',))
        self.assertEqual(self.cat.expand(uid(11), 'address')[0], ('198.51.100.1-198.51.100.20',))

    def test_services_and_nested_groups(self):
        self.assertEqual(set(self.cat.expand(uid(5), 'service')[0]), {'443/TCP', '8000-8010/TCP', '53/UDP'})
        self.cat.ingest({'uid': uid(20), 'type': 'service-group', 'name': 'Nested', 'members': [uid(5)]})
        self.assertEqual(set(self.cat.expand(uid(20), 'service')[0]), {'443/TCP', '8000-8010/TCP', '53/UDP'})

    def test_missing_mask_never_becomes_host(self):
        self.cat.ingest({'uid': uid(21), 'name': 'Bad', 'type': 'network', 'subnet4': '10.0.0.0'})
        values, notes = self.cat.expand(uid(21), 'address')
        self.assertNotIn('10.0.0.0', values)
        self.assertTrue(any('mask' in n for n in notes))

    def test_enriched_exclusion_references_are_not_conflicts(self):
        self.cat.ingest({'uid': uid(12), 'name': 'Exclude', 'type': 'group-with-exclusion',
                         'include': {'uid': uid(9), 'name': 'Sources', 'type': 'group'},
                         'except': {'uid': uid(2), 'name': 'Server', 'type': 'host'}})
        self.assertFalse(self.cat.conflicts)
        self.cat.ingest({'uid': uid(1), 'subnet-mask': '255.255.0.0'})
        self.assertTrue(self.cat.conflicts)

    def test_cycle_and_unknown_not_silent(self):
        self.cat.ingest([{'uid': uid(22), 'name': 'Loop', 'type': 'group', 'members': [uid(22)]}])
        self.assertTrue(any('cycle' in n for n in self.cat.expand(uid(22), 'address')[1]))
        self.assertTrue(self.cat.expand(uid(999), 'service')[1])

    def test_exclusion_is_expression_not_union(self):
        values, notes = self.cat.expand(uid(12), 'address')
        self.assertIn('EXCEPT: 192.0.2.10', values)
        self.assertIn('INCLUDE: 10.20.30.0/24', values)
        self.assertTrue(notes)

    def test_time_date_time_and_wall_clock(self):
        self.assertEqual(self.cat.expand(uid(6), 'time')[0], ('2026.12.31 21:00',))
        self.assertEqual(b.parse_end({'date': '31-Dec-2026', 'time': '21:00'}), datetime(2026, 12, 31, 21))
        self.assertEqual(b.time_values({'uid': 't', 'name': 'forever', 'end-never': True})[0], ['NEVER'])
        self.assertTrue(b.time_values({'uid': 't', 'name': 'bad'})[1])

    def test_icmp_rpc_application_and_source_port(self):
        self.assertEqual(b.service_values({'uid': 's', 'type': 'service-icmp', 'icmp-type': 8})[0], ['ICMP: icmp-type=8'])
        self.assertIn('src=1024-65535', b.service_values({'uid': 's', 'type': 'service-tcp', 'port': '443', 'source-port': '1024-65535'})[0][0])
        self.assertTrue(b.service_values({'uid': 'a', 'name': 'App', 'type': 'application-site'})[1])
        self.assertEqual(b.service_values({'uid': 'o', 'type': 'service-other', 'ip-protocol': 6, 'match': 'tcp'}), (['IP protocol TCP [match=tcp]'], []))
        self.assertTrue(b.service_values({'uid': 'r', 'name': 'RPC', 'type': 'service-rpc'})[1])


class ExportFilenameTests(unittest.TestCase):
    def test_split_filenames_use_snapshot_folder_date_and_match_summary(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            snap = snapshot(base / 'snapshot-20261117-003000-123456',
                            rules=[fixture_rule(1), fixture_rule(2)])
            manifest = json.loads((snap / 'manifest.json').read_text(encoding='utf-8'))
            # Local collection date is Nov 17 even though the stored UTC time is Nov 16.
            manifest['started'] = '2026-11-16T21:30:00+00:00'
            (snap / 'manifest.json').write_text(json.dumps(manifest), encoding='utf-8')
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(b.build(argparse.Namespace(snapshot=snap, allow_incomplete=False,
                    output=base / 'out', preview_lines=6, rows_per_file=1)), 0)
            folder = next((base / 'out').iterdir())
            expected = ['2026.11.17_CP_export_001.xlsx', '2026.11.17_CP_export_002.xlsx']
            self.assertEqual(sorted(p.name for p in folder.glob('*.xlsx')), expected)
            summary = json.loads((folder / 'report.json').read_text())
            self.assertEqual(summary['workbooks'], expected)
            self.assertEqual(summary['rule_count'], 2)
            for name in expected:
                with ZipFile(folder / name) as archive:
                    self.assertIsNone(archive.testzip())

    def test_renamed_snapshot_uses_manifest_date_without_pc_timezone_conversion(self):
        for started, expected in [('2026-12-03T00:30:00+03:00', '2026.12.03'),
                                  ('2026-12-02T21:30:00Z', '2026.12.02')]:
            with self.subTest(started=started), tempfile.TemporaryDirectory() as temp:
                snap = snapshot(Path(temp) / 'renamed-snapshot')
                manifest = json.loads((snap / 'manifest.json').read_text(encoding='utf-8'))
                manifest['started'] = started
                (snap / 'manifest.json').write_text(json.dumps(manifest), encoding='utf-8')
                self.assertEqual(b.snapshot_filename_date(b.Snapshot(snap)), expected)

    def test_explicit_undated_snapshot_is_exported_with_a_warning(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            snap = snapshot(base / 'undated-snapshot')
            manifest = json.loads((snap / 'manifest.json').read_text(encoding='utf-8'))
            manifest.pop('started')
            (snap / 'manifest.json').write_text(json.dumps(manifest), encoding='utf-8')
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(b.build(argparse.Namespace(snapshot=snap, allow_incomplete=False,
                    output=base / 'out', preview_lines=6, rows_per_file=10000)), 0)
            folder = next((base / 'out').iterdir())
            self.assertTrue((folder / 'undated_CP_export_001.xlsx').is_file())
            self.assertIn('WARNING: snapshot date unavailable', output.getvalue())


class CreationTimeTests(unittest.TestCase):
    def test_iso_time_preserves_api_wall_clock_and_not_last_modified(self):
        rule = {'meta-info': {'creation-time': {'iso-8601': '2026-12-08T00:30+0300', 'posix': 0},
                              'last-modify-time': {'iso-8601': '2026-12-09T12:00Z'}}}
        self.assertEqual(b.rule_creation_time(rule), (datetime(2026, 12, 8, 0, 30), []))
        rule['meta-info']['creation-time'] = {'iso-8601': '2026-12-07T21:30Z'}
        self.assertEqual(b.rule_creation_time(rule), (datetime(2026, 12, 7, 21, 30), []))

    def test_posix_milliseconds_fallback_is_explicitly_utc(self):
        milliseconds = int(datetime(2026, 12, 7, 21, 30, tzinfo=timezone.utc).timestamp() * 1000)
        value, notes = b.rule_creation_time({'meta-info': {'creation-time': {'iso-8601': 'bad', 'posix': milliseconds}}})
        self.assertEqual(value, datetime(2026, 12, 7, 21, 30))
        self.assertIn('UTC', notes[0])

    def test_missing_or_invalid_creation_is_not_snapshot_or_modified_date(self):
        for creation in (None, {}, 'bad', {'iso-8601': 'bad'}, {'posix': True},
                         {'posix': float('inf')}, {'posix': float('nan')}, {'posix': 10**100}):
            with self.subTest(creation=creation):
                value, notes = b.rule_creation_time({'meta-info': {'creation-time': creation,
                    'last-modify-time': {'iso-8601': '2026-12-09T12:00Z'}}})
                self.assertEqual(value, 'N/A')
                self.assertTrue(notes)
        self.assertEqual(b.rule_creation_time({})[0], 'N/A')
        self.assertEqual(b.rule_creation_time({'meta-info': None})[0], 'N/A')

    def test_created_column_is_a_filterable_excel_date_including_inline_rules(self):
        parent, child = fixture_rule(1984), fixture_rule(22)
        parent['inline-layer'] = uid(91)
        child['meta-info'] = {'creation-time': {'iso-8601': '2026-12-08T00:30+0300'}}
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            snap = layered_snapshot(root / 'snap', {uid(90): [parent], uid(91): [child]})
            with contextlib.redirect_stdout(io.StringIO()):
                b.build(argparse.Namespace(snapshot=snap, allow_incomplete=False, output=root / 'out',
                                          preview_lines=6, rows_per_file=5000))
            folder = next((root / 'out').iterdir())
            with ZipFile(next(folder.glob('*.xlsx'))) as z:
                sheet = ET.fromstring(z.read('xl/worksheets/sheet1.xml'))
                ns = {'m': b.NS}
                self.assertEqual(sheet.find('.//m:c[@r="Q1"]/m:is/m:t', ns).text, 'Created')
                self.assertEqual(sheet.find('.//m:c[@r="Q2"]/m:is/m:t', ns).text, 'N/A')
                cell = sheet.find('.//m:c[@r="Q3"]', ns)
                self.assertEqual(cell.get('s'), '13')
                self.assertIsNone(cell.get('t'))
                expected = (datetime(2026, 12, 8, 0, 30) - datetime(1899, 12, 30)).total_seconds() / 86400
                self.assertAlmostEqual(float(cell.find('m:v', ns).text), expected, places=8)
                self.assertEqual(sheet.find('.//m:c[@r="A3"]/m:is/m:t', ns).text, '1984.22')
                self.assertEqual(sheet.find('m:autoFilter', ns).get('ref'), 'A1:R3')
                self.assertEqual(sheet.find('.//m:c[@r="R1"]/m:is/m:t', ns).text, 'Notes')
                styles = z.read('xl/styles.xml').decode('utf-8')
                self.assertIn('yyyy.mm.dd hh:mm', styles)


class WorkbookTests(unittest.TestCase):
    def test_end_to_end_split_hyperlinks_styles_and_typed_values(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            rules = [fixture_rule(i) for i in range(1, 4)]
            rules[1].pop('hits')
            rules[1]['source-negate'] = True
            rules[2]['comments'] = 'long ' + '\U0001f600' * 20000
            snap = snapshot(root / 'snapshot', rules)
            s = b.Snapshot(snap)
            report = b.Report(s, 6)
            row, links = report.row(uid(99), '', rules[0])
            self.assertEqual(row[3], 0)
            self.assertEqual(row[10], datetime(2026, 12, 31, 21))
            self.assertEqual(report.row(uid(99), '', rules[1])[0][3], 'N/A')
            self.assertTrue(report.row(uid(99), '', rules[1])[0][4].startswith('NOT'))
            self.assertEqual(b.build(argparse.Namespace(snapshot=snap, allow_incomplete=False,
                                                      output=root / 'out', preview_lines=2, rows_per_file=2)), 0)
            folder = next((root / 'out').iterdir())
            self.assertEqual(len(list(folder.glob('*.xlsx'))), 2)
            with ZipFile(folder / '2026.11.17_CP_export_001.xlsx') as z:
                for name in z.namelist():
                    ET.fromstring(z.read(name))
                sheet = ET.fromstring(z.read('xl/worksheets/sheet1.xml'))
                ns = {'m': b.NS}
                self.assertIsNotNone(sheet.find('m:autoFilter', ns))
                self.assertIsNotNone(sheet.find('m:sheetViews/m:sheetView/m:pane', ns))
                self.assertGreater(len(sheet.findall('m:hyperlinks/m:hyperlink', ns)), 0)
                self.assertEqual(sheet.find('.//m:c[@r="D2"]/m:v', ns).text, '0')
                self.assertEqual(sheet.find('.//m:c[@r="K2"]', ns).get('s'), '13')
                self.assertEqual(sheet.find('.//m:c[@r="L2"]', ns).get('t'), 'inlineStr')
                self.assertFalse(sheet.findall('.//m:f', ns))
                styles = ET.fromstring(z.read('xl/styles.xml'))
                self.assertEqual(len(styles.find('m:fills', ns)), 14)
                detail = z.read('xl/worksheets/sheet2.xml').decode('utf-8')
                self.assertIn('53/UDP', detail)
                self.assertIn('8000-8010/TCP', detail)
            with gzip.open(folder / 'explanations.jsonl.gz', 'rt', encoding='utf-8') as f:
                entries = [json.loads(line) for line in f]
            self.assertTrue(any(e['values'] == [rules[2]['comments']] for e in entries))

    def test_checksums_and_incomplete_fail_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = snapshot(Path(temp) / 'snap')
            (root / 'rules.json.gz').write_bytes(b'damaged')
            with self.assertRaisesRegex(ValueError, 'Checksum'):
                b.Snapshot(root)
        with tempfile.TemporaryDirectory() as temp:
            root = snapshot(Path(temp) / 'snap')
            m = json.loads((root / 'manifest.json').read_text())
            m['complete'] = False
            (root / 'manifest.json').write_text(json.dumps(m))
            with self.assertRaisesRegex(ValueError, 'incomplete'):
                b.Snapshot(root)
            self.assertEqual(len(b.Snapshot(root, True).rules), 1)

    def test_large_repeated_group_is_stored_once(self):
        with tempfile.TemporaryDirectory() as temp:
            objects = fixture_objects()
            hosts = [{'uid': uid(1000 + i), 'name': 'H%d' % i, 'type': 'host',
                      'ipv4-address': '10.%d.%d.%d' % (i // 65536, i // 256 % 256, i % 256)} for i in range(1000)]
            objects.extend(hosts)
            objects[8]['members'] = [o['uid'] for o in hosts]
            s = b.Snapshot(snapshot(Path(temp) / 'snap', objects=objects))
            r = b.Report(s, 6)
            for i in range(200):
                row, links = r.row(uid(99), '', fixture_rule())
            self.assertEqual(len(r.entries), 4)
            self.assertLess(len(row[5]), 800)
            self.assertEqual(len(r.entries[0]['values']), 1000)


class CollectionTests(unittest.TestCase):
    def make(self, root):
        return c.Collector(argparse.Namespace(output=root, hits_from='2026-01-01',
            hits_to='2026-11-17T12:00', hits_target=None, ssh_target='jump-mgmt',
            domain_label='test', page_size=2, retries=0, timeout=5,
            mgmt_cli='/opt/bin/mgmt_cli', sid_file='/home/reader/session.json'))

    def test_pagination_and_reduced_page_size(self):
        with tempfile.TemporaryDirectory() as temp:
            coll = self.make(Path(temp))
            calls = []
            def api(command, **payload):
                calls.append(payload.copy())
                if payload['limit'] > 1:
                    raise ValueError('truncated JSON')
                off = payload['offset']
                return {'from': off + 1, 'to': off + 1, 'total': 3, 'objects': [fixture_objects()[off]]}
            coll.call = api
            self.assertEqual(len(coll.pages('show-hosts', 'objects', 'objects/hosts', 'objects')), 3)
            self.assertEqual([x['offset'] for x in coll.m['files']], [0, 1, 2])
            self.assertFalse(coll.m['complete'])

    def test_explicit_empty_collections_allow_missing_or_null_bounds(self):
        replies = [
            {'objects': [], 'total': 0},
            {'objects': [], 'total': 0, 'from': None, 'to': None},
            {'objects': [], 'total': 0, 'from': 0, 'to': 0},
            {'objects': [], 'total': 0, 'from': 1, 'to': 0},
            {'objects': [], 'total': 0, 'from': None, 'to': 0},
        ]
        for reply in replies:
            with self.subTest(reply=reply), tempfile.TemporaryDirectory() as temp:
                coll = self.make(Path(temp))
                calls = []
                def api(*args, **kwargs):
                    calls.append(kwargs)
                    return copy.deepcopy(reply)
                coll.call = api
                self.assertEqual(coll.pages('show-time-groups', 'objects', 'objects/time-groups', 'objects'), [])
                self.assertEqual(len(calls), 1)
                page = coll.m['files'][0]
                self.assertEqual((page['offset'], page['end'], page['total']), (0, 0, 0))
                with gzip.open(coll.root / page['path'], 'rt', encoding='utf-8') as inp:
                    self.assertEqual(json.load(inp), reply)

    def test_empty_list_without_explicit_integer_zero_is_not_complete(self):
        for total in ('missing', None, False, '0', -1, 0.0):
            with self.subTest(total=total), tempfile.TemporaryDirectory() as temp:
                coll = self.make(Path(temp))
                reply = {'objects': []}
                if total != 'missing':
                    reply['total'] = total
                coll.call = lambda *args, **kwargs: reply
                with self.assertRaisesRegex(ValueError, 'integer total'):
                    coll.pages('show-time-groups', 'objects', 'objects/time-groups', 'objects')
                self.assertFalse(coll.m['files'])

    def test_empty_collection_must_not_contradict_objects_or_boundaries(self):
        replies = [
            {'objects': [fixture_objects()[0]], 'total': 0},
            {'objects': [], 'total': 0, 'to': 1},
            {'objects': [], 'total': 0, 'from': 2},
            {'objects': [], 'total': 0, 'from': False, 'to': 0},
        ]
        for reply in replies:
            with self.subTest(reply=reply), tempfile.TemporaryDirectory() as temp:
                coll = self.make(Path(temp))
                coll.call = lambda *args, **kwargs: reply
                with self.assertRaisesRegex(ValueError, 'inconsistent'):
                    coll.pages('show-time-groups', 'objects', 'objects/time-groups', 'objects')
                self.assertFalse(coll.m['files'])

    def test_nonempty_collection_still_requires_bounds(self):
        with tempfile.TemporaryDirectory() as temp:
            coll = self.make(Path(temp))
            coll.call = lambda *args, **kwargs: {'objects': [fixture_objects()[0]], 'total': 1}
            with self.assertRaisesRegex(ValueError, 'nonempty collection') as error:
                coll.pages('show-hosts', 'objects', 'objects/hosts', 'objects')
            self.assertIn('total=1', str(error.exception))
            self.assertFalse(coll.m['files'])

    def test_no_progress_and_total_change_are_errors(self):
        with tempfile.TemporaryDirectory() as temp:
            coll = self.make(Path(temp))
            coll.call = lambda *a, **kw: {'from': 1, 'to': 0, 'total': 3, 'objects': []}
            with self.assertRaisesRegex(ValueError, 'gap/overlap'):
                coll.pages('show-hosts', 'objects', 'objects/hosts', 'objects')
            replies = iter([{'from': 1, 'to': 2, 'total': 3, 'objects': fixture_objects()[:2]}, {'from': 3, 'to': 3, 'total': 4, 'objects': fixture_objects()[2:3]}])
            coll.call = lambda *a, **kw: next(replies)
            with self.assertRaisesRegex(ValueError, 'total changed'):
                coll.pages('show-hosts', 'objects', 'objects/changed', 'objects')

    def test_complete_collection_including_packages_inline_and_report(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            coll = self.make(root / 'snapshots')
            coll.a.object_types = 'hosts,time-groups'
            coll.a.all_objects = True
            coll.a.layer = None
            coll.a.package = None
            objects = fixture_objects()
            calls = []
            def api(command, **payload):
                calls.append((command, payload))
                if command == 'show-time-groups':
                    return {'objects': [], 'total': 0}
                if command == 'show-session':
                    return {'uid': uid(900), 'type': 'session', 'name': 'reader'}
                if command == 'show-package':
                    return {'uid': uid(90), 'name': 'Office',
                            'access-layers': [{'uid': uid(99), 'name': 'Network'}]}
                if command == 'show-object':
                    return {'object': next(o for o in objects if o['uid'] == payload['uid'])}
                if command == 'show-packages':
                    key, items = 'packages', [{'uid': uid(90), 'name': 'Office'}]
                elif command == 'show-access-rulebase':
                    key = 'rulebase'
                    item = fixture_rule(1 if payload['uid'] == uid(99) else 2)
                    if payload['uid'] == uid(99):
                        item['inline-layer'] = uid(98)
                    items = [item]
                else:
                    key, items = 'objects', objects
                offset = payload['offset']
                selected = items[offset:offset + payload['limit']]
                result = {'from': offset + 1, 'to': offset + len(selected),
                          'total': len(items), key: selected}
                if key == 'rulebase':
                    result['objects-dictionary'] = objects
                return result
            coll.call = api
            self.assertEqual(coll.run(), 0)
            self.assertTrue(coll.m['complete'])
            self.assertEqual(coll.m['rule_count'], 2)
            self.assertEqual(len(coll.m['layers']), 2)
            loaded = b.Snapshot(coll.root)
            self.assertEqual(len(loaded.rules), 2)
            self.assertEqual(b.build(argparse.Namespace(snapshot=coll.root, allow_incomplete=False,
                            output=root / 'result', preview_lines=6, rows_per_file=5000)), 0)
            self.assertTrue(all(cmd.startswith('show-') for cmd, _ in calls))
            self.assertTrue(any(cmd == 'show-objects' for cmd, _ in calls))

    def test_run_prints_recorded_errors_before_final_summary(self):
        with tempfile.TemporaryDirectory() as temp:
            coll = self.make(Path(temp))
            def fail(*args, **kwargs):
                raise ValueError('API test_denied')
            coll.call = fail
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(coll.run(), 2)
            self.assertIn('ERROR 1/1: API test_denied', output.getvalue())
            self.assertIn('Complete: False; errors: 1', output.getvalue())

    def test_api_permission_error_does_not_reduce_pages(self):
        with tempfile.TemporaryDirectory() as temp:
            coll = self.make(Path(temp))
            calls = []
            def api(*a, **kw):
                calls.append(kw)
                raise ValueError('API generic_err_no_permissions')
            coll.call = api
            with self.assertRaises(ValueError):
                coll.pages('show-hosts', 'objects', 'objects/hosts', 'objects')
            self.assertEqual(len(calls), 1)

    def test_ssh_quotes_arguments_without_shell_on_jump(self):
        with tempfile.TemporaryDirectory() as temp:
            coll = self.make(Path(temp))
            coll.a.sid_file = '/home/reader/a b/session.json'
            with patch.object(c.subprocess, 'run', return_value=argparse.Namespace(
                    returncode=0, stdout=b'{"objects": []}', stderr=b'')) as run:
                coll.call('show-hosts', limit=1)
                argv = run.call_args.args[0]
                self.assertEqual(argv[0], 'ssh')
                self.assertIn("'/home/reader/a b/session.json'", argv[-1])
                self.assertNotIn('shell', run.call_args.kwargs)
            with self.assertRaises(ValueError):
                coll.call('publish')


if __name__ == '__main__':
    unittest.main(verbosity=2)
