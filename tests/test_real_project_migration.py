"""Mixed historical profiles must not fail in instance-planner eligibility checks."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from postsca.planner import check_scenario
from postsca.http_instance_planner import instance_template
from postsca.analysis_protocol import ProtocolError
from postsca.registry_projection import project_legacy_profile
from tests.test_operation_contract import GO, ROOT


class MigrationProjectionTests(unittest.TestCase):
    def test_undeclared_gap_does_not_disable_wire_validation(self):
        original = json.loads((ROOT / 'tests/fixtures/registry/CVE-2021-42576/1.json').read_bytes())
        profile, _ = project_legacy_profile(original)
        session = SimpleNamespace(http_instances=True, snapshot_id='snapshot',
            project_ref={'directory': '.', 'package': '.', 'tags': []})
        with self.assertRaisesRegex(ProtocolError, "Unknown features entry 'html.input'"):
            instance_template(profile, profile['scenarios'][0], session, 'r')

    def test_other_scenario_gap_does_not_disable_supported_enumeration(self):
        profile = json.loads((ROOT/'tests/fixtures/http-joint/profiles/label-ordinary/fixture/1.json').read_bytes())
        session = SimpleNamespace(http_instances=True, snapshot_id='snapshot',
            project_ref={'directory': '.', 'package': '.', 'tags': []})
        result = instance_template(profile, profile['scenarios'][0], session, 'r',
            projection_gaps={('another_scenario','shape'):'Unsupported class elsewhere'})
        self.assertIsNotNone(result)

    def test_projection_gap_retains_independent_condition_dispatch(self):
        original = json.loads((ROOT / 'tests/fixtures/registry/CVE-2021-42576/1.json').read_bytes())
        profile, gaps = project_legacy_profile(original)
        session = SimpleNamespace(http_instances=True, snapshot_id='snapshot',
            project_ref={'directory': '.', 'package': '.', 'tags': []})
        seen = []
        def observe(profile, scenario, condition, row, selection, session):
            seen.append(condition['id'])
            row.update(completion='completed', basis={'code':'unit_unknown',
                'reason':'No code observations supplied by this planner-only test', 'evidence':[]})
        with patch('postsca.planner._observe_condition', observe), \
             patch('postsca.planner.check_joint_pairs'), patch('postsca.planner.check_http_joint'):
            result = check_scenario(profile, 0, 0, {'path':'profile.json'}, 'TRUE', session,
                                    projection_gaps=gaps)
        self.assertEqual(seen, ['called', 'controlled', 'elements'])
        rows = {row['condition_id']: row for row in result['condition_results']}
        self.assertEqual(rows['shape']['basis']['code'], 'class_semantics_unavailable')
        self.assertEqual(rows['shape']['completion'], 'not_dispatched')
        self.assertEqual(rows['shape']['value'], 'UNKNOWN')
        self.assertEqual(set(rows), {c['id'] for c in original['scenarios'][0]['conditions']})
        self.assertFalse(result['search_complete'])
        self.assertFalse(result['states_complete'])


@unittest.skipUnless(GO, 'Requires Go and saved bluemonday dependencies')
class BluemondayRegistryMigrationTests(unittest.TestCase):
    def test_active_profile_decision_uses_the_required_configuration(self):
        profile = ROOT / 'tests/fixtures/registry/CVE-2021-42576/1.json'
        before = profile.read_bytes()
        with tempfile.TemporaryDirectory(prefix='.migration-test-', dir=ROOT) as tmp:
            for variant, expected in [('plus','TRUE'),('minus','FALSE')]:
                with self.subTest(variant=variant):
                    out = Path(tmp) / (variant+'.json')
                    command = [sys.executable, '-m', 'postsca', 'analyze', '--analysis-mode', 'registry',
                        '--sca-format','cyclonedx-json', '--sca','tests/fixtures/sca-evidence/bluemonday-test.cdx.json',
                        '--profiles','tests/fixtures/registry', '--project','tests/fixtures/bluemonday/'+variant,
                        '--go',str(GO), '--out',str(out)]
                    run = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=300)
                    self.assertEqual(run.returncode, 0, run.stderr.decode(errors='replace'))
                    report = json.loads(out.read_bytes())
                    self.assertEqual(report['analysis']['technical_result']['status'], 'COMPLETE')
                    row, = [r for r in report['analysis']['findings'] if r['profile']['status']=='selected']
                    self.assertEqual(row['profile']['sha256'], hashlib.sha256(before).hexdigest())
                    self.assertEqual(row['cve_result']['verdict'], 'EXCLUDED' if expected == 'FALSE' else 'UNKNOWN')
                    scenario, = row['scenarios']
                    checks = {c['condition_id']:c for c in scenario['condition_results']}
                    self.assertEqual(checks['called']['completion'], 'completed')
                    self.assertEqual(checks['elements']['value'], expected)
                    self.assertEqual(checks['elements']['completion'], 'completed')
                    self.assertEqual(checks['shape']['value'], 'UNKNOWN')
                    self.assertEqual(checks['shape']['basis']['code'], 'class_semantics_unavailable')
                    self.assertEqual(len(checks), 9)
                    if expected == 'FALSE':
                        self.assertEqual(scenario['invariant_evaluation']['decisive_conditions'], ['elements'])
                    self.assertFalse(scenario['search_complete'])
                    self.assertFalse(scenario['states_complete'])
        self.assertEqual(profile.read_bytes(), before)

    def test_absence_and_multiple_receiver_states_through_cli(self):
        base = ROOT / 'tests/fixtures/bluemonday/minus'
        direct = 'clean := p.Sanitize(r.FormValue("body"))'
        cases = {
            'absent': ('', '_ = p\nclean := "text"', 'called', 'EXCLUDED'),
            'both_false': ('q := bluemonday.UGCPolicy()', direct + '\n_ = q.Sanitize("text")', 'elements', 'EXCLUDED'),
            'second_possible': ('q := bluemonday.UGCPolicy()\nq.AllowElements("select", "option", "style")',
                                direct + '\n_ = q.Sanitize("text")', None, 'UNKNOWN'),
        }
        with tempfile.TemporaryDirectory(prefix='.coverage-test-', dir=ROOT) as tmp:
            for label, (setup, replacement, decisive, verdict) in cases.items():
                with self.subTest(case=label):
                    app = Path(tmp) / label
                    shutil.copytree(base, app)
                    source = app / 'main.go'
                    original = source.read_text(encoding='utf-8')
                    self.assertEqual(original.count(direct), 1)
                    original = original.replace('p := bluemonday.UGCPolicy()', 'p := bluemonday.UGCPolicy()\n' + setup)
                    source.write_text(original.replace(direct, replacement), encoding='utf-8')
                    out = app.parent / (label + '.json')
                    run = subprocess.run([sys.executable, '-m', 'postsca', 'analyze', '--analysis-mode', 'registry',
                        '--sca-format', 'cyclonedx-json', '--sca', 'tests/fixtures/sca-evidence/bluemonday-test.cdx.json',
                        '--profiles', 'tests/fixtures/registry', '--project', str(app), '--go', str(GO), '--out', str(out)],
                        cwd=ROOT, capture_output=True, timeout=300)
                    self.assertEqual(run.returncode, 0, run.stderr.decode(errors='replace'))
                    result, = json.loads(out.read_bytes())['analysis']['findings']
                    scenario, = result['scenarios']
                    self.assertEqual((scenario['verdict'], result['cve_result']['verdict']), (verdict, verdict))
                    checks = {r['condition_id']: r for r in scenario['condition_results']}
                    if decisive:
                        self.assertIn(decisive, scenario['invariant_evaluation']['decisive_conditions'])
                        self.assertEqual(checks[decisive]['value'], 'FALSE')
                        coverage = checks[decisive]['basis']['call_coverage']
                        self.assertTrue(coverage['calls_complete'] and coverage['states_complete'])
                        self.assertEqual(len(coverage['receiver_sites']), 0 if label == 'absent' else 2)
                    else:
                        self.assertEqual(checks['elements']['value'], 'UNKNOWN')
                        basis = checks['elements']['basis']
                        self.assertEqual(basis['code'], 'repository_setting_conflict')
                        self.assertTrue(any(Path(item['file']).name == 'main.go'
                                            for item in basis['evidence']), basis)


if __name__ == '__main__':
    unittest.main()
