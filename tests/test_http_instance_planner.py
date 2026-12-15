"""Planner separation/completeness/EOF tests; real Go proofs live in CLI tests."""
from copy import deepcopy
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from postsca.engine import evaluate_cve
from postsca.go_runner import GoError
from postsca.http_instance_planner import check_instance_scenario, instance_template
from postsca.wire_protocol import project_condition

ROOT = Path(__file__).resolve().parents[1]


class InstancePlannerTests(unittest.TestCase):
    def setUp(self):
        self.profile = json.loads((ROOT / 'tests/fixtures/http-joint/profiles/label-ordinary/fixture/1.json').read_bytes())
        self.scenario = self.profile['scenarios'][0]
        self.session = SimpleNamespace(http_instances=True, snapshot_id='snapshot',
            project_ref={'directory': '.', 'package': '.', 'tags': []},
            instance_limits={'max_steps': 4096, 'max_instances': 128})
        self.point = {'file': 'main.go', 'line': 1, 'column': 1, 'sha256': 'a'*64,
                      'function': 'main', 'detail': 'synthetic planner unit evidence'}
        self.state = {}

    def run_plan(self, *, count=2, search=True, states=True, interrupt=False):
        template = instance_template(self.profile, self.scenario, self.session, 'finding-0/scenario-0')
        def enumeration(request):
            records = [{'instance_ref': f'snapshot/search/{i}', 'ordinal': i, 'scope': 'local_main',
                        'call': self.point, 'chain': [self.point], 'seed': None} for i in range(count)]
            return {'basis': {'instances': {'instances': records, 'search_complete': search,
                                           'states_complete': states}}, 'status': 'OK'}
        self.session.check_request = enumeration
        def observe(profile, scenario, condition, row, selection, session, *, instance_ref=None):
            if interrupt and instance_ref == 'snapshot/search/1' and condition['id'] == 'controlled':
                raise GoError('EOF after first complete instance')
            request = project_condition(profile, scenario['id'], condition['id'], request_id=row['request_id'],
                snapshot_id=session.snapshot_id, project_ref=session.project_ref)
            if instance_ref:
                request['instance_ref'] = instance_ref
            value = 'UNKNOWN' if instance_ref is None else 'TRUE' if instance_ref.endswith('/1') else 'FALSE'
            # First instance is positive in the transport interruption control.
            if interrupt and instance_ref == 'snapshot/search/0':
                value = 'TRUE'
            row.update(request=request, value=value, status=value, selected_handler='unit', completion='completed',
                       basis={'code': 'planner_fixture', 'reason': 'Unit-scoped value', 'evidence': []})
        def joint(scenario, rows, session, state, candidates, prefix):
            self.assertEqual(len({r['instance_ref'] for r in rows}), 1)
            if all(r['value'] == 'TRUE' for r in rows):
                candidates.append({'candidate_id': prefix+'/joint', 'snapshot_id': 'snapshot',
                    'facts': {r['condition_id']: {'value': r['value'], 'request_id': r['request_id']} for r in rows},
                    'joint_feasibility': 'TRUE'})
        with patch('postsca.http_instance_planner.check_http_joint', joint):
            return check_instance_scenario(self.profile, 0, 0, {'path':'profile.json'}, 'TRUE', self.session,
                state=self.state, result_index=0, projection_gaps=None, template=template, observe=observe)

    def test_later_positive_has_only_its_own_facts(self):
        result = self.run_plan()
        self.assertEqual(result['verdict'], 'EXPLOITATION_POSSIBLE')
        self.assertTrue(result['search_complete'])
        self.assertTrue(result['states_complete'])
        self.assertEqual(len(result['condition_results']), 6)
        for candidate in result['candidates']:
            ordinal = candidate['instance_ordinal']
            self.assertTrue(all(f'/instance-{ordinal}/' in fact['request_id'] for fact in candidate['facts'].values()))
        self.assertEqual(result['candidates'][0]['verdict'], 'EXCLUDED')

    def test_empty_search_requires_both_explicit_completeness_proofs(self):
        for search, states, verdict in [(True, True, 'EXCLUDED'), (False, True, 'UNKNOWN'),
                                         (True, False, 'UNKNOWN'), (False, False, 'UNKNOWN')]:
            with self.subTest(search=search, states=states):
                self.state = {}
                result = self.run_plan(count=0, search=search, states=states)
                self.assertEqual(result['verdict'], verdict)
                self.assertEqual(result['candidates'], [])
                self.assertEqual(evaluate_cve([result], version_applicability='TRUE')['verdict'], verdict)
                called = next(r for r in result['condition_results'] if r['condition_id'] == 'reachable')
                self.assertEqual(called['value'], 'FALSE' if search and states else 'UNKNOWN')

    def test_eof_retains_completed_positive_and_unvisited_rows(self):
        with self.assertRaisesRegex(GoError, 'EOF'):
            self.run_plan(interrupt=True)
        self.assertEqual(self.state['verdict'], 'EXPLOITATION_POSSIBLE')
        self.assertTrue(self.state['search_complete'])
        self.assertFalse(self.state['states_complete'])
        rows = self.state['condition_results']
        self.assertEqual(rows[4]['basis']['code'], 'check_interrupted')
        self.assertEqual(rows[5]['completion'], 'not_started')
        self.assertEqual(len({r['request_id'] for r in rows}), 6)

    def test_old_session_and_different_operations_do_not_claim_support(self):
        self.session.http_instances = False
        self.assertIsNone(instance_template(self.profile, self.scenario, self.session, 's'))
        self.session.http_instances = True
        scenario = deepcopy(self.scenario)
        other = deepcopy(scenario['bindings'][0])
        other['id'] = 'other'
        scenario['bindings'].append(other)
        condition = deepcopy(scenario['conditions'][0])
        condition['id'] = 'other_reachable'
        condition['parameters']['subject'] = 'other'
        scenario['conditions'].append(condition)
        # Use profile together with changed definition so projection sees it.
        profile = deepcopy(self.profile)
        profile['scenarios'][0] = scenario
        self.assertIsNone(instance_template(profile, scenario, self.session, 's'))

    def test_additional_constraints_prevent_state_completeness(self):
        self.scenario['constraints'] = [{'kind':'same_instance', 'bindings':['target','input']}]
        result = self.run_plan(count=0)
        self.assertFalse(result['states_complete'])
        self.assertEqual(result['verdict'], 'EXCLUDED')

    def test_empty_search_does_not_exclude_an_independent_alternative(self):
        self.scenario['logic'] = {'any': [{'condition': 'reachable'}, {'not': {'condition': 'shape'}}]}
        result = self.run_plan(count=0)
        self.assertEqual(result['verdict'], 'UNKNOWN')
        self.assertFalse(result['states_complete'])


if __name__ == '__main__':
    unittest.main()
