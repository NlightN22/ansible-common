"""Offline startup evidence and policy safety regression tests."""
import copy
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'scripts/openwrt'))
from startup_control.evidence import summarize
from startup_control.policy import compare, draft, plan
from startup_control.storage import load_model, save_model


class StartupTests(unittest.TestCase):
    def archive(self, name, content=b'#!/bin/sh\nexit 99\n', link=None):
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode='w') as stream:
            entry = tarfile.TarInfo(name)
            entry.mode = 0o755
            if link:
                entry.type = tarfile.SYMTYPE
                entry.linkname = link
                stream.addfile(entry)
            else:
                entry.size = len(content)
                stream.addfile(entry, io.BytesIO(content))
        return data.getvalue()

    def observation(self):
        return summarize(self.archive('etc/init.d/example'), {'example': {'instances': {}}})

    def test_scripts_are_read_as_data(self):
        result = self.observation()
        self.assertEqual(result['artifacts']['/etc/init.d/example']['kind'], 'file')

    def test_archive_traversal_rejected(self):
        with self.assertRaises(ValueError):
            summarize(self.archive('etc/../../root/file'), {})

    def test_preinit_directory_and_hooks_are_supported(self):
        result = summarize(self.archive('lib/preinit/10-example'), {})
        self.assertIn('/lib/preinit/10-example', result['artifacts'])

    def test_links_are_not_followed(self):
        result = summarize(self.archive('etc/rc.d/S99example', link='../init.d/example'), {})
        self.assertEqual(result['artifacts']['/etc/rc.d/S99example']['target'], '../init.d/example')

    def test_cron_secrets_not_in_summary(self):
        content = b'# comment\n\n* * * * * curl --token secret-value\n'
        result = summarize(self.archive('etc/crontabs/root', content), {})
        self.assertNotIn('secret-value', json.dumps(result))
        self.assertEqual(result['artifacts']['/etc/crontabs/root']['active_lines'][0]['line'], 3)

    def test_metadata_and_link_drift_detected(self):
        self.assertEqual(compare({'/a': {'mode': '0o755'}}, {'/a': {'mode': '0o777'}})[0]['status'], 'modified')
        self.assertEqual(compare({}, {'/a': {}})[0]['status'], 'unexpected')
        self.assertEqual(compare({'/a': {}}, {})[0]['status'], 'missing')

    def test_draft_never_approves_snapshot(self):
        observation = self.observation()
        result = plan(draft({'host': observation}), 'host', observation)
        self.assertFalse(result['approved'])
        self.assertFalse(result['execution_enabled'])
        self.assertFalse(result['changes'])

    def test_mutation_remains_gated_even_after_approval(self):
        observation = self.observation()
        model = draft({'host': observation})
        model['openwrt_startup_policy'].update(approved=True, approval_reference='review-1')
        result = plan(model, 'host', observation)
        self.assertFalse(result['execution_enabled'])
        self.assertTrue(result['blockers'])

    def test_stale_observation_has_different_fingerprint(self):
        observation = self.observation()
        model = draft({'host': observation})
        changed = copy.deepcopy(observation)
        changed['artifacts']['/etc/init.d/example']['sha256'] = 'changed'
        a = plan(model, 'host', observation)
        b = plan(model, 'host', changed)
        self.assertNotEqual(a['observation_sha256'], b['observation_sha256'])
        self.assertEqual(b['changes'][0]['status'], 'modified')

    def test_split_model_roundtrip(self):
        observation = self.observation()
        with tempfile.TemporaryDirectory() as directory:
            save_model(directory, draft({'host': observation}))
            result = plan(load_model(Path(directory) / 'policy.json'), 'host', observation)
            self.assertEqual(result['changes'], [])

    def test_service_drift_is_separate_from_process_pid(self):
        observation = self.observation()
        model = draft({'host': observation})
        observation['services']['example']['running'] = True
        self.assertEqual(plan(model, 'host', observation)['service_changes'][0]['status'], 'modified')


if __name__ == '__main__':
    unittest.main()
