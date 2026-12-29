"""Prove the baseline runner reports a failing, deliberately broken fixture."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]


class RunnerFailure(unittest.TestCase):
    def test_broken_firmware_fixture_fails_baseline(self):
        with TemporaryDirectory(prefix='.runner-test.', dir=ROOT) as work:
            root = Path(work)
            for subdir in ('tool', 'docs', 'bin'):
                (root / subdir).mkdir()
            runner = root / 'tool/run-corpus-checks.py'
            shutil.copyfile(ROOT / 'tool/run-corpus-checks.py', runner)
            for name in ('validate-corpus.py', 'test_validate_corpus.py', 'test_run_corpus_checks.py', 'test_zsig_integrity.py'):
                (root / 'tool' / name).write_text('pass\n')
            r2 = root / 'bin/r2'
            r2.write_text('#!/bin/sh\necho fixture-radare2\n')
            r2.chmod(0o755)
            # Both docs are marked; the firmware check must fail even though
            # its pipeline would return zero without pipefail.
            (root / 'docs/firmware-smoke-test.md').write_text(
                '<!-- corpus-check: firmware -->\n```sh\nfalse | true\n```\n')
            (root / 'docs/profile-smoke-test.md').write_text(
                '<!-- corpus-check: profile-keys-thumb -->\n```sh\ntrue\n```\n')
            argv = [sys.executable, str(runner), '--core-only', '--json']
            result = subprocess.run(argv, capture_output=True, text=True, timeout=30,
                                    env=os.environ | {'PATH': f"{r2.parent}:{os.environ.get('PATH', '')}"})
            self.assertEqual(result.returncode, 1, result.stderr)
            report = json.loads(result.stdout)
            checks = {check['name']: check for check in report['checks']}
            self.assertEqual(report['versions']['r2'], 'fixture-radare2')
            self.assertEqual([c['name'] for c in checks.values() if c['status'] == 'fail'], ['firmware'])
            self.assertEqual(checks['profile-keys-thumb']['status'], 'pass')
            self.assertEqual(checks['elf-provenance']['status'], 'skip')


if __name__ == '__main__':
    unittest.main()
