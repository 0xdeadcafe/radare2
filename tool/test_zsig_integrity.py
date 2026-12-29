"""Strict reload counts and atomic publication on synthetic signature data."""

from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest

from zsig_integrity import merge_packs, reload_pack


class PackIntegrity(unittest.TestCase):
    def test_corrupt_and_valid_merges(self):
        with TemporaryDirectory(prefix='.pack-test.', dir=Path(__file__).resolve().parents[1]) as tmp:
            work = Path(tmp)
            for name, pattern in [('first', '8d447f11c3'), ('second', '8d447f13c3')]:
                subprocess.run(['r2', '-NN', '-qc', f'za {name} b {pattern}; zos {name}.sdb', '-'],
                               cwd=work, check=True, capture_output=True, timeout=30)
            first, second = (work / (name + '.sdb') for name in ('first', 'second'))
            destination = work / 'published.zsig'
            self.assertEqual(merge_packs([first], destination), 1)
            previous = destination.read_bytes()
            corrupt = work / 'corrupt.sdb'
            bad = first.read_bytes().replace(b'|b:', b'|b!', 1)
            self.assertNotEqual(first.read_bytes(), bad)
            corrupt.write_bytes(bad)
            report = reload_pack(corrupt)
            self.assertEqual(report['expected'], 1)
            self.assertEqual(report['exit_code'], 0)
            self.assertNotEqual(report['actual'], 1)
            self.assertTrue(report['stderr'])
            for sources in ([corrupt], [first, corrupt]):
                with self.assertRaises(ValueError):
                    merge_packs(sources, destination)
                self.assertEqual(destination.read_bytes(), previous)
            self.assertEqual(merge_packs([first, second], destination), 2)
            self.assertEqual(reload_pack(destination)['expected'], 2)


if __name__ == '__main__':
    unittest.main()
