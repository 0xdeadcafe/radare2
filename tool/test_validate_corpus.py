"""CLI regression checks: python3 tool/test_validate_corpus.py."""

import importlib.util
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


VALIDATOR = Path(__file__).with_name("validate-corpus.py").resolve()


class RoutingValidation(unittest.TestCase):
    def test_standalone_and_explicit_routing(self):
        def run(*args):
            result = subprocess.run(
                [sys.executable, str(VALIDATOR), "--json", *args], cwd=work,
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(result.stderr, "")
            return result.returncode, json.loads(result.stdout)["errors"]

        with TemporaryDirectory() as work:
            config = Path(work) / "profiles_config.json"
            options = ("--profiles-config", config.name)
            status, errors = run(*options)
            self.assertEqual(status, 1)
            self.assertIn("Cannot read routing config", errors[0])

            config.write_text("{", encoding="utf-8")
            self.assertEqual(run(), (0, []))  # An ambient routing file is ignored.
            self.assertEqual(run(*options)[0], 1)

            config.write_text(json.dumps({"vendor_profiles": []}), encoding="utf-8")
            self.assertIn("vendor_profiles must map", run(*options)[1][0])

            routes = {
                "arch_profiles": {"arm/32": "linux-glibc-arm32.r2"},
                "windows_profiles": {"x86/32": "windows-x86.r2"},
                "libc_profiles": {
                    "arm/32/glibc": "libc/glibc-arm32.r2",
                    "arm/32/uclibc": "libc/uclibc-arm32.r2",
                    "arm/64/glibc": "libc/glibc-arm64.r2",
                    "arm/64/uclibc": "libc/uclibc-arm64.r2",
                    "x86/32/glibc": "libc/glibc-x86.r2",
                    "x86/64/glibc": "libc/glibc-x64.r2",
                },
            }
            config.write_text(json.dumps(routes), encoding="utf-8")
            self.assertEqual(run(*options), (0, []))

            routes["arch_profiles"]["x86/32"] = routes.pop("windows_profiles")["x86/32"]
            del routes["libc_profiles"]["arm/32/glibc"]
            routes["vendor_profiles"] = {"arm/64/test": "linux-glibc-x64.r2"}
            routes["windows_profiles"] = {"x86/64": "missing.r2", "x86/32": "../other.r2"}
            config.write_text(json.dumps(routes), encoding="utf-8")
            status, errors = run(*options)
            self.assertEqual(status, 1)
            for message in ("routes to a Windows PE profile", "libc_profiles missing 'arm/32/glibc'",
                            "forces asm.arch=", "FILE NOT FOUND", "expected a path inside profiles/"):
                self.assertTrue(any(message in error for error in errors), errors)


class CoverageValidation(unittest.TestCase):
    def test_notes_do_not_bypass_missing_profile_or_evidence(self):
        spec = importlib.util.spec_from_file_location('validate', VALIDATOR)
        validator = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(validator)
        with TemporaryDirectory() as work:
            validator.COVERAGE_JSON = Path(work) / 'coverage.json'
            row = {'profile': True, 'profile_path': 'linux-glibc-x64.r2',
                   'profile_scope': 'direct', 'note': 'archived narrative',
                   'evidence': {'load': 'docs/profile-smoke-test.md', 'semantic': None}}
            validator.COVERAGE_JSON.write_text(json.dumps({'claim': row}))
            validator.check_coverage()
            self.assertEqual(validator.ERRORS, [])
            row['profile_path'] = 'missing.r2'
            row['evidence']['load'] = 'docs/missing.md'
            validator.COVERAGE_JSON.write_text(json.dumps({'claim': row}))
            validator.check_coverage()
            self.assertEqual(len(validator.ERRORS), 2)
            self.assertIn('existing profile_path', validator.ERRORS[0])
            self.assertIn('invalid load evidence', validator.ERRORS[1])

    def test_evidence_fragment_requires_a_stable_anchor(self):
        spec = importlib.util.spec_from_file_location('validate', VALIDATOR)
        validator = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(validator)
        with TemporaryDirectory() as work:
            validator.CORPUS_ROOT = Path(work)
            docs = Path(work) / 'docs'
            docs.mkdir()
            (docs / 'proof.md').write_text('<a id="checked"></a>\n## Result\n', encoding='utf-8')
            validator.COVERAGE_JSON = Path(work) / 'coverage.json'
            row = {'profile': True, 'profile_path': 'linux-glibc-x64.r2', 'profile_scope': 'direct',
                   'evidence': {'semantic': 'docs/proof.md#checked'}}
            validator.COVERAGE_JSON.write_text(json.dumps({'claim': row}))
            validator.check_coverage()
            self.assertEqual(validator.ERRORS, [])
            for bad in ('docs/proof.md#', 'docs/proof.md#typo'):
                row['evidence']['semantic'] = bad
                validator.COVERAGE_JSON.write_text(json.dumps({'claim': row}))
                validator.check_coverage()
                self.assertIn('missing semantic evidence anchor', validator.ERRORS[-1])


if __name__ == "__main__":
    unittest.main()
