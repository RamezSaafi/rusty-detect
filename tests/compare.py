"""Checks that rusty-detect and detect-secrets agree.

usage: python tests/compare.py DIRECTORY_OF_BINARIES REPOSITORY...

Needs detect-secrets 1.5.0 to be installed. Where that crashes, there is nothing to compare.
"""
import json
import os
import subprocess
import sys
import tempfile
import time

PLUGIN = r"""
import re
from detect_secrets.plugins.base import BasePlugin, RegexBasedDetector

class Native(RegexBasedDetector):
    secret_type = 'Return value'
    denylist = [re.compile(r'return ([a-z]+)$')]

class Scripted(BasePlugin):
    secret_type = 'Long word'
    def analyze_string(self, string):
        yield from (w for w in string.split() if len(w) > 30)

def has_e(secret):
    return 'e' in secret
"""

# detect-secrets only takes a filter's file if its path has a slash, and isn't absolute.
PLUGIN_FILE = './compare_plugin.py'

SCANS = [
    [],
    ['--base64-limit', '0.5', '--hex-limit', '0.5'],
    ['--only-allowlisted'],
    ['--exclude-files', 'test', '--exclude-lines', 'assert'],
    ['-p', PLUGIN_FILE, '-f', f'{PLUGIN_FILE}::has_e'],
]
AUDITS = [['--stats', '--json'], ['--report']]


def run(command, cwd):
    start = time.perf_counter()
    env = {**os.environ, 'PYTHONUTF8': '1'}
    result = subprocess.run(command, cwd=cwd, env=env, capture_output=True, encoding='utf-8')
    if 'ValueError: not enough values to unpack' in result.stderr:
        # detect-secrets can't handle empty files with --only-allowlisted.
        return None, 0
    if result.returncode:
        sys.exit(f'{command} failed:\n{result.stderr}')
    output = json.loads(result.stdout)
    output.pop('generated_at', None)
    return output, time.perf_counter() - start


def main(binaries, repositories):
    rusty = os.path.abspath(os.path.join(binaries, 'rusty-detect'))
    failed = False
    with tempfile.TemporaryDirectory() as temp:
        baseline = os.path.join(temp, 'baseline.json')

        for repository in repositories:
            with open(os.path.join(repository, PLUGIN_FILE), 'w') as f:
                f.write(PLUGIN)
            commands = [['scan', '-n', *s] for s in SCANS]
            commands += [['audit', *a, baseline] for a in AUDITS]
            for i, command in enumerate(commands):
                expected, old = run(['detect-secrets', *command], repository)
                actual, new = run([rusty, *command], repository)
                if i == 0:
                    with open(baseline, 'w') as f:
                        json.dump(expected, f)
                # Through text, so that the order counts too.
                same = json.dumps(expected) == json.dumps(actual)
                failed |= expected is not None and not same
                verdict = 'same' if same else 'DIFFERENT' if expected else 'crashed'
                name = os.path.basename(os.path.abspath(repository))
                options = ' '.join(a for a in command if temp not in a)
                print(
                    f'{verdict:10}{old:7.2f}s {new:6.2f}s  {name}: {options}',
                    flush=True,
                )
            os.remove(os.path.join(repository, PLUGIN_FILE))
    return failed


if __name__ == '__main__':
    sys.exit(main(sys.argv[1], sys.argv[2:]))
