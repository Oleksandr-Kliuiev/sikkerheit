#!/usr/bin/env python3
"""Pin the agent's source inputs, including a dirty working tree, without reading lab secrets."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INPUTS = ('src/Agent', 'src/Sikkerheit.Contracts', 'tools/windows-lab', 'tools/rmm',
          'tools/release', 'tools/macos', 'tools/desktop', 'tools/branding', 'tools/linux', 'tools/platform-lab',
          'development-package/specs', 'development-package/examples',
          'tests/Sikkerheit.Agent.Tests', 'Directory.Build.props', 'Directory.Packages.props', 'global.json',
          '.github/workflows/agent-release.yml', '.github/workflows/agent-candidate.yml')
EXCLUDED = {'bin', 'obj', 'out', '__pycache__'}


def snapshot(root=ROOT):
    files = []
    for name in INPUTS:
        path = root/name
        candidates = [path] if path.is_file() else path.rglob('*')
        for file in candidates:
            if file.is_file() and not EXCLUDED.intersection(file.relative_to(root).parts):
                files.append({'path': file.relative_to(root).as_posix(),
                              'sha256': hashlib.sha256(file.read_bytes()).hexdigest()})
    files.sort(key=lambda item: item['path'])
    digest = hashlib.sha256(json.dumps(files, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return {'schemaVersion': 1, 'sourceTreeSha256': digest, 'files': files}


if __name__ == '__main__':
    print(json.dumps(snapshot(), indent=2))
