"""Portal acceptance on a disposable copy of the qualified candidate03 snapshot; no live role/policy edits."""
import json
import os
from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools/vps'))
import requalify_restore as dr

WORK = ROOT / '.dev/company-portal-acceptance-20261022'
LAB = WORK / 'lab'
dr.WORK, dr.PROJECT = LAB, 'sikkerheit-portal-acceptance-20261022'


def context(): return dr.context()


def init():
    WORK.mkdir(mode=0o700, exist_ok=True)
    dr.initialize()
    original = ROOT / '.dev/company-restored-candidate03-20261022/recovery'
    shutil.copytree(original / 'repository', LAB / 'recovery/repository')
    shutil.copyfile(original / 'repository-manifest.json', LAB / 'recovery/repository-manifest.json')
    print('New lab uses the pinned, already independently downloaded encrypted repository.')


def configure():
    m, r, _, _ = context()
    r.configure()
    path = r.COMPOSE
    document = json.loads(path.read_text())
    for name in ['app', 'replay', 'probe']:
        document['services'][name]['mem_limit'] = '384m'
        document['services'][name]['cpus'] = 0.75
    document['services']['db']['mem_limit'] = '256m'
    document['services']['egress']['mem_limit'] = '96m'
    path.write_text(json.dumps(document, indent=2))


def safe_config():
    m, _, _, _ = context()
    m.replace_local_configuration()


if __name__ == '__main__':
    os.umask(0o077)
    mode = sys.argv[1]
    if mode == 'init': init()
    elif mode == 'offline': dr.offline()
    elif mode == 'restore': dr.restore()
    elif mode == 'configure': configure()
    else:
        m, r, v, h = context()
        actions = {'copy': lambda: r.copy_material('copy-initial-material'), 'db': r.start_database,
            'import': r.import_database, 'safe-config': safe_config,
            'sync': lambda: r.copy_material('copy-local-safe-config', ['config','runtime-secrets','restore-credentials']),
            'prepare': v.prepare, 'replay-first': lambda: v.replay('first'), 'replay-second': lambda: v.replay('second'),
            'activate': v.activate_local, 'http-bridge': v.http_bridge}
        actions[mode]()
