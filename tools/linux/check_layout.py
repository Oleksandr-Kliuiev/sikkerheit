"""Real dpkg in isolated roots, with no maintainer scripts, triggers, host log writes or elevation."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile

SPEC=importlib.util.spec_from_file_location('layout_archive',Path(__file__).with_name('deb_archive.py'))
ARCHIVE=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(ARCHIVE)


def check(work):
    work.mkdir(mode=0o700,parents=True,exist_ok=False)
    package=work/'package';(package/'DEBIAN').mkdir(parents=True);(package/'opt/sikkerheit-layout-probe').mkdir(parents=True)
    (package/'DEBIAN/control').write_text('Package: sikkerheit-layout-probe\nVersion: 1.0\nArchitecture: all\nMaintainer: Lab <lab@example.invalid>\nDescription: Scriptless isolated layout test\n')
    (package/'opt/sikkerheit-layout-probe/file').write_text('owned test data')
    original=work/'original.deb'
    subprocess.run(['dpkg-deb','--build','-Zxz','--root-owner-group',str(package),str(original)],check=True,capture_output=True)
    filtered=work/'filtered.deb';filtered.write_bytes(original.read_bytes());ARCHIVE.without_shared_directories(filtered)
    results={}
    for name,deb in (('original',original),('filtered',filtered)):
        root=work/name;opt=root/'opt';opt.mkdir(parents=True,mode=0o750);opt.chmod(0o750)
        admin=root/'var/lib/dpkg';admin.mkdir(parents=True);(admin/'status').write_text('')
        command=['dpkg','--root='+str(root),'--force-not-root','--no-triggers','--log='+str(work/(name+'.log'))]
        for args in (['--install',str(deb)],['--purge','sikkerheit-layout-probe']):
            p=subprocess.run(command+args,capture_output=True,text=True)
            if p.returncode:raise RuntimeError('Isolated dpkg failed: '+p.stderr[:300])
        results[name]={'optExists':opt.is_dir(),'optMode':oct(opt.stat().st_mode&0o777) if opt.exists() else None,'ownedFilesRemoved':not (opt/'sikkerheit-layout-probe').exists()}
    if results['original']['optExists'] or results['filtered']!={'optExists':True,'optMode':'0o750','ownedFilesRemoved':True}:
        raise RuntimeError('Native shared-layout regression not reproduced/fixed')
    result={'passed':True,'uid':os.geteuid(),'hostMutations':False,'scriptsExecuted':False,'cycles':results}
    (work/'result.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--work',required=True,type=Path);a=p.parse_args();check(a.work.resolve())
