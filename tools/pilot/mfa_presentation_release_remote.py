"""Scoped test-VPS release: preview applicability and MFA presentation, no policy/schema change."""
import importlib.util
import json
from pathlib import Path
import sys

ENTRYPOINT=Path(__file__).resolve()
spec=importlib.util.spec_from_file_location('release',ENTRYPOINT.with_name('report_delivery_release_remote.py'))
release=importlib.util.module_from_spec(spec);spec.loader.exec_module(release)
release.HERE=ENTRYPOINT.parent
release.ENTRYPOINT=ENTRYPOINT
release.RELEASE=Path('/opt/sikkerheit/releases/mfa-presentation-20261027-candidate13')
release.ESCROW=release.ROOT/'offline-material/mfa-presentation-20261027-c13'
release.TIMER='sikkerheit-mfa-presentation-c13-rollback'
release.OLD='sha256:bb2e4c5284ead43836ac20470a8d2634b04049965f1728ec0e80275a4841f48b'


def baseline():
    value=release.query("select json_build_object('version',version,'configuration',configuration) from policy_revision "
        "where organization_id='"+release.COMPANY+"' order by version desc limit 1")
    canonical=json.dumps(value['configuration'],sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
    assert value['version']==4 and release.hashlib.sha256(canonical).hexdigest()=='b8686515967ee8bfa38b04ab63e52f4178f224066608fa086edde45e428c4d15'
    context=json.loads((release.OPERATOR/'context.json').read_text())
    assert context['stopAt']=='2026-11-05T08:30:00+00:00'
    timer=release.run(['systemctl','show','sikkerheit-company-m365-observation-end.timer','--property=ActiveState,NextElapseUSecRealtime']).stdout.decode()
    assert 'ActiveState=active' in timer
    return {'policyVersion':4,'policyHash':release.hashlib.sha256(canonical).hexdigest(),'stopAt':context['stopAt'],'timer':timer}


if __name__=='__main__':
    mode=sys.argv[1]
    if mode in ('deploy','final'):
        before=baseline()
        value=release.deploy() if mode=='deploy' else release.final()
        assert baseline()==before
        value['approvedBaselinePreserved']=True
        release.save(mode+'-baseline',before)
    elif mode=='rollback':
        release.restore_operator()
        rollback=json.loads((release.HERE/'rollback.json').read_text())
        release.run(rollback['command'],180);release.ready()
        value={'rolledBack':True,'image':release.inspect()['Image'],'ready':200}
        release.save('emergency-rollback',value)
    else:raise ValueError('Unknown mode')
    print(json.dumps(value))
