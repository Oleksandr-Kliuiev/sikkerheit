"""Existing Windows SSH lab: private owned payload, cached WUA only, no service/task/install changes."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[2]
OPTIONS = ['-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'UpdateHostKeys=no',
    '-o', 'AddKeysToAgent=no', '-o', 'ForwardAgent=no', '-o', 'ClearAllForwardings=yes', '-o', 'ConnectTimeout=10']
HOST = 'windows-tailscale'


def literal(value):
    return "'" + value.replace("'", "''") + "'"


def baseline():
    return r"""
    $os=Get-CimInstance Win32_OperatingSystem
    $cv=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $policy=@(); foreach($path in @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate',
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU')) {
      if(Test-Path -LiteralPath $path) {
        $key=Get-Item -LiteralPath $path
        foreach($name in @($key.GetValueNames()|Sort-Object)) {
          $policy+=@{path=$path;name=$name;value=$key.GetValue($name);kind=$key.GetValueKind($name).ToString()}
        }
      }
    }
    $bytes=[Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject @($policy) -Depth 6 -Compress))
    $sha=[Security.Cryptography.SHA256]::Create()
    $policyHash=([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','').ToLowerInvariant();$sha.Dispose()
    @{boot=$os.LastBootUpTime.ToUniversalTime().ToString('o');build=$cv.CurrentBuildNumber;ubr=$cv.UBR;
      services=@(Get-Service sshd,Tailscale,wuauserv,bits -ErrorAction SilentlyContinue|Sort-Object Name|ForEach-Object{
        @{name=$_.Name;status=$_.Status.ToString();startType=$_.StartType.ToString()}});
      agentServices=@(Get-Service 'Sikkerheit*' -ErrorAction SilentlyContinue|Sort-Object Name|ForEach-Object{
        @{name=$_.Name;status=$_.Status.ToString();startType=$_.StartType.ToString()}});
      agentProgramExists=(Test-Path 'C:\Program Files\Sikkerheit');agentDataExists=(Test-Path 'C:\ProgramData\Sikkerheit');
      windowsUpdatePolicySha256=$policyHash}|ConvertTo-Json -Depth 6 -Compress
    """


class Lab:
    def __init__(self, work):
        self.work = work

    def command(self, args, phase, *, text=None, timeout=120):
        result = subprocess.run(args, input=text, text=True, encoding='utf-8', capture_output=True, timeout=timeout)
        for suffix, value in [('stdout', result.stdout), ('stderr', result.stderr)]:
            (self.work / (phase + '.' + suffix)).write_text(value)
        if result.returncode:
            raise RuntimeError('lab_phase_failed_' + phase)
        return result.stdout.lstrip('\ufeff').strip()

    def ps(self, code, phase, timeout=120):
        bootstrap = "[Console]::InputEncoding=[Text.UTF8Encoding]::new($false);[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';& ([ScriptBlock]::Create([Console]::In.ReadToEnd()))"
        return self.command(['ssh', *OPTIONS, HOST, 'powershell.exe -NoProfile -NonInteractive -EncodedCommand '
            + base64.b64encode(bootstrap.encode('utf-16le')).decode()], phase, text=code, timeout=timeout)


def run(work, agent_payload, probe_payload, online_approved=False):
    identifier = uuid.uuid4().hex
    work = work / ('native-' + identifier)
    work.mkdir(mode=0o700)
    lab = Lab(work)
    files = {}
    with zipfile.ZipFile(work / 'payload.zip', 'x', compression=zipfile.ZIP_DEFLATED) as archive:
        for kind, source in [('agent', agent_payload), ('probe', probe_payload)]:
            paths = source.rglob('*') if kind == 'agent' else [source / name for name in
                ('Sikkerheit.UpdateProbe.dll', 'Sikkerheit.UpdateProbe.deps.json', 'Sikkerheit.UpdateProbe.runtimeconfig.json')]
            for path in sorted(paths):
                if path.is_symlink(): raise RuntimeError('payload_symlink_refused')
                if path.is_file():
                    name = kind + '/' + path.relative_to(source).as_posix()
                    files[name] = hashlib.sha256(path.read_bytes()).hexdigest()
                    archive.write(path, name)
    required = ['agent/Sikkerheit.Agent.exe', 'agent/Sikkerheit.Agent.Collectors.dll', 'probe/Sikkerheit.UpdateProbe.dll']
    if not all(name in files for name in required): raise RuntimeError('published_payloads_required')
    source_files = [ROOT / 'src/Agent/Sikkerheit.Agent.Collectors/Updates/UpdateDiagnostics.cs',
        ROOT / 'src/Agent/Sikkerheit.Agent.Collectors/Updates/WindowsUpdateSearch.cs',
        ROOT / 'src/Agent/Sikkerheit.Agent/Windows/UpdateDiagnosticsCommand.cs', ROOT / 'src/Agent/Sikkerheit.Agent/Program.cs']
    sources = {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest() for path in source_files}
    (work / 'source-hashes.json').write_text(json.dumps(sources, indent=2) + '\n')
    remote = json.loads(lab.ps("$p=Join-Path ([IO.Path]::GetTempPath()) 'SikkerheitUpdate-" + identifier + "';"
        "if(Test-Path -LiteralPath $p){throw 'existing_stage_refused'};[IO.Directory]::CreateDirectory($p)|Out-Null;"
        "$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User;"
        "$acl=[Security.AccessControl.DirectorySecurity]::new();$acl.SetOwner($sid);$acl.SetAccessRuleProtection($true,$false);"
        "foreach($id in @($sid.Value,'S-1-5-18','S-1-5-32-544')){"
        "$who=[Security.Principal.SecurityIdentifier]::new($id);"
        "$rule=[Security.AccessControl.FileSystemAccessRule]::new($who,'FullControl','ContainerInherit,ObjectInherit','None','Allow');"
        "$acl.AddAccessRule($rule)};[IO.Directory]::SetAccessControl($p,$acl);"
        "[IO.File]::WriteAllText((Join-Path $p 'owner.txt')," + literal(identifier) + ");"
        "@{root=$p}|ConvertTo-Json -Compress", 'create-stage'))['root']
    if not re.fullmatch(r'[A-Za-z]:\\[^\r\n]+\\SikkerheitUpdate-' + identifier, remote):
        raise RuntimeError('unexpected_stage_path')
    (work / 'remote.json').write_text(json.dumps({'root': remote, 'identifier': identifier}, indent=2) + '\n')
    uploaded = False
    try:
        before = json.loads(lab.ps(baseline(), 'baseline-before'))
        (work / 'baseline-before.json').write_text(json.dumps(before, indent=2) + '\n')
        lab.command(['scp', *OPTIONS, str(work / 'payload.zip'), HOST + ':' + remote.replace('\\', '/') + '/payload.zip'], 'upload')
        zip_hash = hashlib.sha256((work / 'payload.zip').read_bytes()).hexdigest()
        manifest = json.dumps(files)
        lab.ps('$p=' + literal(remote) + ';if((Get-FileHash (Join-Path $p "payload.zip") -Algorithm SHA256).Hash.ToLowerInvariant() -ne '
            + literal(zip_hash) + "){throw 'zip_hash_mismatch'};Expand-Archive -LiteralPath (Join-Path $p 'payload.zip') -DestinationPath $p;"
            + '$manifest=' + literal(manifest) + '|ConvertFrom-Json;foreach($property in $manifest.PSObject.Properties){'
            + '$file=Join-Path $p $property.Name;if((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant() -ne $property.Value)'
            + "{throw 'file_hash_mismatch'}};@{verified=$manifest.PSObject.Properties.Count}|ConvertTo-Json -Compress", 'verify-payload')
        uploaded = True
        results = {}
        cases = [('source-profile', 'probe\\Sikkerheit.UpdateProbe.dll', '--source-profile'),
            ('isolation-tests', 'probe\\Sikkerheit.UpdateProbe.dll', '--self-test'),
            ('cached-probe', 'probe\\Sikkerheit.UpdateProbe.dll', '--diagnose-updates --cached'),
            ('cached-agent', 'agent\\Sikkerheit.Agent.exe', '--diagnose-updates --cached'),
            ('cached-powershell', 'probe\\Sikkerheit.UpdateProbe.dll', '--independent-powershell')]
        for label, filename, arguments in cases:
            invocation = ('& dotnet ' if filename.endswith('.dll') else '& ') + literal(remote + '\\' + filename)
            code = '$raw=@(' + invocation + ' ' + arguments + ');$exit=$LASTEXITCODE;'
            code += "@{exitCode=$exit;json=($raw -join [Environment]::NewLine)}|ConvertTo-Json -Depth 3 -Compress"
            response = json.loads(lab.ps(code, label, timeout=100))
            results[label] = {'exitCode': response['exitCode'], 'value': json.loads(response['json'])}
            (work / (label + '.json')).write_text(json.dumps(results[label], indent=2, ensure_ascii=False) + '\n')
        profile = results['source-profile']['value']
        assert profile['osArchitecture'] == profile['processArchitecture'] == 'X64', 'native_x64_required'
        for relative, digest in sources.items():
            if relative.endswith('/Program.cs'): continue
            assert profile['sources'][Path(relative).name] == digest, 'compiled_source_mismatch'
        assert results['isolation-tests']['value']['passed'], 'native_isolation_failed'
        diagnostics = [results[key]['value'] for key in ('cached-probe', 'cached-agent', 'cached-powershell')]
        for value in diagnostics:
            assert value['mode'] == 'cached' and value['sourceFreshnessVerified'] is False
            assert value['schemaVersion'] == 'sikkerheit-windows-update-diagnostic-v1'
        def identity(value):
            return sorted((item['updateId'].lower(), item['revision'], tuple(sorted(item['kbArticleIds']))) for item in value['updates'])
        compare = all(identity(value) == identity(diagnostics[0]) and value['reportedUpdateCount'] == diagnostics[0]['reportedUpdateCount']
            and value['searchStatus'] == diagnostics[0]['searchStatus'] for value in diagnostics)
        assert compare, 'native_search_disagreement'
        native_success = all(value['searchComplete'] for value in diagnostics)
        online = None
        if online_approved:
            invocation = '& ' + literal(remote + '\\agent\\Sikkerheit.Agent.exe')
            response = json.loads(lab.ps('$raw=@(' + invocation + ' --diagnose-updates --online);$exit=$LASTEXITCODE;'
                + "@{exitCode=$exit;json=($raw -join [Environment]::NewLine)}|ConvertTo-Json -Depth 3 -Compress", 'online-agent', timeout=150))
            online = {'exitCode': response['exitCode'], 'value': json.loads(response['json'])}
            assert online['value']['mode'] == 'online', 'online_mode_mismatch'
            (work / 'online-agent.json').write_text(json.dumps(online, indent=2, ensure_ascii=False) + '\n')
            post = json.loads(lab.ps('$raw=@(& dotnet ' + literal(remote + '\\probe\\Sikkerheit.UpdateProbe.dll')
                + ' --independent-powershell);$exit=$LASTEXITCODE;'
                + "@{exitCode=$exit;json=($raw -join [Environment]::NewLine)}|ConvertTo-Json -Depth 3 -Compress", 'cached-after-online', timeout=100))
            post_value = json.loads(post['json'])
            assert post_value['mode'] == 'cached' and not post_value['sourceFreshnessVerified']
            (work / 'cached-after-online.json').write_text(json.dumps({'exitCode': post['exitCode'], 'value': post_value}, indent=2, ensure_ascii=False) + '\n')
            online['cachedComparison'] = identity(post_value) == identity(online['value']) \
                and post_value['reportedUpdateCount'] == online['value']['reportedUpdateCount']
        after = json.loads(lab.ps(baseline(), 'baseline-after'))
        (work / 'baseline-after.json').write_text(json.dumps(after, indent=2) + '\n')
        preserved = all(before[key] == after[key] for key in ('boot', 'build', 'ubr', 'agentServices',
            'agentProgramExists', 'agentDataExists', 'windowsUpdatePolicySha256'))
        assert preserved, 'protected_baseline_changed'
        for path in source_files:
            assert hashlib.sha256(path.read_bytes()).hexdigest() == sources[str(path.relative_to(ROOT))], 'source_changed_during_run'
        summary = {'cachedNativeSearchSucceeded': native_success, 'independentComparison': compare,
            'reportedUpdateCount': diagnostics[0]['reportedUpdateCount'], 'assessmentStatus': diagnostics[0]['assessmentStatus'],
            'nativeIsolationCases': len(results['isolation-tests']['value']['results']), 'protectedBaselinePreserved': preserved,
            'serviceStatesBefore': before['services'], 'serviceStatesAfter': after['services'],
            'onlineSearchPerformed': online_approved, 'onlineResult': None if online is None else
                {key: online['value'][key] for key in ('searchStatus', 'searchComplete', 'sourceFreshnessVerified', 'assessmentStatus', 'reportedUpdateCount', 'errorCode')},
            'cachedAfterOnlineComparison': None if online is None else online['cachedComparison']}
        (work / 'qualification.json').write_text(json.dumps(summary, indent=2) + '\n')
        return work, summary
    finally:
        if remote:
            code = '$p=' + literal(remote) + ';$expected=' + literal(identifier) + ';'
            code += "if((Split-Path $p -Leaf) -ne ('SikkerheitUpdate-'+$expected)){throw 'cleanup_path_refused'};"
            code += "if([IO.File]::ReadAllText((Join-Path $p 'owner.txt')) -ne $expected){throw 'cleanup_owner_refused'};"
            code += "$busy=@(Get-CimInstance Win32_Process|Where-Object{$_.Name -in @('Sikkerheit.Agent.exe','dotnet.exe') -and $_.CommandLine -and $_.CommandLine.Contains($p)});"
            code += "if($busy.Count){throw 'cleanup_process_still_running'};Remove-Item -LiteralPath $p -Recurse -Force;"
            code += "@{removed=(-not(Test-Path -LiteralPath $p))}|ConvertTo-Json -Compress"
            cleanup = json.loads(lab.ps(code, 'cleanup'))
            assert cleanup['removed'], 'native_stage_cleanup_failed'
            (work / 'cleanup.json').write_text(json.dumps({'removed': True, 'payloadVerified': uploaded}) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', action='store_true')
    parser.add_argument('--online-approved', action='store_true', help='Only after explicit approval for this one default-source search.')
    parser.add_argument('--work', type=Path, default=ROOT / '.dev/windows-update-20261026')
    parser.add_argument('--agent-payload', type=Path, required=True)
    parser.add_argument('--probe-payload', type=Path, default=ROOT / 'tools/windows-update/UpdateProbe/bin/Debug/net10.0')
    args = parser.parse_args()
    if not args.run:
        print(json.dumps({'mode': 'plan', 'host': HOST, 'cachedOnly': not args.online_approved,
            'onlineSearchRequiresPriorApproval': True, 'installs': False, 'changesServicesOrTasks': False}))
        return
    os.umask(0o077)
    args.work.mkdir(mode=0o700, exist_ok=True)
    work, summary = run(args.work, args.agent_payload, args.probe_payload, args.online_approved)
    print(json.dumps({'work': str(work), **summary}))


if __name__ == '__main__':
    main()
