"""Offline compile-only Windows CLR4 host using an already installed SDK's refs.

No restore, download, Windows execution, framework installation or release approval.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from password_audit.runtime_manifest import RuntimeInputError, regular_bytes

HERE = Path(__file__).resolve().parent / 'native_launcher'
SOURCES = ('Program.cs', 'HeldPaths.cs', 'BundleManifest.cs', 'StrictJson.cs', 'Authenticode.cs')


def inspect_clr4(raw):
    """Read architecture/CLR headers without loading the generated assembly."""
    def number(offset, code):
        if offset < 0 or offset + struct.calcsize(code) > len(raw):
            raise RuntimeInputError('native_launcher_pe_invalid')
        return struct.unpack_from(code, raw, offset)[0]
    if len(raw) < 256 or raw[:2] != b'MZ':
        raise RuntimeInputError('native_launcher_pe_invalid')
    pe = number(60, '<I')
    if raw[pe:pe + 4] != b'PE\0\0' or number(pe + 4, '<H') != 0x8664:
        raise RuntimeInputError('native_launcher_amd64_required')
    count, optional_size = number(pe + 6, '<H'), number(pe + 20, '<H')
    optional = pe + 24
    if not 1 <= count <= 16 or number(optional, '<H') != 0x20b:
        raise RuntimeInputError('native_launcher_pe_invalid')
    def address(rva):
        for index in range(count):
            section = optional + optional_size + index * 40
            size = max(number(section + 8, '<I'), number(section + 16, '<I'))
            virtual = number(section + 12, '<I')
            if virtual <= rva < virtual + size:
                return number(section + 20, '<I') + rva - virtual
        raise RuntimeInputError('native_launcher_pe_invalid')
    clr = address(number(optional + 112 + 14 * 8, '<I'))
    metadata = address(number(clr + 8, '<I'))
    if raw[metadata:metadata + 4] != b'BSJB' or number(clr + 16, '<I') & 1 != 1:
        raise RuntimeInputError('native_launcher_clr_required')
    length = number(metadata + 12, '<I')
    if not 1 <= length <= 64:
        raise RuntimeInputError('native_launcher_clr_required')
    version = raw[metadata + 16:metadata + 16 + length].rstrip(b'\0')
    if version != b'v4.0.30319':
        raise RuntimeInputError('native_launcher_clr4_required')
    return {'machine': 'AMD64', 'metadataVersion': version.decode(), 'ilOnly': True}


def build(sdk, output):
    sdk, output = Path(sdk), Path(output)
    dotnet = sdk.parent.parent / ('dotnet.exe' if sys.platform == 'win32' else 'dotnet')
    inputs = [HERE / name for name in SOURCES] + [HERE / 'app.manifest']
    compiler = sdk / 'Roslyn/bincore/csc.dll'
    references = [sdk / 'ref/mscorlib.dll', sdk / 'ref/netstandard.dll']
    if not dotnet.is_file() or output.exists() or output.is_symlink() or not output.parent.is_dir():
        raise RuntimeInputError('native_launcher_local_sdk_and_fresh_output_required')
    pins = {str(p): hashlib.sha256(regular_bytes(p, 32 * 1024 * 1024)).hexdigest()
        for p in [*inputs, dotnet, compiler, *references]}
    for parent in (output.parent, *output.parent.parents):
        if parent.is_symlink():
            raise RuntimeInputError('runtime_link_refused')
    created, identity = False, None
    try:
        output.mkdir(mode=0o700); created = True
        info = output.lstat(); identity = (info.st_dev, info.st_ino)
        executable = output / 'Sikkerheit.PasswordAudit.exe'
        command = [str(dotnet), str(compiler), '/nologo', '/noconfig', '/nostdlib+', '/langversion:5',
            '/target:exe', '/platform:x64', '/deterministic+', '/optimize+', '/debug-', '/warnaserror+',
            *('/r:' + str(path) for path in references), '/out:' + str(executable),
            '/win32manifest:' + str(HERE / 'app.manifest'), *(str(HERE / name) for name in SOURCES)]
        result = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
        if result.returncode or len(result.stdout) + len(result.stderr) > 65536:
            raise RuntimeInputError('native_launcher_compile_failed')
        for name, expected in pins.items():
            if hashlib.sha256(regular_bytes(Path(name), 32 * 1024 * 1024)).hexdigest() != expected:
                raise RuntimeInputError('native_launcher_build_input_changed')
        raw = regular_bytes(executable, 2 * 1024 * 1024)
        details = inspect_clr4(raw)
        executable.chmod(0o600)
        receipt = {'schemaVersion': 'password-native-launcher-build-v1', 'targetFramework': '.NETFramework,Version=v4.8',
            'frameworkRequirement': 'Windows .NET Framework 4.8 with its built-in netstandard facade',
            'executable': str(executable), 'executableSha256': hashlib.sha256(raw).hexdigest(),
            'executableBytes': len(raw), 'pe': details, 'buildInputSha256': pins, 'compilerCommand': command,
            'downloadsPerformed': False, 'restorePerformed': False, 'frameworkInstalled': False,
            'nativeWindowsExecuted': False, 'nativeWindowsQualified': False, 'productionReleaseApproved': False,
            'authenticodeSigned': False, 'newRuntimeDependencyDistributed': False}
        (output / 'build-receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
        return receipt
    except BaseException:
        if created:
            current = output.lstat()
            if (current.st_dev, current.st_ino) != identity or output.is_symlink():
                raise RuntimeInputError('native_launcher_cleanup_identity_changed') from None
            shutil.rmtree(output)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sdk', type=Path, default=Path.home() / '.dotnet/sdk/10.0.402')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.sdk.resolve(), args.output.absolute()), sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError):
        print('password_native_launcher_failed: local_build_failed', file=sys.stderr)
        raise SystemExit(1) from None
