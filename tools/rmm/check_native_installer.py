"""Guards for the active native MSI authoring path; actual MSI and lifecycle checks run on Windows."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def check(product, builder, entrypoint, actions, workflow):
    errors = []
    requirements = {
        'SYSTEM-only data ACL': ('O:SYG:SYD:P(A;OICI;FA;;;SY)', product),
        'deferred SYSTEM recovery': ("@('ConfigureRecovery',3090,'AgentExe','--installer-configure-recovery')", product),
        'final uninstall cleanup': ('REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE', product),
        'transactional major upgrade': ('RemoveExistingProducts=1501', product),
        'rollback recovery after old product restoration': ("@('RollbackRecovery',3362,'System64Folder'", product),
        'rollback non-crash recovery': ("Add-MsiSequence RollbackRecoveryFlag 1851", product),
        'approved downgrade replaces files': ("REINSTALLMODE='amus'", product),
        'native architecture gate': ('NATIVEARCH =', product),
        'workstation only': ('MsiNTProductType = 1', product),
        'hidden proxy': ("MsiHiddenProperties='PROXY'", product),
        'native cabinet builder': ('System32\\makecab.exe', builder),
        'version preservation': ('$fileVersion=[string]', builder),
        'active native entrypoint': ('Native\\Build-Msi.ps1', entrypoint),
        'SYSTEM action authorization': ('WindowsIdentity.GetCurrent().IsSystem', actions),
        'recovery delay': ('60000', actions),
        'non-crash recovery': ('SetFailureFlag(service, 4, ref flag)', actions),
        'no data parent traversal': ('FileAttributes.ReparsePoint', actions),
    }
    for name, (needle, text) in requirements.items():
        if needle not in text:
            errors.append('[native installer] missing '+name)
    if 'wix ' in entrypoint.lower() or 'wix_version' in workflow.lower() or 'wix --' in workflow.lower():
        errors.append('[native installer] release still depends on WiX')
    return errors


def main():
    installer = ROOT/'src/Agent/Installer'
    errors = check((installer/'Native/Product.ps1').read_text(), (installer/'Native/Build-Msi.ps1').read_text(),
                   (installer/'build.ps1').read_text(), (ROOT/'src/Agent/Sikkerheit.Agent/Windows/InstallerActions.cs').read_text(),
                   (ROOT/'.github/workflows/agent-release.yml').read_text())
    for error in errors:
        print(error)
    if not errors:
        print('PASS active native MSI authoring guards')
    return bool(errors)


if __name__ == '__main__':
    sys.exit(main())
