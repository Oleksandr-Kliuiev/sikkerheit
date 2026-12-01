"""Static check of the MSI description (src/Agent/Installer/Package.wxs) against the pieces of the repository it must agree with.

WiX cannot be built without Windows here, so what a build would only run is checked as text: the conditions of installation,
the recovery actions, the properties, the data directory, and the names shared with the agent and the RMM script (06 «Распространение
агента через RMM»). Run: python3 -I tools/rmm/check_installer.py. Exit code 1 and "[installer] ..." lines on any violation.
"""
from __future__ import annotations

import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WXS = ROOT / "src/Agent/Installer/Package.wxs"
SCRIPT = ROOT / "tools/rmm/Sikkerheit-Rmm.ps1"
PROGRAM = ROOT / "src/Agent/Sikkerheit.Agent/Program.cs"
ENVIRONMENT = ROOT / "src/Agent/Sikkerheit.Agent/Runtime/AgentEnvironment.cs"

NS = {"w": "http://wixtoolset.org/schemas/v4/wxs", "util": "http://wixtoolset.org/schemas/v4/wxs/util"}


def _find(root: ET.Element, path: str) -> list[ET.Element]:
    return root.findall(path, NS)


def check(wxs_text: str, script_text: str, program_text: str, environment_text: str) -> list[str]:
    problems: list[str] = []
    try:
        root = ET.fromstring(wxs_text)
    except ET.ParseError as error:
        return [f"[installer] Package.wxs is not well-formed XML: {error}"]
    package = root.find("w:Package", NS)
    if package is None:
        return ["[installer] no Package element"]

    # names shared with the RMM script and the agent
    product = re.search(r"\$script:ProductName\s*=\s*'([^']+)'", script_text)
    if not product or product.group(1) != package.get("Name"):
        problems.append("[installer] Package Name differs from $script:ProductName of the RMM script (the uninstall search uses it)")
    service_name = re.search(r'ServiceName\s*=\s*"([^"]+)"', program_text)
    install = package.find(".//w:ServiceInstall", NS)
    if install is None:
        problems.append("[installer] no ServiceInstall")
    else:
        if not service_name or install.get("Name") != service_name.group(1):
            problems.append("[installer] ServiceInstall Name differs from AgentHost.ServiceName")
        if install.get("Account") != "LocalSystem":
            problems.append("[installer] the service must run as LocalSystem")
        if install.get("Start") != "auto":
            problems.append("[installer] the service must start automatically")
        config = install.find("util:ServiceConfig", NS)
        if config is None:
            problems.append("[installer] no recovery actions (util:ServiceConfig)")
        else:
            for attribute in ("FirstFailureActionType", "SecondFailureActionType", "ThirdFailureActionType"):
                if config.get(attribute) != "restart":
                    problems.append(f"[installer] recovery action {attribute} must be restart")
            failure_flag = install.find("w:ServiceConfig", NS)
            if failure_flag is None or failure_flag.get("FailureActionsWhen") != "failedToStopOrReturnedError" or failure_flag.get("OnInstall") != "yes" or failure_flag.get("OnReinstall") != "yes":
                problems.append("[installer] recovery actions must also apply when the service stops with an error code")
            if config.get("RestartServiceDelayInSeconds") != "60":
                problems.append("[installer] the restart must be 1 minute after a failure")
    control = package.find(".//w:ServiceControl", NS)
    if control is None or control.get("Stop") != "both" or control.get("Remove") != "uninstall" or control.get("Start") != "install":
        problems.append("[installer] ServiceControl must start on install, stop on install and uninstall and remove the service")

    # upgrade and rollback keep the data directory
    upgrade = package.find("w:MajorUpgrade", NS)
    if upgrade is None or upgrade.get("AllowDowngrades") != "yes":
        problems.append("[installer] MajorUpgrade must allow downgrades (rollback to an approved version)")
    elif upgrade.get("Schedule") != "afterInstallInitialize":
        problems.append("[installer] MajorUpgrade must remove the previous service/files inside the transaction afterInstallInitialize")

    reinstall = package.find("w:Property[@Id='REINSTALLMODE']", NS)
    if reinstall is None or reinstall.get("Value") != "amus":
        problems.append("[installer] approved downgrades must replace higher file versions (REINSTALLMODE=amus)")

    # conditions of installation
    conditions = [c.get("Condition", "") for c in _find(package, "w:Launch")]
    required = {
        "client OS": "MsiNTProductType = 1",
        "64-bit OS": "VersionNT64",
        "matching native package": '("$(sys.BUILDARCH)" = "x64" AND NATIVEARCH = "AMD64") OR ("$(sys.BUILDARCH)" = "arm64" AND NATIVEARCH = "ARM64")',
        "native OS build": 'NATIVEWINDOWSBUILD >= 17763 AND ("$(sys.BUILDARCH)" <> "arm64" OR NATIVEWINDOWSBUILD >= 22000)',
        "proxy without credentials": 'NOT (PROXY >< "@")',
    }
    for title, fragment in required.items():
        matches = (lambda c: c == fragment) if title in ("matching native package", "native OS build") else (lambda c: fragment in c)
        if not any(matches(c) for c in conditions):
            problems.append(f"[installer] no launch condition: {title} ({fragment})")
    build = re.search(r"\$script:MinimumBuild\s*=\s*(\d+)", script_text)
    if not build or build.group(1) != "17763":
        problems.append("[installer] the minimum build of the RMM script is not 17763")
    arch = package.find(".//w:RegistrySearch[@Id='NativeArchitecture']", NS)
    if arch is None or arch.get("Name") != "PROCESSOR_ARCHITECTURE" or arch.get("Bitness") != "always64":
        problems.append("[installer] the native architecture must be read from PROCESSOR_ARCHITECTURE of the 64-bit registry view")

    native_build = package.find(".//w:Property[@Id='NATIVEWINDOWSBUILD']/w:RegistrySearch", NS)
    if native_build is None or native_build.get("Name") != "CurrentBuildNumber" or native_build.get("Bitness") != "always64" or native_build.get("Key") != r"SOFTWARE\Microsoft\Windows NT\CurrentVersion":
        problems.append("[installer] native build must come from the 64-bit CurrentVersion registry, not MSI WindowsBuild")

    # properties
    proxy = package.find("w:Property[@Id='PROXY']", NS)
    if proxy is None or proxy.get("Secure") != "yes":
        problems.append("[installer] the public property PROXY must be declared with Secure=yes")
    if proxy is None or proxy.get("Hidden") != "yes":
        problems.append("[installer] PROXY must be hidden from the installer log")
    if not re.search(r"public string\? Proxy", environment_text) or 'Section = "Agent"' not in environment_text:
        problems.append("[installer] AgentOptions has no Proxy in section Agent")
    values = [v.get("Value", "") for v in _find(package, ".//w:RegistryValue")]
    expected_arguments = '"--Agent:ServerUrl=$(ServerUrl)" "--Agent:Proxy=[PROXY]"'
    if install is None or install.get("Arguments") != expected_arguments:
        problems.append("[installer] service arguments must contain only the public origin and credential-free proxy")
    if _find(package, ".//w:RegistryValue[@Name='Environment']"):
        problems.append("[installer] service configuration must survive SCM deletion and rollback; do not use Environment")
    quote = package.find("w:Property[@Id='ProxyQuote']", NS)
    slash = package.find("w:Property[@Id='ProxyBackslash']", NS)
    safe_proxy = 'NOT PROXY OR (NOT (PROXY >< ProxyQuote) AND NOT (PROXY >< ProxyBackslash))'
    if quote is None or quote.get("Value") != '"' or slash is None or slash.get("Value") != chr(92) or safe_proxy not in conditions:
        problems.append("[installer] proxy must not inject service command line arguments")
    for value in values:
        if re.search(r"(?i)sikk_|enroll|secret|password|key", value):
            problems.append("[installer] a registry value mentions a key or a secret")

    # data directory
    default_dir = re.search(r'CommonApplicationData\), "Sikkerheit", "Agent"', environment_text)
    data = package.find(".//w:Directory[@Id='DATADIR']", NS)
    parent = package.find(".//w:Directory[@Id='DATAPARENT']", NS)
    if not default_dir or data is None or parent is None or data.get("Name") != "Agent" or parent.get("Name") != "Sikkerheit":
        problems.append(r"[installer] the data directory must be %ProgramData%\Sikkerheit\Agent as in AgentOptions")
    permissions = _find(package, ".//util:PermissionEx")
    if len(permissions) != 1 or permissions[0].get("User") != "SYSTEM" or permissions[0].get("GenericAll") != "yes":
        problems.append("[installer] the data directory must have exactly one permission: SYSTEM full control")
    remove = package.find(".//util:RemoveFolderEx", NS)
    if (remove is None or remove.get("On") != "uninstall" or remove.get("Property") != "AGENTDATAPATHFORCLEANUP"
            or remove.get("Condition") != 'REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE'):
        problems.append("[installer] final uninstall must remove the remembered data path, never during a major upgrade")
    cleanup = package.find("w:Property[@Id='AGENTDATAPATHFORCLEANUP']/w:RegistrySearch", NS)
    if (cleanup is None or cleanup.get("Root") != "HKLM" or cleanup.get("Key") != r"SOFTWARE\Sikkerheit\Agent"
            or cleanup.get("Name") != "DataDirectory" or cleanup.get("Type") != "raw" or cleanup.get("Bitness") != "always64"):
        problems.append("[installer] cleanup path must be loaded from the installed 64-bit registry before CostInitialize")
    folder = package.find(".//w:Component[@Id='DataDirectory']", NS)
    if folder is None or not folder.get("Guid"):
        problems.append("[installer] the data directory component needs a fixed Guid (the same in every version)")
    remembered = package.find(".//w:Component[@Id='DataDirectory']/w:RegistryValue[@Name='DataDirectory']", NS)
    if (remembered is None or remembered.get("Root") != "HKLM" or remembered.get("Key") != r"SOFTWARE\Sikkerheit\Agent"
            or remembered.get("Value") != "[DATADIR]" or remembered.get("KeyPath") != "yes"):
        problems.append("[installer] the data component must remember its installed path for final cleanup")

    # one entry per component guid, a fixed upgrade code, no secrets or fixed server in the file
    guids = [c.get("Guid") for c in _find(package, ".//w:Component") if c.get("Guid")]
    if len(guids) != len(set(guids)) or not package.get("UpgradeCode"):
        problems.append("[installer] component guids must be unique and UpgradeCode fixed")
    if re.search(r"sikk_[A-Za-z0-9_-]{10,}", wxs_text):
        problems.append("[installer] a registration key is in Package.wxs")
    return problems


def main() -> int:
    problems = check(WXS.read_text(encoding="utf-8"), SCRIPT.read_text(encoding="utf-8"),
                     PROGRAM.read_text(encoding="utf-8"), ENVIRONMENT.read_text(encoding="utf-8"))
    import runpy
    check_native = runpy.run_path(str(ROOT / "tools/rmm/check_native_installer.py"))["main"]
    native_failed = check_native()
    for problem in problems:
        print(problem)
    if not problems:
        print("installer: Package.wxs agrees with the agent and the RMM script")
    return 1 if problems or native_failed else 0


if __name__ == "__main__":
    sys.exit(main())
