"""Read-only SSH deployment inventory. Output includes private proxy configuration.

Pipe stdout directly to a private local evidence file; never print the full result.
No Docker run/up, network connect, reload, migrations or remote file writes.
"""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import subprocess


def run(args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=30, check=False)
    if result.returncode:
        return {"available": False, "exitCode": result.returncode}
    return result.stdout


def json_run(args):
    result = run(args)
    return json.loads(result) if isinstance(result, str) else result


def file_record(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 524288:
        return {"available": False}
    body = path.read_bytes()
    return {"sha256": hashlib.sha256(body).hexdigest(), "content": body.decode(),
            "mode": oct(path.stat().st_mode & 0o777)}


def main():
    containers = json_run(["docker", "inspect", *run(["docker", "ps", "-aq"]).split()])
    rows = []
    for item in containers:
        state = item["State"]
        labels = item["Config"].get("Labels") or {}
        rows.append({
            "name": item["Name"].lstrip("/"), "id": item["Id"], "imageId": item["Image"],
            "image": item["Config"]["Image"], "startedAt": state["StartedAt"],
            "status": state["Status"], "health": state.get("Health", {}).get("Status"),
            "restartCount": item["RestartCount"], "ports": item["HostConfig"]["PortBindings"],
            "networks": {name: {"ip": value["IPAddress"], "gateway": value["Gateway"]}
                         for name, value in item["NetworkSettings"]["Networks"].items()},
            "compose": {key: labels.get("com.docker.compose." + key)
                        for key in ("project", "service", "project.config_files", "project.working_dir")},
        })
        if item["Name"] == "/atlas-edge-caddy-1":
            rows[-1]["mounts"] = [{key: mount.get(key) for key in ("Type", "Source", "Destination", "RW")}
                                   for mount in item["Mounts"]]
            rows[-1]["command"] = item["Config"].get("Cmd")
    networks = json_run(["docker", "network", "inspect", *run(["docker", "network", "ls", "-q"]).split()])
    public_networks = [{"name": n["Name"], "id": n["Id"], "internal": n["Internal"],
                        "ipam": n["IPAM"].get("Config"),
                        "containers": {v["Name"]: v["IPv4Address"] for v in (n.get("Containers") or {}).values()}}
                       for n in networks]
    operator = {}
    path = Path("/srv/sikkerheit-test-artifacts/operator.env")
    if path.is_file() and not path.is_symlink():
        for line in path.read_text().splitlines():
            key, sep, value = line.partition("=")
            if sep and key in {"SIKKERHEIT_PROJECT", "SIKKERHEIT_IMAGE", "SIKKERHEIT_ROOT", "SIKKERHEIT_HTTP_PORT"}:
                operator[key] = value
    root = Path("/srv/sikkerheit-test")
    config = json.loads((root / "config/appsettings.vps.json").read_text())
    hosting = config.get("Hosting", {})
    gate = root / "config/restore-gate.json"
    public_gate = None
    if gate.is_file() and not gate.is_symlink():
        value = json.loads(gate.read_text())
        public_gate = {key: value.get(key) for key in ("state", "journalQualified", "independentRecoveryVerified")}
    usage = shutil.disk_usage("/")
    sources = [Path("/etc/atlas-edge/Caddyfile"), Path("/opt/atlas/deploy/edge.compose.yaml"),
               Path("/opt/sikkerheit/infra/vps/compose.yml"),
               Path("/opt/sikkerheit/infra/vps/compose.hostinger-test.yml")]
    migrations = Path("/opt/sikkerheit/src/Sikkerheit.Host/Data/Migrations")
    result = {
        "capturedAt": datetime.now(timezone.utc).isoformat(), "readOnly": True,
        "identity": run(["uname", "-snrm"]), "uptime": run(["uptime"]),
        "memory": run(["free", "-m"]), "disk": {"total": usage.total, "free": usage.free},
        "dockerVersion": run(["docker", "version", "--format", "{{.Server.Version}}"]),
        "composeVersion": run(["docker", "compose", "version", "--short"]),
        "containerStats": run(["docker", "stats", "--no-stream", "--format", "{{json .}}"]),
        "containers": rows, "networks": public_networks,
        "routes": run(["ip", "-j", "route", "show"]),
        "listeners": run(["ss", "-lnt"]),
        "caddyVersion": run(["docker", "exec", "atlas-edge-caddy-1", "caddy", "version"]),
        "caddyRuntime": run(["docker", "exec", "atlas-edge-caddy-1", "wget", "-qO-", "http://127.0.0.1:2019/config/"]),
        "files": {str(p): file_record(p) for p in sources},
        "operator": operator,
        "hosting": {key: hosting.get(key) for key in ("Profile", "AllowSoftwareKeys", "KnownProxies", "PortalHosts", "AgentHosts")},
        "restore": config.get("Restore"), "restoreGate": public_gate,
        "migrationHashes": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(migrations.glob("*.sql"))},
        "backupUnits": run(["systemctl", "list-unit-files", "--no-pager", "sikkerheit*"]),
        "backupTimers": run(["systemctl", "list-timers", "--all", "--no-pager", "sikkerheit*"]),
        "images": run(["docker", "image", "ls", "sikkerheit-vps", "--format", "{{json .}}"]),
        "imageAvailability": {name: run(["docker", "image", "inspect", name, "--format", "{{.Id}}"])
                              for name in ("sikkerheit-vps:hostinger-test-20261018",
                                           "sikkerheit-vps:company-m365-pilot-20261021-candidate01")},
        "backupUnitState": run(["systemctl", "show", "sikkerheit-test-backup.service", "sikkerheit-test-backup.timer",
                                "--property=Id,LoadState,ActiveState,UnitFileState"]),
        "databaseRoles": run(["docker", "exec", "sikkerheit-test-db-1", "psql", "-X", "-qAt", "-U", "postgres",
                              "-d", "sikkerheit", "-c", "BEGIN READ ONLY; SET LOCAL statement_timeout='5s'; "
                              "SELECT json_agg(json_build_object('name',rolname,'super',rolsuper,'bypassRls',rolbypassrls,"
                              "'createDb',rolcreatedb,'createRole',rolcreaterole)) FROM pg_roles "
                              "WHERE rolname IN ('sikkerheit_app','sikkerheit_owner'); ROLLBACK;"]),
        "applicationRelations": run(["docker", "exec", "sikkerheit-test-db-1", "psql", "-X", "-qAt", "-U", "postgres",
                                     "-d", "sikkerheit", "-c", "BEGIN READ ONLY; SET LOCAL statement_timeout='5s'; "
                                     "SELECT json_build_object('tables',count(*)) FROM pg_class c JOIN pg_namespace n "
                                     "ON n.oid=c.relnamespace WHERE n.nspname IN ('public','app') "
                                     "AND c.relkind IN ('r','p'); ROLLBACK;"]),
    }
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
