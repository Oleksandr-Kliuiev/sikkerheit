"""Run the same .NET matcher compiled into WIN-016; private index-only response protocol."""
import json
import hashlib
import os
from pathlib import Path
import shutil
import subprocess

from inventory_bridge import require
from plan_inventory import decode

DEFAULT_ENGINE = Path(__file__).with_name('SoftwareProbe') / 'bin/Debug/net10.0/Sikkerheit.SoftwareProbe.dll'
MATCHER_SOURCE = Path(__file__).resolve().parents[2] / 'src/Sikkerheit.Host/Assessment/SoftwareProductMatching.cs'


def dotnet_path():
    return shutil.which('dotnet') or str(Path.home() / '.dotnet/dotnet')


def match_products(products, catalog, engine=DEFAULT_ENGINE, dotnet=None):
    require(Path(engine).is_file(), 'software_engine_not_built')
    request = {'products': [{key: row[key] for key in ('name', 'publisher', 'version', 'architecture')} for row in products],
        'catalog': catalog}
    environment = {key: value for key, value in os.environ.items() if not key.upper().startswith(('DOTNET_', 'CORECLR_', 'COMPLUS_'))}
    environment.update(DOTNET_NOLOGO='1', DOTNET_CLI_TELEMETRY_OPTOUT='1')
    result = subprocess.run([dotnet or dotnet_path(), str(Path(engine).absolute())], input=json.dumps(request, ensure_ascii=False),
        text=True, encoding='utf-8', capture_output=True, timeout=30, env=environment, check=False)
    require(result.returncode == 0 and len(result.stdout) <= 4 * 1024 * 1024, 'software_engine_failed')
    response = decode(result.stdout)
    require(isinstance(response, dict) and set(response) == {'matcherSourceSha256', 'matches'} and isinstance(response['matches'], list)
        and len(response['matches']) == len(products), 'invalid_software_engine_response')
    require(response['matcherSourceSha256'] == hashlib.sha256(MATCHER_SOURCE.read_bytes()).hexdigest(), 'software_engine_rebuild_required')
    for index, row in enumerate(response['matches']):
        require(isinstance(row, dict) and set(row) == {'productIndex', 'catalogIndex', 'matchCount', 'matchStatus', 'versionStatus'},
            'invalid_software_engine_response')
        require(type(row['productIndex']) is int and row['productIndex'] == index and type(row['matchCount']) is int
            and 0 <= row['matchCount'] <= len(catalog), 'invalid_software_engine_response')
        catalog_index = row['catalogIndex']
        if row['matchStatus'] == 'matched':
            require(type(catalog_index) is int and 0 <= catalog_index < len(catalog) and row['matchCount'] == 1,
                'invalid_software_engine_response')
            require(row['versionStatus'] in ('outdated', 'current', 'newer_than_catalog', 'unknown'), 'invalid_software_engine_response')
        else:
            require(catalog_index is None and row['versionStatus'] == 'unknown'
                and (row['matchStatus'] == 'unmapped' and row['matchCount'] == 0
                    or row['matchStatus'] == 'ambiguous' and row['matchCount'] > 1), 'invalid_software_engine_response')
    return response['matches']
