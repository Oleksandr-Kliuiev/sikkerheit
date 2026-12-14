"""Summarize minimized Host image findings. The existing Trivy gate decides whether an image passes."""
import argparse
from collections import defaultdict
from datetime import datetime
import json
from pathlib import Path
import re
import sys
import tarfile

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from prepare import InvalidTool, ROOT, require, sha
import reports
import vulnerability_review

SCHEMA = 'sikkerheit-host-patch-reference-v1'
REFERENCE = ROOT / 'host-patch-reference.json'
MAX_ROWS = 60
LEVELS = {'critical': 'критическая', 'high': 'высокая', 'medium': 'средняя', 'low': 'низкая', 'unknown': 'не определена'}


def read(path):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= reports.MAX_REPORT,
            'bounded_regular_report_required')
    value = reports.decode(path.read_bytes())
    require(isinstance(value, dict), 'expected_object')
    return value


def label(value):
    # Only package names and versions go into Markdown. No free-form scanner strings or workflow commands.
    require(re.fullmatch(r'[a-zA-Z0-9@][a-zA-Z0-9.+~:/@_, -]*', reports.text(value, 512)), 'unsafe_patch_label')
    return value


def identity(image, updated):
    require(re.fullmatch('sha256:[a-f0-9]{64}', reports.text(image)), 'invalid_image_digest')
    stamp = datetime.fromisoformat(reports.text(updated, 64).replace('Z', '+00:00'))
    require(stamp.tzinfo is not None, 'database_time_required')
    return {'candidateImage': image, 'databaseUpdatedAt': stamp.isoformat()}


def collect(folder):
    facts = read(folder / 'image.json')
    provenance = read(folder / 'provenance.json')
    summary = read(folder / 'summary.json')
    require(facts.get('schemaVersion') == 'sikkerheit-security-ci-facts-v1'
            and facts.get('scanner') == 'trivy' and facts.get('mode') == 'image'
            and facts.get('coverageComplete') is True and summary.get('coverageComplete') is True
            and summary.get('gate') in ('passed', 'blocked')
            and isinstance(facts.get('findings'), list) and len(facts['findings']) == reports.number(summary.get('findings')),
            'complete_image_scan_required')
    require(provenance.get('schemaVersion') == 'sikkerheit-ci-image-scan-v1'
            and provenance.get('candidateRuntimeId') == provenance.get('candidateImage'), 'image_identity_mismatch')
    info = identity(provenance['candidateImage'], provenance['database']['metadata']['UpdatedAt'])
    rows = set()
    for entry in facts['findings']:
        require(entry['kind'] == 'reported_vulnerability' and entry['packageBound'] is True, 'unbound_package')
        fixed = entry['fixedVersion']
        rows.add((label(entry['package']), reports.vulnerability_id(entry['id']), label(entry['installedVersion']),
                  label(fixed) if fixed is not None else '', reports.severity(entry['severity'].upper())))
    return info, rows


def snapshot(info, rows):
    # A package can carry the same advisory across several versions. Track the pair once.
    packages = defaultdict(dict)
    for package, advisory, _, fixed, _ in rows:
        packages[package][advisory] = bool(fixed) or packages[package].get(advisory, False)
    return dict(info, schemaVersion=SCHEMA, packages=packages)


def reference_pairs(record):
    require(record.get('schemaVersion') == SCHEMA and isinstance(record.get('packages'), dict), 'invalid_reference')
    identity(record['candidateImage'], record['databaseUpdatedAt'])
    pairs = {}
    for package, advisories in record['packages'].items():
        require(isinstance(advisories, dict) and advisories, 'invalid_reference_package')
        for advisory, fixed in advisories.items():
            require(type(fixed) is bool, 'invalid_reference_status')
            pairs[label(package), reports.vulnerability_id(advisory)] = fixed
    return pairs


def table(lines, heading, columns, values):
    if not values:
        return
    lines.extend(['', '### ' + heading, '', '| ' + ' | '.join(columns) + ' |', '|' + ' --- |' * len(columns)])
    for row in values[:MAX_ROWS]:
        lines.append('| ' + ' | '.join(f'`{cell}`' for cell in row) + ' |')
    if len(values) > MAX_ROWS:
        lines.extend(['', f'Показано {MAX_ROWS} из {len(values)} строк.'])


def package_table(lines, rows, *, with_fix):
    grouped = defaultdict(set)
    for package, advisory, installed, fixed, severity in rows:
        if bool(fixed) == with_fix:
            grouped[severity, package, installed, fixed].add(advisory)

    # Keep the most serious issues visible even when the table is truncated.
    def priority(key):
        return tuple(LEVELS).index(key[0]), -len(grouped[key]), key

    values = []
    for key in sorted(grouped, key=priority):
        severity, package, installed, fixed = key
        ids = sorted(grouped[key])
        details = ', '.join(ids[:10]) + (f' … ещё {len(ids)-10}' if len(ids) > 10 else '')
        versions = [installed, fixed] if with_fix else [installed]
        values.append([package, *versions, LEVELS[severity], str(len(ids)), details])
    heading = 'Доступные обновления' if with_fix else 'Требуют разбора: исправленной версии пока нет'
    columns = ['Пакет', 'Установлено'] + (['Исправлено в'] if with_fix else [])
    table(lines, heading, columns + ['Важность', 'Количество', 'Уязвимости'], values)


def reviewed_list(lines, rows, reasons):
    grouped = defaultdict(set)
    for package, advisory, _, _, severity in rows:
        grouped[advisory, LEVELS[severity], reasons[package, advisory]].add(package)
    if grouped:
        lines.extend(['', '### Разобраны: сервис не использует уязвимый код', ''])
    for (advisory, level, reason), packages in sorted(grouped.items()):
        lines.append(f"- `{advisory}` ({', '.join(sorted(packages))}), важность {level}. {reason}")


def summarize(info, rows, reference, reasons):
    old = reference_pairs(reference)
    current = reference_pairs(snapshot(info, rows))
    added = current.keys() - old.keys()
    missing = old.keys() - current.keys()
    available = {key for key, fixed in current.items() if fixed}
    new_fixes = {key for key in available if old.get(key) is False}
    # A decision never hides a published fix.
    reviewed = (current.keys() - available) & reasons.keys()
    unreviewed = current.keys() - available - reviewed

    lines = [
        '## Обновления безопасности образа Sikkerheit', '',
        f"Проверена сборка `{info['candidateImage'][7:19]}` по базе Trivy от {info['databaseUpdatedAt'][:10]}. "
        f"Сравнение со сборкой `{reference['candidateImage'][7:19]}`.", '',
        '| Что показал сканер | Количество |', '| --- | ---: |',
        f'| Уникальные уязвимости | {len({key[1] for key in current})} |',
        f'| Замечания по пакетам | {len(current)} |',
        f'| Есть исправленная версия | {len(available)} |',
        f'| Из них ранее без исправления | {len(new_fixes)} |',
        f'| Пока без исправленной версии | {len(current) - len(available)} |',
        f'| Из них разобраны, сервис их не использует | {len(reviewed)} |',
        f'| Из них требуют разбора | {len(unreviewed)} |',
        f'| Новые замечания | {len(added)} |',
        f'| Больше не обнаружены | {len(missing)} |',
    ]
    package_table(lines, rows, with_fix=True)
    table(lines, 'Новые замечания', ['Пакет', 'Уязвимость'], sorted(added))
    package_table(lines, {row for row in rows if row[:2] in unreviewed}, with_fix=False)
    reviewed_list(lines, {row for row in rows if row[:2] in reviewed}, reasons)
    table(lines, 'Больше не обнаружены в новой сборке', ['Пакет', 'Уязвимость'], sorted(missing))
    lines.extend(['', 'Изменение состава пакетов или базы сканера может изменить результат. '
                  'Для подтверждения исправления на VPS проверьте развёрнутый образ отдельно.',
                  'Полный список текущих записей находится в артефакте security-ci-host-facts.', ''])
    return '\n'.join(lines), {'available': len(available), 'added': len(added), 'missing': len(missing),
                              'unreviewed': len(unreviewed)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--facts', required=True, type=Path)
    parser.add_argument('--reference', type=Path, default=REFERENCE)
    parser.add_argument('--reviewed', type=Path, default=vulnerability_review.FILE)
    parser.add_argument('--image-archive', type=Path, help='Saved image of the same scan: the decisions are checked against it')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--record', type=Path, help='Save a new reference for manual review, never overwrite one')
    mode.add_argument('--github-summary', type=Path)
    args = parser.parse_args()
    info, rows = collect(args.facts)
    if args.record:
        require(read(args.facts / 'summary.json')['gate'] == 'passed', 'blocked_image_reference')
        with args.record.open('x', encoding='utf-8') as output:
            output.write(json.dumps(snapshot(info, rows), sort_keys=True, indent=2) + '\n')
        return
    require(args.image_archive and sha(args.image_archive) == read(args.facts / 'provenance.json')['archiveSha256'],
            'scanned_image_archive_required')
    reasons = vulnerability_review.confirmed(vulnerability_review.load(args.reviewed), args.image_archive)
    markdown, counts = summarize(info, rows, read(args.reference), reasons)
    if not args.github_summary:
        print(markdown, end='')
        return
    with args.github_summary.open('a', encoding='utf-8') as output:
        output.write(markdown)
    if counts['available'] or counts['unreviewed']:
        print(f"::warning title=Sikkerheit::Записей с исправлениями — {counts['available']}. "
              f"Требуют разбора — {counts['unreviewed']}. См. сводку запуска.")
    if counts['missing']:
        print(f"::notice title=Sikkerheit::Замечаний, которые больше не обнаружены, — {counts['missing']}. "
              'Проверьте изменения пакетов.')


if __name__ == '__main__':
    try:
        main()
    except (InvalidTool, OSError, KeyError, ValueError, TypeError, AttributeError, tarfile.TarError):
        sys.exit('Сводка обновлений недоступна. Проверьте полноту отчёта Trivy, архив образа, файл сравнения и файл решений.')
