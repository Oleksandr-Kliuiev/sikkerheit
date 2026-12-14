"""Summary of the database image. Docker builds it, so findings do not block: the check fails when a newer PostgreSQL is out."""
import argparse
from collections import defaultdict
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from patch_watch import LEVELS, collect, label, read, table
from postgres_image import SCHEMA
from prepare import InvalidTool, require
import reports

SERIOUS = ('critical', 'high')


def summarize(folder, record):
    """The Markdown section, whether a newer PostgreSQL release is out, and a warning about a rebuilt image."""
    info, _ = collect(folder)  # Refuses an incomplete scan.
    require(record.get('schemaVersion') == SCHEMA and record['candidateImage'] == info['candidateImage']
            and type(record['rebuilt']) is bool, 'database_image_record_mismatch')
    version, newest = (tuple(int(part) for part in reports.text(record[key], 16).split('.')) for key in ('version', 'newestVersion'))
    major = version[0]
    packages, helper = defaultdict(set), set()
    for row in read(folder / 'image.json')['findings']:
        advisory, level = reports.vulnerability_id(row['id']), reports.severity(row['severity'].upper())
        if row['purl'].startswith('pkg:golang/'):  # gosu is the only Go program of the official image.
            helper.add((advisory, level))
        else:
            fixed = label(row['fixedVersion']) if row['fixedVersion'] else 'нет'
            packages[level, label(row['package']), label(row['installedVersion']), fixed].add(advisory)
    serious = {advisory for key, advisories in packages.items() if key[0] in SERIOUS for advisory in advisories}
    others = set().union(*packages.values()) - serious

    if newest > version:
        news = f"Вышел PostgreSQL {record['newestVersion']}, порядок обновления — docs/dev/vps-database-update.md."
    elif record['rebuilt']:
        news = f'Это последний выпуск PostgreSQL {major}, но его образ с тех пор пересобран.'
    else:
        news = f'Это последний выпуск PostgreSQL {major}, более нового образа нет.'
    lines = ['## Образ базы данных', '',
             f"Проверен PostgreSQL {record['version']} из infra/vps/compose.yml, образ `{info['candidateImage'][7:19]}`, "
             f"по базе Trivy от {info['databaseUpdatedAt'][:10]}. {news}", '',
             '| Где найдены уязвимости | Критические и высокие | Остальные |', '| --- | ---: | ---: |',
             f'| Пакеты Alpine | {len(serious)} | {len(others)} |',
             f'| Программа gosu | {sum(level in SERIOUS for _, level in helper)} | {sum(level not in SERIOUS for _, level in helper)} |']
    table(lines, 'Пакеты Alpine', ['Пакет', 'Установлено', 'Исправлено в', 'Важность', 'Уязвимости'],
          [[package, installed, fixed, LEVELS[level], ', '.join(sorted(packages[level, package, installed, fixed]))]
           for level, package, installed, fixed in sorted(packages, key=lambda key: (tuple(LEVELS).index(key[0]), key))])
    lines.extend(['', 'Уязвимости самого PostgreSQL сканер не видит: в официальном образе он собран из исходного кода. Поэтому закреплённый '
                  'выпуск сравнивается с последним на Docker Hub, и проверка завершается ошибкой, когда вышел новый. Замечания к пакетам и '
                  'gosu её не останавливают, разбор gosu — в tools/security_ci/README.md. Полный список — в артефакте '
                  'security-ci-postgres-facts.', ''])
    warning = f'Образ базы пересобран. В закреплённом критических и высоких уязвимостей в пакетах — {len(serious)}.' \
        if record['rebuilt'] and serious and newest <= version else ''
    return '\n'.join(lines), newest > version, warning


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--facts', required=True, type=Path)
    parser.add_argument('--image', required=True, type=Path, help='candidate.json of run.py acquire-postgres')
    parser.add_argument('--github-summary', type=Path)
    args = parser.parse_args()
    record = read(args.image)
    markdown, outdated, warning = summarize(args.facts, record)
    if args.github_summary:
        with args.github_summary.open('a', encoding='utf-8') as output:
            output.write(markdown)
        if outdated:
            print(f"::error title=Sikkerheit::Вышел PostgreSQL {record['newestVersion']}, в compose.yml закреплён {record['version']}. "
                  'См. сводку запуска.')
        if warning:
            print(f'::warning title=Sikkerheit::{warning} См. сводку запуска.')
    else:
        print(markdown, end='')
    return 2 if outdated else 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (InvalidTool, OSError, KeyError, ValueError, TypeError, AttributeError):
        sys.exit('Сводка по образу базы недоступна. Проверьте полноту отчёта Trivy и запись об образе.')
