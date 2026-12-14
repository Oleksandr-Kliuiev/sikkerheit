"""CI-only scanners: prepare/build, acquire public DB without source, then offline scoped checks."""
import argparse
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

import database
from execute import cleanup, execute, save_new
import image
import image_scan
import pipeline
import postgres_image
from prepare import InvalidTool, prepare, require


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    acquisition = commands.add_parser('prepare')
    acquisition.add_argument('--output', required=True, type=Path); acquisition.add_argument('--archive-dir', type=Path)
    build = commands.add_parser('build')
    build.add_argument('--context', required=True, type=Path); build.add_argument('--output', required=True, type=Path)
    fetch = commands.add_parser('database')
    fetch.add_argument('--image-record', required=True, type=Path); fetch.add_argument('--cache', required=True, type=Path)
    fetch.add_argument('--work', required=True, type=Path)
    scan = commands.add_parser('scan')
    for flag in ('root', 'image-record', 'cache', 'work', 'output'): scan.add_argument('--' + flag, required=True, type=Path)
    candidate = commands.add_parser('scan-image')
    candidate.add_argument('--candidate-image', required=True)
    candidate.add_argument('--candidate-record', type=Path)
    candidate.add_argument('--report-only', action='store_true', help='findings do not fail the command, an incomplete scan does')
    for flag in ('image-record', 'cache', 'work', 'output'): candidate.add_argument('--' + flag, required=True, type=Path)
    candidate_build = commands.add_parser('build-candidate')
    candidate_build.add_argument('--snapshot', required=True, type=Path); candidate_build.add_argument('--output', required=True, type=Path)
    postgres = commands.add_parser('acquire-postgres')
    postgres.add_argument('--compose', required=True, type=Path); postgres.add_argument('--output', required=True, type=Path)
    reap = commands.add_parser('cleanup'); reap.add_argument('--work', required=True, type=Path)
    args = parser.parse_args()
    if args.command == 'prepare': prepare(args.output, args.archive_dir)
    elif args.command == 'build':
        value = image.build(args.context, args.output); print(json.dumps({'image': value['image'], 'built': True}))
    elif args.command == 'database':
        value = image.read(args.image_record); require(not args.cache.exists(), 'new_database_cache_required')
        args.cache.mkdir(mode=0o700, parents=True)
        result = execute(value['image'], 'db-download', {'/cache': args.cache}, args.work)
        require(result['code'] == 0, 'database_download_failed')
        snapshot = database.freeze(args.cache, value['image'], value['sourceLockSha256'])
        print(json.dumps({'downloaded': True, 'version': snapshot['metadata']['Version'], 'publisherAttested': False}))
    elif args.command == 'cleanup': print(json.dumps(cleanup(args.work)))
    elif args.command == 'scan-image':
        candidate = args.candidate_image
        if args.candidate_record:
            from reports import decode
            require(args.candidate_record.is_file() and not args.candidate_record.is_symlink()
                and args.candidate_record.stat().st_size <= 65536, 'bounded_candidate_record_required')
            candidate = decode(args.candidate_record.read_bytes())['candidateImage']
            require(args.candidate_image == 'from-record', 'candidate_record_selection_required')
        summary = image_scan.run(candidate, args.image_record, args.cache, args.work, args.output)
        print(json.dumps(summary))
        return 0 if summary['gate'] == 'passed' or (args.report_only and summary['coverageComplete']) else 2
    elif args.command == 'acquire-postgres': print(json.dumps(postgres_image.acquire(args.compose, args.output)))
    elif args.command == 'build-candidate':
        value = image_scan.build_candidate(args.snapshot, args.output)
        print(json.dumps({'candidateImage': value['candidateImage'], 'deployed': False}))
    else:
        summary = pipeline.run(args.root, args.image_record, args.cache, args.work, args.output)
        print(json.dumps({'gate': summary['gate'], 'reasonCodes': summary['reasonCodes']}))
        return 0 if summary['gate'] == 'passed' else 2
    return 0


if __name__ == '__main__':
    try: raise SystemExit(main())
    except Exception as error:
        print(json.dumps({'gate': 'blocked', 'errorCode': str(error) if isinstance(error, InvalidTool) else 'security_ci_failed'}))
        raise SystemExit(3)
