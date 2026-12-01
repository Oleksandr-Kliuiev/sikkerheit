"""One bounded local processing path shared by the scripted CLI and interactive assistant."""
import json
from pathlib import Path

from password_audit.batch import CATALOG, batch_screen
from password_audit.readers import AuditInputError, private_text, scope_document


def load_batch_exports(scope, paths, minimum_length=15, blocklist_path=None, corpus_path=None):
    scope = scope_document(json.dumps(scope))
    if scope['schemaVersion'] != 'password-audit-scope-v2':
        raise AuditInputError('bound_scope_v2_required')
    if type(minimum_length) is not int or not 8 <= minimum_length <= 128:
        raise AuditInputError('invalid_minimum_length')
    declared = {source['sourceId']: CATALOG[source['application']]['format'] for source in scope['sources']}
    # Validate the entire selection before opening any export, blocklist or corpus.
    if not set(paths) <= set(declared):
        raise AuditInputError('undeclared_source')
    if any(not declared[source_id] for source_id in paths):
        raise AuditInputError('unsupported_source')
    blocklist = set(private_text(blocklist_path, 1024 * 1024).splitlines()) if blocklist_path else None
    corpus = private_text(corpus_path, 16 * 1024 * 1024) if corpus_path else None
    exports = {}
    seen = set()
    total_bytes = 0
    for source_id, path in paths.items():
        contents = private_text(Path(path), 4 * 1024 * 1024, seen=seen)
        total_bytes += len(contents.encode('utf-8'))
        if total_bytes > 20 * 1024 * 1024:
            raise AuditInputError('batch_size_limit')
        exports[source_id] = contents
    return batch_screen(scope, exports, minimum_length, blocklist, corpus)
