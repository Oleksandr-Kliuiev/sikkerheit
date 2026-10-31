from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from prepare import InvalidTool
import database

NOW = datetime(2026, 10, 30, 12, tzinfo=timezone.utc)
IMAGE = 'sha256:'+'a'*64
LOCK = 'b'*64


class DatabaseBindingTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup); self.cache = Path(temp.name)
        (self.cache/'db').mkdir(); (self.cache/'db/trivy.db').write_bytes(b'x'*(1024*1024))
        self.meta = {'Version': 2, 'UpdatedAt': '2026-10-30T07:16:25.054174501Z',
            'NextUpdate': '2026-10-31T07:16:25.05417423Z', 'DownloadedAt': '2026-10-30T09:45:44.921564876Z'}
        self.write()

    def write(self): (self.cache/'db/metadata.json').write_text(json.dumps(self.meta))

    def test_provider_release_age_cannot_be_reset_by_a_recent_download(self):
        self.meta['UpdatedAt'] = '2026-10-01T07:00:00Z'; self.write()
        with self.assertRaisesRegex(InvalidTool, 'stale_database'): database.freeze(self.cache, IMAGE, LOCK, now=NOW)
        self.assertFalse((self.cache/'snapshot.json').exists())

    def test_future_clock_expired_next_update_and_schema_drift_are_refused(self):
        for key, bad in [('DownloadedAt', '2026-10-31T12:00:00Z'), ('Version', True),
                         ('NextUpdate', '2026-10-30T10:00:00Z'), ('UpdatedAt', 'invalid')]:
            original = self.meta[key]; self.meta[key] = bad; self.write()
            with self.subTest(key=key), self.assertRaises(InvalidTool): database.metadata(self.cache, NOW)
            self.meta[key] = original

    def test_byte_binding_ownership_and_version_metadata_are_checked_on_every_use(self):
        database.freeze(self.cache, IMAGE, LOCK, now=NOW)
        database.read(self.cache, IMAGE, LOCK, now=NOW)
        with self.assertRaisesRegex(InvalidTool, 'binding'): database.read(self.cache, IMAGE, 'c'*64, now=NOW)
        with (self.cache/'db/trivy.db').open('r+b') as stream: stream.write(b'y')
        with self.assertRaisesRegex(InvalidTool, 'bytes_changed'): database.read(self.cache, IMAGE, LOCK, now=NOW)

    def test_symlinks_partial_files_and_second_freeze_never_become_a_ready_cache(self):
        (self.cache/'unexpected.partial').write_bytes(b'partial')
        with self.assertRaisesRegex(InvalidTool, 'unexpected_cache'): database.freeze(self.cache, IMAGE, LOCK, now=NOW)
        (self.cache/'unexpected.partial').unlink(); database.freeze(self.cache, IMAGE, LOCK, now=NOW)
        with self.assertRaises(InvalidTool): database.freeze(self.cache, IMAGE, LOCK, now=NOW)
        (self.cache/'linked').symlink_to(self.cache/'db/trivy.db')
        with self.assertRaisesRegex(InvalidTool, 'symlink'): database.read(self.cache, IMAGE, LOCK, now=NOW)


if __name__ == '__main__': unittest.main()
