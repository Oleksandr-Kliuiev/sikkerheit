import contextlib
import io
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import read_inventory as reader


def page(number, count=21):
    return {'page': number, 'totalItemCount': count, 'totalPages': (count + 19) // 20,
            'itemsInPage': 20, 'items': [{'AgentID': i} for i in range((number - 1) * 20 + 1, min(number * 20, count) + 1)],
            'nextLink': f'https://app.atera.com/api/v3/agents?page={number+1}&itemsInPage=20' if number * 20 < count else None}


class ReadInventoryTests(unittest.TestCase):
    def test_default_never_reads_secret_or_network(self):
        with patch.object(sys, 'argv', ['read']), patch.object(reader, 'private_key') as key, \
                patch.object(reader, 'request') as request, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(reader.main(), 0)
        key.assert_not_called()
        request.assert_not_called()

    def test_all_pages_are_read_before_completeness(self):
        with patch.object(reader, 'request', side_effect=[page(1), page(2)]) as request, patch.object(reader.time, 'sleep'):
            self.assertEqual(len(reader.pages('/api/v3/agents', 'AgentID', 'secret')), 21)
        self.assertEqual(request.call_count, 2)

    def test_missing_page_duplicates_and_changed_counts_are_rejected(self):
        changed = page(2, 22)
        duplicate = page(2)
        duplicate['items'][0]['AgentID'] = 1
        for second in [changed, duplicate, {**page(2), 'page': 1}]:
            with patch.object(reader, 'request', side_effect=[page(1), second]), patch.object(reader.time, 'sleep'):
                with self.assertRaises(reader.ReadFailure):
                    reader.pages('/api/v3/agents', 'AgentID', 'secret')

    def test_arbitrary_links_credentials_and_wrong_pages_are_never_followed(self):
        for link in ['https://other.example/api/v3/agents?page=2&itemsInPage=20',
                     'http://app.atera.com/api/v3/agents?page=2&itemsInPage=20',
                     'https://user@app.atera.com/api/v3/agents?page=2&itemsInPage=20',
                     '/api/v3/agents?page=1&itemsInPage=20', '/api/v3/tickets?page=2&itemsInPage=20']:
            with self.assertRaises(reader.ReadFailure):
                reader.next_page(link, '/api/v3/agents', 2)

    def test_only_minimum_fields_are_retained(self):
        value = reader.normalize([{'CustomerID': 1, 'CustomerName': 'test', 'Notes': 'private', 'Latitude': 1}],
            [{'AgentID': 2, 'CustomerID': 1, 'AgentName': 'test-PC', 'Online': False,
              'CurrentLoggedUsers': 'private', 'WindowsSerialNumber': 'private', 'IpAddresses': ['private']}])
        serialized = str(value)
        self.assertNotIn('private', serialized)
        self.assertNotIn('Latitude', serialized)
        self.assertIs(value['agents'][0]['online'], False)

    def test_429_stops_without_retry(self):
        with patch.object(reader, 'request', side_effect=reader.ReadFailure('http_429')) as request:
            with self.assertRaisesRegex(reader.ReadFailure, 'http_429'):
                reader.pages('/api/v3/agents', 'AgentID', 'secret')
        request.assert_called_once()


if __name__ == '__main__':
    unittest.main()
