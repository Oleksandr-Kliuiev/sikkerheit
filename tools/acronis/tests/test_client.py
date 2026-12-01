import base64
import ssl
from urllib.parse import parse_qs, urlsplit
from unittest.mock import Mock, patch

from acronis_support import CREDENTIALS, NOW, PRIVATE, TOKEN, OfflineCase, Response, client, config, page, settings, task, token_response


class TransportTests(OfflineCase):
    def authenticated(self):
        result = client.Client(config(), CREDENTIALS)
        result.token = TOKEN
        return result

    def test_oauth_wire_format_and_verified_tls(self):
        script = self.http(Response(token_response()))
        api = client.Client(config(), CREDENTIALS)
        api.authenticate()
        method, target, body, headers = script.calls[0]
        self.assertEqual(('POST', client.TOKEN), (method, target))
        self.assertEqual({'grant_type': ['client_credentials'], 'scope': [' '.join(settings.SCOPES)]}, parse_qs(body))
        expected = base64.b64encode((CREDENTIALS['clientId'] + ':' + CREDENTIALS['clientSecret']).encode()).decode()
        self.assertEqual('Basic ' + expected, headers['Authorization'])
        self.assertEqual(TOKEN, api.token)
        connection = script.connections[0]
        self.assertEqual('eu2-cloud.acronis.com', connection.host)
        self.assertLessEqual(connection.options['timeout'], 20)
        tls = connection.options['context']
        self.assertTrue(tls.check_hostname)
        self.assertEqual(ssl.CERT_REQUIRED, tls.verify_mode)
        self.assertEqual(ssl.TLSVersion.TLSv1_2, tls.minimum_version)
        self.assertTrue(connection.closed)

    def test_get_uses_bearer_and_encoded_query_only(self):
        script = self.http(Response(page()))
        self.authenticated().get(client.TASKS, {'limit': 100, 'after': 'opaque+/==?&'})
        method, target, body, headers = script.calls[0]
        self.assertEqual('GET', method)
        self.assertEqual(client.TASKS, urlsplit(target).path)
        self.assertEqual({'limit': ['100'], 'after': ['opaque+/==?&']}, parse_qs(urlsplit(target).query))
        self.assertIsNone(body)
        self.assertEqual('Bearer ' + TOKEN, headers['Authorization'])

    def test_write_arbitrary_url_and_unmapped_operations_are_rejected(self):
        script = self.http()
        api = self.authenticated()
        operations = [('POST', client.TASKS), ('PUT', client.TASKS + '/1'), ('DELETE', client.RESOURCES + config()['workloads'][0]['resourceId']),
            ('PATCH', '/api/2/tenants/1'), ('GET', '/api/2/tenants'), ('GET', client.TASKS + '/999'),
            ('GET', 'https://other.invalid' + client.TASKS), ('GET', client.TOKEN),
            ('GET', client.TASKS + '?resourceId=unmapped'), ('GET', client.RESOURCES + 'unmapped')]
        for method, target in operations:
            with self.subTest(method=method, target=target):
                self.assert_failure(api.request, 'operation_not_allowed', method, target)
        self.assertEqual([], script.calls)

    def test_get_before_authentication_and_second_token_request_are_denied(self):
        script = self.http(Response(token_response()))
        api = client.Client(config(), CREDENTIALS)
        self.assert_failure(api.get, 'authentication_required', client.TASKS)
        self.assert_failure(api.request, 'token_operation_not_allowed', 'POST', client.TOKEN, {'query': 'forbidden'})
        api.authenticate()
        self.assert_failure(api.authenticate, 'token_operation_not_allowed')
        self.assertEqual(1, len(script.calls))

    def test_invalid_token_or_extra_write_scopes_never_enable_get(self):
        cases = [([], 'invalid_token_response'), (token_response(access_token='contains\ncontrol'), 'invalid_token_response'),
            (token_response(token_type='basic'), 'invalid_token_response'),
            (token_response(scope='urn:acronis.com::task_manager::admin'), 'unexpected_token_scope'),
            (token_response(scope=['viewer']), 'unexpected_token_scope')]
        script = self.http(*(Response(data) for data, _ in cases))
        for data, code in cases:
            with self.subTest(code=code, data=data):
                api = client.Client(config(), CREDENTIALS)
                self.assert_failure(api.authenticate, code)
                self.assertIsNone(api.token)
        self.assertEqual(len(cases), len(script.calls))

    def test_optional_token_scope_and_clear(self):
        data = token_response()
        del data['scope']
        self.http(Response(data))
        api = client.Client(config(), CREDENTIALS)
        api.authenticate()
        api.clear()
        self.assertIsNone(api.token)
        self.assertIsNone(api.secret)

    def test_http_errors_and_redirects_stop_without_retry_or_body_read(self):
        statuses = (301, 302, 307, 400, 401, 403, 429, 500, 503)
        replies = [Response(status=status, raw=PRIVATE.encode(), headers={'Location': 'https://other.invalid'}) for status in statuses]
        script = self.http(*replies)
        for status, reply in zip(statuses, replies):
            with self.subTest(status=status):
                self.assert_failure(self.authenticated().get, 'http_' + str(status), client.TASKS)
                self.assertEqual(0, reply.body.tell())
        self.assertEqual(len(statuses), len(script.calls))
        self.assertTrue(all(c.closed for c in script.connections))

    def test_transport_exception_closes_connection(self):
        script = self.http(TimeoutError(PRIVATE))
        with self.assertRaises(TimeoutError):
            self.authenticated().get(client.TASKS)
        self.assertEqual(1, len(script.calls))
        self.assertTrue(script.connections[0].closed)

    def test_malformed_duplicate_and_nonfinite_json_are_rejected(self):
        self.http(*(Response(raw=raw) for raw in (b'{', b'\xff', b'{"items":[],"items":[]}', b'{"number":NaN}', b'{"number":Infinity}')))
        for _ in range(5):
            with self.assertRaises(settings.ReadFailure):
                self.authenticated().get(client.TASKS)

    def test_media_type_and_compression_are_rejected(self):
        script = self.http(Response({}, headers={'Content-Type': 'text/html'}), Response({}, headers={'Content-Encoding': 'gzip'}))
        for _ in range(2):
            self.assert_failure(self.authenticated().get, 'unsupported_response_encoding', client.TASKS)
        self.assertTrue(all(c.closed for c in script.connections))

    def test_response_and_total_collection_byte_limits(self):
        self.http(Response(raw=b' ' * (2 * 1024 * 1024 + 1)), Response({'items': []}))
        self.assert_failure(self.authenticated().get, 'response_limit', client.TASKS)
        api = self.authenticated()
        api.bytes_read = 32 * 1024 * 1024
        self.assert_failure(api.get, 'collection_size_limit', client.TASKS)

    def test_request_and_elapsed_time_budgets_prevent_network(self):
        script = self.http()
        api = self.authenticated()
        api.requests = 500
        self.assert_failure(api.get, 'request_or_time_budget', client.TASKS)
        api.requests = 0
        with patch.object(client.time, 'monotonic', return_value=api.started + 241):
            self.assert_failure(api.get, 'request_or_time_budget', client.TASKS)
        self.assertEqual([], script.calls)

    def test_elapsed_time_is_checked_during_body_read(self):
        script = self.http(Response(page()))
        api = self.authenticated()
        with patch.object(client.time, 'monotonic', side_effect=[api.started + 1, api.started + 241]):
            self.assert_failure(api.get, 'request_or_time_budget', client.TASKS)
        self.assertTrue(script.connections[0].closed)


class PaginationTests(OfflineCase):
    def test_direct_and_nested_cursors_preserve_initial_filter_then_use_opaque_cursor(self):
        for nested in (False, True):
            with self.subTest(nested=nested):
                api = Mock()
                api.get.side_effect = [page([task(1)], 'opaque+/==', nested), page([task(2)], nested=nested)]
                self.assertEqual([1, 2], [t['id'] for t in client.task_pages(api, config()['workloads'][0])])
                self.assertEqual({'limit': 100, 'lod': 'full', 'resourceId': config()['workloads'][0]['resourceId'],
                    'type': ['UserMailboxBackup']}, api.get.call_args_list[0].args[1])
                self.assertEqual({'limit': 100, 'after': 'opaque+/=='}, api.get.call_args_list[1].args[1])

    def test_empty_complete_feed_is_allowed(self):
        self.assertEqual([], client.task_pages(Mock(get=Mock(return_value=page())), config()['workloads'][0]))

    def test_missing_conflicting_and_malformed_paging_fail(self):
        cases = [({'items': []}, 'paging_metadata_required'),
            ({'items': [], 'cursors': {}, 'paging': {'cursors': {'after': 'other'}}}, 'conflicting_paging'),
            ({'items': [], 'paging': []}, 'invalid_paging'), ({'items': [], 'cursors': []}, 'paging_metadata_required'),
            (page([], 'unexpected-next'), 'invalid_or_repeated_cursor')]
        for data, code in cases:
            with self.subTest(code=code, data=data):
                self.assert_failure(client.task_pages, code, Mock(get=Mock(return_value=data)), config()['workloads'][0])

    def test_repeated_or_invalid_cursor_cannot_loop(self):
        for cursor in ('repeat', 'bad\nvalue', 'x' * 4097, 1, []):
            api = Mock()
            api.get.side_effect = [page([task(1)], cursor), page([task(2)], cursor)]
            with self.subTest(cursor=str(cursor)[:20]):
                self.assert_failure(client.task_pages, 'invalid_or_repeated_cursor', api, config()['workloads'][0])
                self.assertLessEqual(api.get.call_count, 2)

    def test_invalid_items_and_duplicate_id_across_pages_are_rejected(self):
        for items in (None, {}, [None], [{'id': True}], [{'id': 0}], [{'id': '1'}], [task(1)] * 101):
            api = Mock(get=Mock(return_value={'items': items, 'cursors': {}}))
            with self.subTest(items=str(items)[:30]), self.assertRaises(settings.ReadFailure):
                client.task_pages(api, config()['workloads'][0])
        api = Mock()
        api.get.side_effect = [page([task(1)], 'next'), page([task(1)])]
        self.assert_failure(client.task_pages, 'invalid_or_duplicate_task', api, config()['workloads'][0])

    def test_page_limit_stops_even_with_unique_cursors(self):
        api = Mock()
        api.get.side_effect = [page([task(n + 1)], str(n)) for n in range(100)]
        self.assert_failure(client.task_pages, 'page_limit', api, config()['workloads'][0])
        self.assertEqual(100, api.get.call_count)
