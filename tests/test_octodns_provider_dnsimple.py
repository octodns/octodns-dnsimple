#
#
#

from os.path import dirname, join
from unittest import TestCase, skipIf
from unittest.mock import Mock, call

from requests import HTTPError
from requests_mock import ANY
from requests_mock import mock as requests_mock

from octodns import __VERSION__ as octodns_version
from octodns.provider import ProviderException
from octodns.provider.plan import Plan
from octodns.provider.yaml import YamlProvider
from octodns.record import Create, Record
from octodns.zone import Zone

from octodns_dnsimple import __VERSION__ as dnsimple_version
from octodns_dnsimple import (
    DnsimpleClient,
    DnsimpleClientNotFound,
    DnsimpleClientUnauthorized,
    DnsimpleProvider,
)

# Core's DNSSEC contract with observed state, operations and key export,
# unreleased at the time of writing
octodns_supports_dnssec = hasattr(DnsimpleProvider, '_dnssec_log_ds')

BASE = 'https://api.dnsimple.com/v2/42'


def ds_record(keytag='44620', digest_type='2', digest='AB12', **kwargs):
    ret = {
        'id': 24,
        'domain_id': 1010,
        'algorithm': '8',
        'digest': digest,
        'digest_type': digest_type,
        'keytag': keytag,
        'public_key': None,
    }
    ret.update(kwargs)
    return ret


def dnssec_plan(zone, operations):
    return Mock(
        desired=zone,
        changes=[],
        dnssec_meta={'dnssec': {'operations': operations}},
    )


class TestDnsimpleProvider(TestCase):
    expected = Zone('unit.tests.', [])
    source = YamlProvider(
        'test', join(dirname(__file__), 'config'), escaped_semicolons=False
    )
    source.populate(expected)

    # Our test suite differs a bit, add our NS and remove the simple one
    expected.add_record(
        Record.new(
            expected,
            'under',
            {
                'ttl': 3600,
                'type': 'NS',
                'values': ['ns1.unit.tests.', 'ns2.unit.tests.'],
            },
        )
    )
    for record in list(expected.records):
        if record.name == 'sub' and record._type == 'NS':
            expected.remove_record(record)
            break

    def test_list_zones(self):
        # Sandbox
        provider = DnsimpleProvider('test', 'token', 42, 'true')
        self.assertTrue('sandbox' in provider._client.base)

        provider = DnsimpleProvider('test', 'token', 42)
        self.assertFalse('sandbox' in provider._client.base)

        with requests_mock() as mock:
            base = 'https://api.dnsimple.com/v2/42/zones?page='
            mock.get(
                f'{base}1',
                json={
                    'data': [{'name': 'first.com'}, {'name': 'second.com'}],
                    'pagination': {
                        'current_page': 1,
                        'per_page': 2,
                        'total_entries': 4,
                        'total_pages': 2,
                    },
                },
            )
            mock.get(
                f'{base}2',
                json={
                    'data': [{'name': 'third.com'}, {'name': 'fourth.com'}],
                    'pagination': {
                        'current_page': 2,
                        'per_page': 2,
                        'total_entries': 4,
                        'total_pages': 2,
                    },
                },
            )

            self.assertEqual(
                ['first.com.', 'second.com.', 'third.com.', 'fourth.com.'],
                provider.list_zones(),
            )

    def test_populate(self):
        # Sandbox
        provider = DnsimpleProvider('test', 'token', 42, 'true')
        self.assertTrue('sandbox' in provider._client.base)

        provider = DnsimpleProvider('test', 'token', 42)
        self.assertFalse('sandbox' in provider._client.base)

        # Bad auth
        with requests_mock() as mock:
            mock.get(
                ANY,
                status_code=401,
                text='{"message": "Authentication failed"}',
            )

            with self.assertRaises(Exception) as ctx:
                zone = Zone('unit.tests.', [])
                provider.populate(zone)
            self.assertEqual('Unauthorized', str(ctx.exception))

        # General error
        with requests_mock() as mock:
            mock.get(ANY, status_code=502, text='Things caught fire')

            with self.assertRaises(HTTPError) as ctx:
                zone = Zone('unit.tests.', [])
                provider.populate(zone)
            self.assertEqual(502, ctx.exception.response.status_code)

        # Non-existent zone doesn't populate anything
        with requests_mock() as mock:
            mock.get(
                ANY,
                status_code=404,
                text='{"message": "Domain `foo.bar` not found"}',
            )

            zone = Zone('unit.tests.', [])
            provider.populate(zone)
            self.assertEqual(set(), zone.records)

        # No diffs == no changes
        with requests_mock() as mock:
            base = (
                'https://api.dnsimple.com/v2/42/zones/unit.tests/'
                'records?page='
            )
            with open('tests/fixtures/dnsimple-page-1.json') as fh:
                mock.get(f'{base}1', text=fh.read())
            with open('tests/fixtures/dnsimple-page-2.json') as fh:
                mock.get(f'{base}2', text=fh.read())

            zone = Zone('unit.tests.', [])
            provider.populate(zone)
            self.assertEqual(15, len(zone.records))
            changes = self.expected.changes(zone, provider)
            self.assertEqual(0, len(changes))

        # 2nd populate makes no network calls/all from cache
        again = Zone('unit.tests.', [])
        provider.populate(again)
        self.assertEqual(15, len(again.records))

        # bust the cache
        del provider._zone_records[zone.name]

        # test handling of invalid content
        with requests_mock() as mock:
            with open('tests/fixtures/dnsimple-invalid-content.json') as fh:
                mock.get(ANY, text=fh.read())

            zone = Zone('unit.tests.', [])
            provider.populate(zone, lenient=True)
            self.assertEqual(
                set(
                    [
                        Record.new(
                            zone,
                            '',
                            {'ttl': 3600, 'type': 'SSHFP', 'values': []},
                            lenient=True,
                        ),
                        Record.new(
                            zone,
                            '_srv._tcp',
                            {'ttl': 600, 'type': 'SRV', 'values': []},
                            lenient=True,
                        ),
                        Record.new(
                            zone,
                            'naptr',
                            {'ttl': 600, 'type': 'NAPTR', 'values': []},
                            lenient=True,
                        ),
                    ]
                ),
                zone.records,
            )

    def test_caa_value_with_spaces(self):
        provider = DnsimpleProvider('test', 'token', 42)
        zone = Zone('unit.tests.', [])
        record = Record.new(
            zone,
            '',
            {
                'ttl': 3600,
                'type': 'CAA',
                'value': {
                    'flags': 0,
                    'tag': 'issue',
                    'value': 'ca.unit.tests; validationmethods=dns-01',
                },
            },
        )

        # what we write to the API has to be readable when we get it back
        written = list(provider._params_for_CAA(record))
        read = Record.new(zone, '', provider._data_for_CAA('CAA', written))
        self.assertEqual(record.values, read.values)

    def test_apply(self):
        provider = DnsimpleProvider('test', 'token', 42, strict_supports=False)

        resp = Mock()
        resp.json = Mock()
        provider._client._request = Mock(return_value=resp)

        # non-existent domain, create everything
        resp.json.side_effect = [
            DnsimpleClientNotFound,  # no zone in populate
            DnsimpleClientNotFound,  # no domain during apply
        ]
        plan = provider.plan(self.expected)

        # No root NS, no ignored, no excluded
        n = len(self.expected.records) - 8
        self.assertEqual(n, len(plan.changes))
        self.assertEqual(n, provider.apply(plan))
        self.assertFalse(plan.exists)

        provider._client._request.assert_has_calls(
            [
                # created the domain
                call('POST', '/domains', data={'name': 'unit.tests'}),
                # created at least some of the record with expected data
                call(
                    'POST',
                    '/zones/unit.tests/records',
                    data={
                        'content': '1.2.3.4',
                        'type': 'A',
                        'name': '',
                        'ttl': 300,
                    },
                ),
                call(
                    'POST',
                    '/zones/unit.tests/records',
                    data={
                        'content': '1.2.3.5',
                        'type': 'A',
                        'name': '',
                        'ttl': 300,
                    },
                ),
                call(
                    'POST',
                    '/zones/unit.tests/records',
                    data={
                        'content': '0 issue "ca.unit.tests"',
                        'type': 'CAA',
                        'name': '',
                        'ttl': 3600,
                    },
                ),
                call(
                    'POST',
                    '/zones/unit.tests/records',
                    data={
                        'content': '1 1 7491973e5f8b39d5327cd4e08bc81b05f7710b49',
                        'type': 'SSHFP',
                        'name': '',
                        'ttl': 3600,
                    },
                ),
                call(
                    'POST',
                    '/zones/unit.tests/records',
                    data={
                        'content': '1 1 bf6b6825d2977c511a475bbefb88aad54a92ac73',
                        'type': 'SSHFP',
                        'name': '',
                        'ttl': 3600,
                    },
                ),
                call(
                    'POST',
                    '/zones/unit.tests/records',
                    data={
                        'content': '20 30 foo-1.unit.tests.',
                        'priority': 10,
                        'type': 'SRV',
                        'name': '_srv._tcp',
                        'ttl': 600,
                    },
                ),
            ]
        )
        # NAPTR content is written in the form we read, see page-2 fixture
        provider._client._request.assert_has_calls(
            [
                call(
                    'POST',
                    '/zones/unit.tests/records',
                    data={
                        'content': '10 100 "S" "SIP+D2U" '
                        '"!^.*$!sip:info@bar.example.com!" .',
                        'type': 'NAPTR',
                        'name': 'naptr',
                        'ttl': 600,
                    },
                ),
                call(
                    'POST',
                    '/zones/unit.tests/records',
                    data={
                        'content': '100 100 "U" "SIP+D2U" '
                        '"!^.*$!sip:info@bar.example.com!" .',
                        'type': 'NAPTR',
                        'name': 'naptr',
                        'ttl': 600,
                    },
                ),
            ]
        )
        # expected number of total calls
        self.assertEqual(27, provider._client._request.call_count)

        provider._client._request.reset_mock()

        # delete 1 and update 1
        provider._client.records = Mock(
            return_value=[
                {
                    'id': 11189897,
                    'name': 'www',
                    'content': '1.2.3.4',
                    'ttl': 300,
                    'type': 'A',
                },
                {
                    'id': 11189898,
                    'name': 'www',
                    'content': '2.2.3.4',
                    'ttl': 300,
                    'type': 'A',
                },
                {
                    'id': 11189899,
                    'name': 'ttl',
                    'content': '3.2.3.4',
                    'ttl': 600,
                    'type': 'A',
                },
            ]
        )
        # Domain exists, we don't care about return
        resp.json.side_effect = ['{}']

        wanted = Zone('unit.tests.', [])
        wanted.add_record(
            Record.new(
                wanted, 'ttl', {'ttl': 300, 'type': 'A', 'value': '3.2.3.4'}
            )
        )

        plan = provider.plan(wanted)
        self.assertTrue(plan.exists)
        self.assertEqual(2, len(plan.changes))
        self.assertEqual(2, provider.apply(plan))
        # recreate for update, and deletes for the 2 parts of the other
        provider._client._request.assert_has_calls(
            [
                call(
                    'POST',
                    '/zones/unit.tests/records',
                    data={
                        'content': '3.2.3.4',
                        'type': 'A',
                        'name': 'ttl',
                        'ttl': 300,
                    },
                ),
                call('DELETE', '/zones/unit.tests/records/11189899'),
                call('DELETE', '/zones/unit.tests/records/11189897'),
                call('DELETE', '/zones/unit.tests/records/11189898'),
            ],
            any_order=True,
        )


class TestDnsimpleClient(TestCase):
    def test_request(self):
        client = DnsimpleClient('token', 32, False)

        # Request correctness
        with requests_mock() as mock:
            mock.get(
                'https://api.dnsimple.com/v2/32/zones/unit.tests',
                status_code=404,
                text='Zone not found',
            )

            with self.assertRaises(Exception):
                client.zone('unit.tests')

            assert mock.last_request.headers['Authorization'] == 'Bearer token'
            assert (
                mock.last_request.headers['User-Agent']
                == f'octodns/{octodns_version} octodns-dnsimple/{dnsimple_version}'
            )


class TestDnsimpleDnssecClient(TestCase):
    client = DnsimpleClient('token', 42, False)

    def test_dnssec(self):
        body = {'data': {'enabled': True, 'active': True}}
        with requests_mock() as mock:
            mock.get(f'{BASE}/domains/unit.tests/dnssec', json=body)
            self.assertEqual(
                {'enabled': True, 'active': True},
                self.client.dnssec('unit.tests'),
            )

            mock.get(f'{BASE}/domains/nope.tests/dnssec', status_code=404)
            with self.assertRaises(DnsimpleClientNotFound):
                self.client.dnssec('nope.tests')

    def test_dnssec_enable(self):
        with requests_mock() as mock:
            mock.post(
                f'{BASE}/domains/unit.tests/dnssec',
                status_code=201,
                json={'data': {'enabled': True, 'active': False}},
            )
            self.assertEqual(
                {'enabled': True, 'active': False},
                self.client.dnssec_enable('unit.tests'),
            )
            self.assertIsNone(mock.last_request.body)

            mock.post(
                f'{BASE}/domains/bad.tests/dnssec',
                status_code=400,
                json={'message': 'cannot enable'},
            )
            with self.assertRaises(HTTPError):
                self.client.dnssec_enable('bad.tests')

    def test_dnssec_disable(self):
        with requests_mock() as mock:
            mock.delete(f'{BASE}/domains/unit.tests/dnssec', status_code=204)
            self.assertIsNone(self.client.dnssec_disable('unit.tests'))
            self.assertEqual('DELETE', mock.last_request.method)

            for status in (400, 428):
                mock.delete(
                    f'{BASE}/domains/bad.tests/dnssec',
                    status_code=status,
                    json={'message': 'nope'},
                )
                with self.assertRaises(HTTPError) as ctx:
                    self.client.dnssec_disable('bad.tests')
                self.assertEqual(status, ctx.exception.response.status_code)

    def test_domain(self):
        body = {'data': {'id': 1, 'name': 'unit.tests', 'state': 'registered'}}
        with requests_mock() as mock:
            mock.get(f'{BASE}/domains/unit.tests', json=body)
            self.assertEqual(body['data'], self.client.domain('unit.tests'))

            mock.get(f'{BASE}/domains/nope.tests', status_code=404)
            with self.assertRaises(DnsimpleClientNotFound):
                self.client.domain('nope.tests')

    def test_ds_records(self):
        url = f'{BASE}/domains/unit.tests/ds_records?page='
        with requests_mock() as mock:
            mock.get(
                f'{url}1',
                json={
                    'data': [ds_record('1')],
                    'pagination': {'current_page': 1, 'total_pages': 2},
                },
            )
            mock.get(
                f'{url}2',
                json={
                    'data': [ds_record('2')],
                    'pagination': {'current_page': 2, 'total_pages': 2},
                },
            )
            self.assertEqual(
                ['1', '2'],
                [r['keytag'] for r in self.client.ds_records('unit.tests')],
            )
            self.assertEqual(2, mock.call_count)

            mock.get(
                f'{BASE}/domains/nope.tests/ds_records?page=1', status_code=404
            )
            with self.assertRaises(DnsimpleClientNotFound):
                self.client.ds_records('nope.tests')


class TestDnsimpleDnssec(TestCase):
    zone = Zone('unit.tests.', [])

    def provider(self):
        provider = DnsimpleProvider('test', 'token', 42)
        provider._client = Mock()
        # works with or without core's implementation
        provider._dnssec_log_ds = Mock()
        return provider

    def test_supports(self):
        self.assertTrue(DnsimpleProvider.SUPPORTS_DNSSEC)
        self.assertFalse(
            getattr(DnsimpleProvider, 'SUPPORTS_DNSSEC_DS_WITHDRAWAL', False)
        )

    def test_dnssec_state_no_domain(self):
        provider = self.provider()
        # no domain, will be created unsigned
        provider._client.dnssec.side_effect = DnsimpleClientNotFound()
        self.assertEqual({'signing': False}, provider._dnssec_state(self.zone))
        provider._client.dnssec.assert_called_once_with('unit.tests')
        provider._client.domain.assert_not_called()
        provider._client.ds_records.assert_not_called()

    def test_dnssec_state_registered(self):
        rows = [ds_record('44620'), ds_record('44620', '4'), ds_record(None)]
        for data, signing in (
            ({'enabled': True, 'active': True}, True),
            ({'enabled': True, 'active': False}, True),
            ({'enabled': False, 'active': False}, False),
            ({'enabled': False}, False),
        ):
            provider = self.provider()
            provider._client.dnssec.return_value = data
            provider._client.domain.return_value = {'state': 'registered'}

            provider._client.ds_records.return_value = rows
            self.assertEqual(
                {
                    'signing': signing,
                    'parent_ds_seen': True,
                    'provider_state': {
                        'enabled': data.get('enabled'),
                        'active': data.get('active'),
                        'domain_state': 'registered',
                        'registry_ds': {
                            'count': 3,
                            'key_tags': ['44620', '44620'],
                        },
                    },
                },
                provider._dnssec_state(self.zone),
                data,
            )
            provider._client.domain.assert_called_once_with('unit.tests')
            provider._client.ds_records.assert_called_once_with('unit.tests')

            provider._client.ds_records.return_value = []
            state = provider._dnssec_state(self.zone)
            self.assertEqual(signing, state['signing'], data)
            self.assertIs(False, state['parent_ds_seen'], data)
            self.assertEqual(
                {'count': 0, 'key_tags': []},
                state['provider_state']['registry_ds'],
            )

    def test_dnssec_state_not_registered(self):
        for domain_state in ('hosted', 'new', 'expired', None):
            provider = self.provider()
            provider._client.dnssec.return_value = {'enabled': True}
            provider._client.domain.return_value = {'state': domain_state}
            state = provider._dnssec_state(self.zone)
            provider._client.ds_records.assert_not_called()
            self.assertTrue(state['signing'])
            self.assertIsNone(state['parent_ds_seen'])
            self.assertEqual(
                {
                    'enabled': True,
                    'active': None,
                    'domain_state': domain_state,
                    'registry_ds': None,
                },
                state['provider_state'],
            )

    def test_dnssec_state_lookup_failures(self):
        errors = (
            DnsimpleClientNotFound(),
            DnsimpleClientUnauthorized(),
            HTTPError('500 Server Error'),
            HTTPError('400 Client Error'),
        )
        for error in errors:
            for failing in ('domain', 'ds_records'):
                provider = self.provider()
                provider._client.dnssec.return_value = {'enabled': True}
                provider._client.domain.return_value = {'state': 'registered'}
                provider._client.ds_records.return_value = []
                getattr(provider._client, failing).side_effect = error
                with self.assertLogs(provider.log, 'WARNING') as logs:
                    state = provider._dnssec_state(self.zone)
                self.assertEqual(1, len(logs.output))
                self.assertIn('unit.tests.', logs.output[0])
                self.assertIn(str(error), logs.output[0])
                self.assertIs(True, state['signing'])
                self.assertIsNone(state['parent_ds_seen'])
                self.assertNotIn('in_progress', state)
                self.assertEqual(
                    {
                        'enabled': True,
                        'active': None,
                        'domain_state': None,
                        'registry_ds': None,
                    },
                    state['provider_state'],
                )

    def test_dnssec_state_unrecognized(self):
        for data in ({}, {'enabled': 'yes'}, {'enabled': None}):
            provider = self.provider()
            provider._client.dnssec.return_value = data
            provider._client.domain.return_value = {'state': 'hosted'}
            with self.assertLogs(provider.log, 'WARNING') as logs:
                state = provider._dnssec_state(self.zone)
            self.assertEqual(1, len(logs.output))
            self.assertIn('unit.tests.', logs.output[0])
            self.assertIn(repr(data.get('enabled')), logs.output[0])
            self.assertIsNone(state['signing'])
            self.assertIs(True, state['in_progress'])

    def test_dnssec_keys(self):
        # nothing is reported as a key, even with registry DS records
        provider = self.provider()
        provider._client.dnssec.return_value = {'enabled': True}
        provider._client.domain.return_value = {'state': 'registered'}
        provider._client.ds_records.return_value = [ds_record('44620')]
        self.assertEqual([], provider._dnssec_keys(self.zone))
        provider._client.dnssec.assert_not_called()
        provider._client.domain.assert_not_called()
        provider._client.ds_records.assert_not_called()

    # TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
    @skipIf(not octodns_supports_dnssec, 'octoDNS without DNSSEC support')
    def test_dnssec_keys_through_core(self):
        provider = self.provider()
        provider._client.dnssec.return_value = {'enabled': True}
        provider._client.domain.return_value = {'state': 'registered'}
        provider._client.ds_records.return_value = [ds_record('44620')]
        self.assertEqual([], provider.dnssec_keys(self.zone))

    def test_apply_dnssec_enable(self):
        provider = self.provider()
        provider._client.dnssec_enable.return_value = {
            'enabled': True,
            'active': False,
        }
        with self.assertLogs(provider.log, 'INFO') as logs:
            provider._apply_dnssec(dnssec_plan(self.zone, ['enable']))
        provider._client.dnssec_enable.assert_called_once_with('unit.tests')
        provider._dnssec_log_ds.assert_called_once_with(self.zone)
        self.assertIn(
            'enabled DNSSEC for unit.tests., enabled=True, active=False',
            logs.output[-1],
        )
        provider._client.dnssec_disable.assert_not_called()

    def test_apply_dnssec_stop_signing(self):
        provider = self.provider()
        with self.assertLogs(provider.log, 'INFO') as logs:
            provider._apply_dnssec(dnssec_plan(self.zone, ['stop_signing']))
        provider._client.dnssec_disable.assert_called_once_with('unit.tests')
        provider._client.dnssec_enable.assert_not_called()
        provider._dnssec_log_ds.assert_not_called()
        self.assertIn('stopped signing unit.tests.', logs.output[-1])

    def test_apply_dnssec_stop_signing_errors(self):
        client = DnsimpleClient('token', 42, False)

        # 428 is documented as exactly "not enabled", it's tolerated
        provider = self.provider()
        provider._client = client
        for kwargs, message in (
            (
                {
                    'json': {
                        'message': 'DNSSEC cannot be disabled because it is not enabled'
                    }
                },
                'DNSSEC cannot be disabled because it is not enabled',
            ),
            ({'text': 'not json'}, None),
            ({'json': ['not', 'a', 'dict']}, None),
            ({'json': {'other': 'x'}}, None),
        ):
            with requests_mock() as mock:
                mock.delete(
                    f'{BASE}/domains/unit.tests/dnssec',
                    status_code=428,
                    **kwargs,
                )
                with self.assertLogs(provider.log, 'WARNING') as logs:
                    provider._apply_dnssec(
                        dnssec_plan(self.zone, ['stop_signing'])
                    )
            self.assertEqual(1, len(logs.output))
            self.assertIn('was not enabled', logs.output[-1])
            self.assertTrue(
                logs.output[-1].endswith(f'message={message}'), logs.output[-1]
            )

        # anything else is raised
        with requests_mock() as mock:
            mock.delete(
                f'{BASE}/domains/unit.tests/dnssec',
                status_code=400,
                json={'message': 'cannot disable'},
            )
            with self.assertRaises(HTTPError) as ctx:
                provider._apply_dnssec(dnssec_plan(self.zone, ['stop_signing']))
        self.assertEqual(400, ctx.exception.response.status_code)

    # TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
    @skipIf(not octodns_supports_dnssec, 'octoDNS without DNSSEC support')
    def test_operation_names_match_core(self):
        from octodns.provider.base import DnssecOperation

        self.assertEqual(
            DnssecOperation.ENABLE, DnsimpleProvider._DNSSEC_OP_ENABLE
        )
        self.assertEqual(
            DnssecOperation.STOP_SIGNING,
            DnsimpleProvider._DNSSEC_OP_STOP_SIGNING,
        )
        # the enum members core puts in plan meta are handled
        provider = self.provider()
        provider._client.dnssec_disable.return_value = None
        provider._apply_dnssec(
            dnssec_plan(self.zone, [DnssecOperation.STOP_SIGNING])
        )
        provider._client.dnssec_disable.assert_called_once_with('unit.tests')

    def test_apply_dnssec_unknown_operation(self):
        provider = self.provider()
        with self.assertRaises(ProviderException) as ctx:
            provider._apply_dnssec(dnssec_plan(self.zone, ['withdraw_ds']))
        self.assertEqual(
            "test: unsupported DNSSEC operation 'withdraw_ds' for unit.tests.",
            str(ctx.exception),
        )
        provider._client.dnssec_enable.assert_not_called()
        provider._client.dnssec_disable.assert_not_called()

    def test_apply_dnssec_no_meta(self):
        provider = self.provider()
        for plan in (
            Mock(desired=self.zone, dnssec_meta=None),
            # octoDNS versions without Plan.dnssec_meta
            Mock(spec=['desired', 'changes', 'meta']),
        ):
            provider._apply_dnssec(plan)
        provider._client.dnssec_enable.assert_not_called()
        provider._client.dnssec_disable.assert_not_called()

    # TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
    @skipIf(not octodns_supports_dnssec, 'octoDNS without DNSSEC support')
    def test_apply_dnssec_real_plan(self):
        meta = {'dnssec': {'operations': ['stop_signing']}}
        # operations in meta are ignored without the zone's DNSSEC config
        for dnssec in ({}, {'enabled': 'yes'}):
            provider = self.provider()
            desired = Zone('unit.tests.', [], dnssec=dnssec)
            provider._apply_dnssec(Plan(None, desired, [], True, meta=meta))
            provider._client.dnssec_disable.assert_not_called()
        # and with no operations
        provider = self.provider()
        desired = Zone('unit.tests.', [], dnssec={'enabled': False})
        provider._apply_dnssec(
            Plan(None, desired, [], True, meta={'dnssec': {'operations': []}})
        )
        provider._client.dnssec_disable.assert_not_called()
        # applied when the zone configures dnssec.enabled
        provider._apply_dnssec(Plan(None, desired, [], True, meta=meta))
        provider._client.dnssec_disable.assert_called_once_with('unit.tests')

    def test_apply_order(self):
        # a new zone is created, then record changes, then signing
        provider = DnsimpleProvider('test', 'token', 42)
        provider._dnssec_log_ds = Mock()
        base = 'https://api.dnsimple.com/v2/42'
        with requests_mock() as mock:
            mock.get(f'{base}/zones/unit.tests', status_code=404)
            mock.post(f'{base}/domains', status_code=201, json={})
            mock.post(
                f'{base}/domains/unit.tests/dnssec',
                status_code=201,
                json={'data': {'enabled': True, 'active': True}},
            )
            mock.post(f'{base}/zones/unit.tests/records', status_code=201)
            plan = dnssec_plan(self.zone, ['enable'])
            record = Record.new(
                self.zone, 'www', {'ttl': 300, 'type': 'A', 'value': '1.2.3.4'}
            )
            plan.changes = [Create(record)]
            provider._apply(plan)
            self.assertEqual(
                [
                    ('GET', f'{base}/zones/unit.tests'),
                    ('POST', f'{base}/domains'),
                    ('POST', f'{base}/zones/unit.tests/records'),
                    ('POST', f'{base}/domains/unit.tests/dnssec'),
                ],
                [(r.method, r.url) for r in mock.request_history],
            )
        provider._dnssec_log_ds.assert_called_once_with(self.zone)

    # TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
    @skipIf(not octodns_supports_dnssec, 'octoDNS without DNSSEC support')
    def test_apply_enable_log_ds(self):
        # core's real DS logging, nothing is available from DNSimple's API
        provider = self.provider()
        del provider._dnssec_log_ds
        provider._client.dnssec_enable.return_value = {'enabled': True}
        provider._client.dnssec.return_value = {'enabled': True}
        provider._client.domain.return_value = {'state': 'registered'}
        provider._client.ds_records.return_value = [
            ds_record('44620', '2', 'ab' * 32)
        ]
        with self.assertLogs(provider.log, 'INFO') as logs:
            provider._apply_dnssec(dnssec_plan(self.zone, ['enable']))
        self.assertEqual(
            [
                'INFO:DnsimpleProvider[test]:_apply: enabled DNSSEC for unit.tests., enabled=True, active=None',
                'INFO:DnsimpleProvider[test]:DNSSEC keys for unit.tests. are not available yet, its DS records can be retrieved later',
            ],
            logs.output,
        )

        # an unrecognized status holds, core says the DS isn't ready
        provider._client.dnssec.return_value = {'enabled': 'weird'}
        with self.assertLogs(provider.log, 'INFO') as logs:
            provider._apply_dnssec(dnssec_plan(self.zone, ['enable']))
        self.assertEqual(
            "INFO:DnsimpleProvider[test]:DS records for unit.tests. are not ready to publish at the parent, the target's signing state is unknown; run octodns-dnssec later to get them",
            logs.output[-1],
        )

        # so does a zone that isn't signing
        provider._client.dnssec.return_value = {'enabled': False}
        with self.assertLogs(provider.log, 'INFO') as logs:
            provider._apply_dnssec(dnssec_plan(self.zone, ['enable']))
        self.assertEqual(
            "INFO:DnsimpleProvider[test]:DS records for unit.tests. are not ready to publish at the parent, the target isn't signing; run octodns-dnssec later to get them",
            logs.output[-1],
        )

    # TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
    @skipIf(not octodns_supports_dnssec, 'octoDNS without DNSSEC support')
    def test_plan_operations(self):
        held = (
            'Not stopping DNSSEC signing for unit.tests., the provider still '
            'sees a DS for the zone at its parent'
        )
        registered = {'state': 'registered'}
        hosted = {'state': 'hosted'}
        rows = [ds_record('44620')]
        for enabled, state, domain, ds, operations, warning in (
            (True, {'enabled': False}, registered, [], ['enable'], None),
            (True, {'enabled': True}, registered, rows, None, None),
            (True, {'enabled': True}, hosted, [], None, None),
            (False, {'enabled': False}, registered, rows, None, None),
            (False, {'enabled': True}, registered, rows, None, held),
            (False, {'enabled': True}, registered, [], ['stop_signing'], None),
            (False, {'enabled': True}, hosted, [], ['stop_signing'], None),
            # unrecognized, nothing is planned either way
            (True, {'enabled': 'x'}, registered, [], None, 'in progress'),
            (False, {'enabled': 'x'}, registered, [], None, 'in progress'),
            # lookup failures can't tell, so they don't hold
            (
                False,
                {'enabled': True},
                DnsimpleClientNotFound(),
                [],
                ['stop_signing'],
                'unable to get',
            ),
        ):
            provider = self.provider()
            provider._client.zone.return_value = {}
            provider._client.records.return_value = []
            provider._client.dnssec.return_value = state
            if isinstance(domain, Exception):
                provider._client.domain.side_effect = domain
            else:
                provider._client.domain.return_value = domain
            provider._client.ds_records.return_value = ds
            desired = Zone('unit.tests.', [], dnssec={'enabled': enabled})
            msg = f'{enabled} {state} {domain} {ds}'
            with self.assertLogs(provider.log, 'WARNING') as logs:
                # keep assertLogs happy when nothing is logged
                provider.log.warning('start')
                plan = provider.plan(desired)
            if warning:
                self.assertTrue(
                    any(warning in line for line in logs.output), msg
                )
            else:
                self.assertEqual(1, len(logs.output), msg)
            if operations is None:
                self.assertIsNone(plan, msg)
                continue
            self.assertEqual([], plan.changes, msg)
            self.assertEqual(operations, plan.meta['dnssec']['operations'], msg)

        # a domain that doesn't exist yet is created unsigned
        provider = self.provider()
        provider._client.records.side_effect = DnsimpleClientNotFound()
        provider._client.dnssec.side_effect = DnsimpleClientNotFound()
        desired = Zone('unit.tests.', [], dnssec={'enabled': True})
        plan = provider.plan(desired)
        self.assertEqual(['enable'], plan.meta['dnssec']['operations'])

        # unconfigured, no DNSSEC lookup at all
        provider = self.provider()
        provider._client.records.return_value = []
        self.assertIsNone(provider.plan(Zone('unit.tests.', [])))
        provider._client.dnssec.assert_not_called()
