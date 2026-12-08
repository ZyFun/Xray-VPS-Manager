"""VIREI-158 / XR-REV-028: отдельный Xray, жизненный цикл и неизменность рабочих данных."""
from contextlib import redirect_stdout
from copy import deepcopy
from io import StringIO
from itertools import count
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory, TemporaryFile
import time
from unittest import TestCase, mock

from tests.support.route_probe import script_probe, script_xray_state, access_log
from tests.support.sandbox import Sandbox, FakeBackground
from tests.test_default_outbound import legacy_config
from tests.test_routing_apply_characterization import curl
from xray_vps_manager.commands import menu
from xray_vps_manager.core import process, systemd
from xray_vps_manager.core.errors import ApplyConfigError, Cancelled, ConflictError
from xray_vps_manager.routing import route_test
from xray_vps_manager.xray import socks, warp as warp_config
from xray_vps_manager.xray.config import effective_routing_field, probe_outbounds

FIXTURES = Path(__file__).parent / 'fixtures/routing'
IP_URLS = ('https://ifconfig.me/ip', 'https://icanhazip.com', 'https://checkip.amazonaws.com')


class IsolatedProbeConfigTests(TestCase):
    def test_copy_removes_rules_for_effective_api_tag_after_partial_sections(self):
        rules = [{'type': 'field', 'OutboundTag': tag} for tag in ('api-old', 'api-new', 'direct')]
        base = {'inbounds': [socks.inbound('probe', 10808)], 'routing': {'rules': rules}}
        services = {'Services': ['StatsService']}
        for sections, tag in (
            ({'api': {'tag': 'api-old'}, 'API': services}, 'api-old'),
            ({'API': {'Tag': 'api-old'}, 'api': services}, 'api-old'),
            ({'api': {'Tag': 'api-old'}, 'API': {**services, 'Tag': None}}, 'api-old'),
            ({'api': {'Tag': 'api-old'}, 'API': {'Tag': 'api-new', 'tag': None}}, 'api-new'),
            ({'api': {'Tag': 'api-old'}, 'API': {'Tag': ''}}, ''),
            ({'api': {'Tag': 'api-old'}, 'API': None}, ''),
            ({'api': {'Tag': 'api-old'}, 'API': None, 'Api': services}, ''),
        ):
            with self.subTest(sections=sections):
                config = {**base, **sections}
                original = deepcopy(config)
                canonical = {**base, 'api': {'tag': tag}}
                expected = socks.isolated_config(canonical, {'probe'}, '/tmp/test-probe-access.log')

                probe = socks.isolated_config(config, {'probe'}, '/tmp/test-probe-access.log')

                self.assertEqual(probe, expected)
                self.assertEqual(probe['routing']['rules'], [rule for rule in rules if rule['OutboundTag'] != tag])
                self.assertEqual(config, original)

    def test_reverse_guard_reads_effective_portals_after_partial_sections(self):
        base = {'inbounds': [socks.inbound('probe', 10808)],
                'routing': {'rules': [{'type': 'field', 'OutboundTag': 'portal-live'}]}}
        live = {'Portals': [{'Tag': 'portal-live'}]}
        replacement = {'Portals': [{'Tag': 'portal-other'}]}
        bridges = {'Bridges': [{'Tag': 'bridge', 'Domain': 'bridge.example'}]}
        two_portals = {'Portals': [{'Tag': 'portal-other'}, {'Tag': 'portal-live'}]}
        for sections, live_portal in (
            ({'reverse': live, 'Reverse': bridges}, True),
            ({'Reverse': live, 'reverse': bridges}, True),
            ({'reverse': live, 'Reverse': replacement}, False),
            ({'reverse': live, 'Reverse': {'Portals': None}}, False),
            ({'reverse': live, 'Reverse': {'Portals': []}}, False),
            ({'reverse': live, 'Reverse': None}, False),
            ({'reverse': live, 'Reverse': None, 'REVERSE': bridges}, False),
            ({'reverse': live, 'Reverse': {'Portals': [{'Tag': None}]}}, True),
            ({'reverse': {'portals': [], **live}}, True),
            ({'reverse': {**live, 'portals': []}, 'Reverse': {'Portals': [{}]}}, False),
            ({'reverse': two_portals, 'Reverse': replacement}, False),
            ({'reverse': two_portals, 'Reverse': replacement, 'REVERSE': {'Portals': [{}, {}]}}, True),
        ):
            with self.subTest(sections=sections):
                config = {**base, **sections}
                original = deepcopy(config)
                canonical = {**base, 'reverse': live if live_portal else replacement}
                if live_portal:
                    for source in (canonical, config):
                        with self.assertRaisesRegex(ConflictError, 'references reverse portals: portal-live'):
                            socks.isolated_config(source, {'probe'}, '/tmp/test-probe-access.log')
                else:
                    expected = socks.isolated_config(canonical, {'probe'}, '/tmp/test-probe-access.log')
                    self.assertEqual(socks.isolated_config(config, {'probe'}, '/tmp/test-probe-access.log'), expected)
                self.assertEqual(config, original)

    def test_reverse_guard_reads_inherited_outbound_links(self):
        base = {'inbounds': [socks.inbound('probe', 10808)],
                'routing': {'rules': [{'type': 'field', 'OutboundTag': 'relayed'}]}}
        direct = {'tag': 'direct', 'protocol': 'freedom'}
        relayed = {'tag': 'relayed', 'protocol': 'freedom'}
        portal = 'portal-live'
        log_path = '/tmp/test-probe-access.log'
        for late_proxy, effective_target, live_portal, guarded in (
            ({'TransportLayer': True}, portal, True, True),
            ({'TransportLayer': True}, portal, False, False),
            ({'TransportLayer': True, 'Tag': 'direct'}, 'direct', True, False),
        ):
            with self.subTest(late_proxy=late_proxy, live_portal=live_portal):
                first = [direct, {**relayed, 'proxySettings': {'tag': portal}}]
                late = [None, {'ProxySettings': late_proxy}]
                effective = [direct, {**relayed, 'proxySettings': {'tag': effective_target, 'transportLayer': True}}]
                common = base.copy()
                if live_portal:
                    common['reverse'] = {'portals': [{'tag': portal, 'domain': 'portal.fixture.invalid'}]}
                else:
                    ordinary = {'tag': portal, 'protocol': 'freedom'}
                    first.append(ordinary)
                    late.append(None)
                    effective.append(ordinary)
                canonical = {**common, 'outbounds': effective}
                split = {**common, 'outbounds': first, 'Outbounds': late}
                reverse_order = {**common, 'Outbounds': first, 'outbounds': late}
                self.assertEqual(probe_outbounds(split), probe_outbounds(canonical))
                configs = (canonical, split, reverse_order)
                originals = deepcopy(configs)
                for config in configs:
                    if guarded:
                        with self.assertRaisesRegex(ConflictError, 'references reverse portals: portal-live'):
                            socks.isolated_config(config, {'probe'}, log_path)
                    else:
                        probe = socks.isolated_config(config, {'probe'}, log_path)
                        self.assertEqual(probe_outbounds(probe), probe_outbounds(canonical))
                        self.assertEqual(probe['routing'], base['routing'])
                        self.assertNotIn('reverse', probe)
                self.assertEqual(configs, originals)

    def test_reverse_guard_reads_inherited_balancer_links(self):
        base = {'inbounds': [socks.inbound('probe', 10808)],
                'outbounds': [{'tag': 'direct', 'protocol': 'freedom'}],
                'reverse': {'portals': [{'tag': 'portal-live', 'domain': 'portal.fixture.invalid'}]}}
        rules = [{'type': 'field', 'balancerTag': 'pool'}]
        log_path = '/tmp/test-probe-access.log'
        for early, late, effective, guarded in (
            ({'selector': ['portal-']}, {}, {'selector': ['portal-']}, True),
            ({'selector': ['direct'], 'fallbackTag': 'portal-live'}, {},
             {'selector': ['direct'], 'fallbackTag': 'portal-live'}, True),
            ({'selector': ['portal-']}, {'Selector': ['direct']}, {'selector': ['direct']}, False),
            ({'selector': ['direct'], 'fallbackTag': 'portal-live'}, {'FallbackTag': ''},
             {'selector': ['direct'], 'fallbackTag': ''}, False),
        ):
            with self.subTest(early=early, late=late):
                first = {'rules': rules, 'balancers': [{'tag': 'pool', **early}]}
                second = {'Balancers': [{'Strategy': {'Type': 'random'}, **late}]}
                canonical = {'rules': rules, 'balancers': [{'tag': 'pool', 'strategy': {'type': 'random'}, **effective}]}
                configs = (
                    {**base, 'routing': canonical},
                    {**base, 'routing': first, 'Routing': second},
                    {**base, 'Routing': first, 'routing': second},
                )
                originals = deepcopy(configs)
                for config in configs:
                    if guarded:
                        with self.assertRaisesRegex(ConflictError, 'references reverse portals: portal-live'):
                            socks.isolated_config(config, {'probe'}, log_path)
                    else:
                        probe = socks.isolated_config(config, {'probe'}, log_path)
                        self.assertEqual(effective_routing_field(probe, 'rules'), rules)
                        self.assertNotIn('reverse', probe)
                self.assertEqual(configs, originals)

    def test_copy_replaces_all_aliases_of_inbounds_and_log(self):
        inbound = socks.inbound('probe', 10808)
        inbounds = [inbound, {'tag': 'live', 'listen': '0.0.0.0', 'port': 443, 'protocol': 'vless'}]
        log = {'access': '/var/log/xray/access.log', 'error': '/var/log/xray/error.log'}
        base = {'inbounds': inbounds, 'log': log, 'routing': {'rules': []}}
        aliases = {'Inbounds': [inbounds[-1]], 'Log': {**log, 'loglevel': 'debug'}}
        log_path = '/tmp/test-probe-access.log'
        expected = socks.isolated_config(base, {'probe'}, log_path)
        self.assertEqual(expected['inbounds'], [inbound])
        self.assertEqual(expected['log'], {'access': log_path, 'error': log_path + '.error', 'loglevel': 'warning'})
        for config in ({**base, **aliases}, {**aliases, **base}):
            with self.subTest(keys=tuple(config)):
                original = deepcopy(config)
                self.assertEqual(socks.isolated_config(config, {'probe'}, log_path), expected)
                self.assertEqual(config, original)

    def test_preparation_changes_only_effective_rules_in_imported_routing(self):
        api_rule = {'type': 'field', 'InboundTag': ['api'], 'OutboundTag': 'api'}
        global_block = {
            'type': 'field', 'domain': ['full:blocked.example'], 'outboundTag': 'blocked',
            'user': ['regexp:.+'], 'ruleTag': 'manager-blocklist-user-domain',
        }
        operator_rule = {'type': 'field', 'inboundTag': ['old'], 'InboundTag': 'probe,operator', 'OutboundTag': 'direct'}
        stale_probe = {'type': 'field', 'InboundTag': ['probe'], 'OutboundTag': 'direct'}
        balance_rule = {'type': 'field', 'BalancerTag': 'pool'}
        rules = [api_rule, global_block, operator_rule, stale_probe, balance_rule]
        balancers = [{'Tag': 'pool', 'Selector': ['direct']}]
        shadowed = {'rules': [{'type': 'field', 'outboundTag': 'unused-portal'}],
                    'balancers': [{'tag': 'stale', 'selector': ['unused-portal']}]}
        layouts = (
            {'routing': {'rules': rules, 'balancers': balancers}},
            {'routing': {'rules': rules}, 'Routing': {'Balancers': balancers}},
            {'Routing': {'Balancers': balancers}, 'routing': {'rules': rules}},
            {'routing': {'balancers': balancers}, 'Routing': {'Rules': rules}},
            {'Routing': {'Rules': rules}, 'routing': {'balancers': balancers}},
            {'Routing': {'Rules': rules, 'Balancers': balancers}},
            {'routing': shadowed, 'Routing': {'Rules': rules, 'Balancers': balancers}},
            {'Routing': shadowed, 'routing': {'rules': rules, 'balancers': balancers}},
        )
        removed_inbound = {**operator_rule, 'InboundTag': ['operator']}
        probe_block = {'type': 'field', 'domain': global_block['domain'], 'outboundTag': 'blocked', 'inboundTag': ['probe']}
        forced_rule = {'type': 'field', 'inboundTag': ['probe'], 'outboundTag': 'direct'}
        for layout in layouts:
            for forced in (False, True):
                with self.subTest(sections=tuple(layout), forced=forced):
                    config = deepcopy({
                        'Api': {'Tag': 'api'}, 'inbounds': [{'tag': 'live', 'port': 443}],
                        'Reverse': {'Portals': [{'Tag': 'unused-portal'}]}, **layout,
                    })
                    if forced:
                        route_test.add_forced_inbound(config, 'probe', 10808, 'direct')
                        expected = [forced_rule, global_block, removed_inbound, balance_rule]
                    else:
                        socks.add_ordinary_inbound(config, 'probe', 10808)
                        expected = [global_block, probe_block, removed_inbound, balance_rule]
                    before = deepcopy(config)

                    probe = socks.isolated_config(config, {'probe'}, '/tmp/test-probe-access.log')

                    self.assertEqual(effective_routing_field(probe, 'rules'), expected)
                    self.assertEqual(effective_routing_field(probe, 'balancers'), balancers)
                    self.assertEqual([item['tag'] for item in probe['inbounds']], ['probe'])
                    self.assertNotIn('Api', probe)
                    self.assertNotIn('Reverse', probe)
                    self.assertEqual(config, before)


class IsolatedProbeTests(TestCase):
    def setUp(self):
        self.box = self.enterContext(Sandbox())
        script_probe(self.box)
        self.port_busy = self.enterContext(mock.patch.object(process, 'tcp_port_in_use', return_value=False))
        self.endpoint = self.enterContext(mock.patch.object(process, 'tcp_endpoint_open', return_value=True))
        self.enterContext(mock.patch('time.sleep'))
        self.box.paths.config.write_text(json.dumps(legacy_config()))
        self.box.paths.wgcf_profile.parent.mkdir(exist_ok=True)
        self.box.paths.wgcf_profile.write_bytes((FIXTURES / 'wgcf-profile.conf').read_bytes())
        self.box.paths.access_log.write_text('live access log\n')
        self.box.paths.error_log.write_text('live error log\n')
        for url in IP_URLS:
            for port, bypass in ((10808, False), (10809, False), (10809, True)):
                self.box.processes.script({curl(port, url, bypass=bypass): self.box.processes.ok('192.0.2.1')})
        self.box.processes.script({curl(10809, 'https://www.cloudflare.com/cdn-cgi/trace'): self.box.processes.ok('ip=192.0.2.1\nwarp=on')})
        self.config = self.box.config()
        route_test.add_forced_inbound(self.config, 'probe', 10808, 'cascade-de')

    def snapshot(self):
        files = (self.box.paths.config, self.box.paths.server_env, self.box.paths.manager_db,
                 self.box.paths.wgcf_profile, self.box.paths.access_log, self.box.paths.error_log)
        return {p: (p.read_bytes(), p.stat().st_ino, p.stat().st_mtime_ns) for p in files}

    def assert_clean(self, before):
        self.assertEqual(self.snapshot(), before)
        self.box.assert_restarted(0)
        self.assertEqual(list(self.box.paths.config.parent.glob('config.json.*')), [])
        for path in self.box.processes.probe_paths:
            self.assertFalse(path.parent.exists())
        for child in self.box.processes.children:
            self.assertIn('terminate', child.events)
            self.assertIn('kill', child.events)
            self.assertIn(('wait', None), child.events)

    def test_all_three_cli_probes_keep_working_files_and_sessions(self):
        for argv in (('cascade', 'test', 'de'), ('bypass', 'test', 'ru'), ('warp', 'test')):
            with self.subTest(argv=argv):
                before = self.snapshot()
                result = self.box.run_cli(*argv)
                self.assertEqual(result.exit_code, 0, result.stderr)
                self.assertEqual(len(self.box.processes.probes[-1]['inbounds']), 2 if argv[0] == 'bypass' else 1)
                self.assert_clean(before)

    def selected_warp(self):
        config = self.box.config()
        profile = self.box.paths.wgcf_profile
        outbound = warp_config.warp_outbound_from_profile(warp_config.parse_wgcf_profile(profile.read_text(), source=str(profile)))
        warp_config.enable_warp_route(config, outbound)
        self.box.paths.config.write_text(json.dumps(config))
        return config, outbound

    def test_active_wireguard_identity_is_rejected_before_child_and_curl(self):
        """158-R01: test, repeat enable, verify-disabled и bypass не конкурируют с активным WARP."""
        self.selected_warp()
        script_xray_state(self.box, ActiveState='active', SubState='running', MainPID='4321')
        before = self.snapshot()
        with mock.patch('socket.getaddrinfo', return_value=[]):
            for argv in (('warp', 'test'), ('warp', 'enable'), ('warp', 'verify-disabled'), ('bypass', 'test', 'ru')):
                with self.subTest(argv=argv):
                    result = self.box.run_cli(*argv)
                    self.assertEqual(result.exit_code, 1)
                    self.assertIn('requires xray.service to be confirmed stopped', result.stderr)
                    self.assertEqual(self.box.processes.children, [])
                    self.assertTrue(all(call[:2] == ('systemctl', 'show') for call in self.box.processes.calls))
                    self.assert_clean(before)

    def test_wireguard_probe_rejects_stale_disk_config_and_unconfirmed_service_state(self):
        """158-SR-003: дисковый direct не доказывает отсутствие живого WARP."""
        disk = self.box.config()
        live, _ = self.selected_warp()
        self.box.paths.config.write_text(json.dumps(disk))
        self.assertNotEqual(live['routing'], disk['routing'])
        query = ('systemctl', 'show', '--property=' + systemd.XRAY_STOPPED_PROPERTIES, '--all', 'xray')
        states = ({'ActiveState': 'active', 'SubState': 'running', 'MainPID': '4321'},
                  {'MainPID': '4321'}, {'ControlPID': '4322'}, {'Job': '123 start'},
                  {'LoadState': 'not-found'}, {'SubState': 'auto-restart'})
        for state in states:
            with self.subTest(state=state):
                script_xray_state(self.box, **state)
                before = self.snapshot()
                result = self.box.run_cli('warp', 'test')
                self.assertEqual(result.exit_code, 1)
                self.assertIn('live service\'s WireGuard identities cannot be verified', result.stderr)
                self.assertEqual(self.box.processes.children, [])
                self.assert_clean(before)
        for failure in (self.box.processes.ok('ActiveState=inactive\n'),
                        self.box.processes.result(1), subprocess.TimeoutExpired(query, 10), OSError('unavailable')):
            with self.subTest(failure=failure):
                self.box.processes.script({query: failure})
                with mock.patch('socket.getaddrinfo', return_value=[]):
                    result = self.box.run_cli('warp', 'enable')
                self.assertEqual(result.exit_code, 1)
                self.assertIn('requires xray.service to be confirmed stopped', result.stderr)
                self.assertEqual(self.box.processes.children, [])
        self.assertFalse(any(call[0] == 'curl' for call in self.box.processes.calls))

    def test_confirmed_stopped_service_allows_probe_with_selected_warp_on_disk(self):
        self.selected_warp()
        before = self.snapshot()
        result = self.box.run_cli('warp', 'test')
        self.assertEqual(result.exit_code, 0, result.stderr)
        self.assertEqual(len(self.box.processes.children), 1)
        self.assert_clean(before)

    def test_independent_cascade_probe_remains_available_with_selected_warp(self):
        self.selected_warp()
        script_xray_state(self.box, ActiveState='active', SubState='running', MainPID='4321')
        before = self.snapshot()
        result = self.box.run_cli('cascade', 'test', 'de')
        self.assertEqual(result.exit_code, 0, result.stderr)
        self.assertEqual(len(self.box.processes.children), 1)
        self.assert_clean(before)

    def test_wireguard_identity_guard_follows_proxy_dependency_and_balancer(self):
        installed, outbound = self.selected_warp()
        live = warp_config.routed_wireguard_identities(installed)
        probe = deepcopy(installed)
        route_test.add_forced_inbound(probe, 'probe', 10808, 'cascade-de')
        self.assertFalse(live & warp_config.routed_wireguard_identities(probe, {'probe'}))
        cascade = next(o for o in probe['outbounds'] if o.get('tag') == 'cascade-de')
        cascade['streamSettings'] = {'sockopt': {'dialerProxy': 'warp-out'}}
        self.assertTrue(live & warp_config.routed_wireguard_identities(probe, {'probe'}))
        probe['routing']['rules'] = [{'type': 'field', 'balancerTag': 'pool'}]
        probe['routing']['balancers'] = [{'tag': 'pool', 'selector': ['warp-']}]
        self.assertTrue(live & warp_config.routed_wireguard_identities(probe, {'probe'}))
        changed = deepcopy(outbound)
        changed['settings']['secretKey'] = 'different-fixture-identity'
        candidate = warp_config.endpoint_probe_config(installed, changed, ['profile.example:2408'], [10809])
        self.assertFalse(live & warp_config.routed_wireguard_identities(candidate, {'warp-test-1-socks'}))

    def test_internal_observer_and_dns_roots_require_stopped_service_for_wireguard(self):
        """158-SR-004: forced SOCKS не ограничивает фоновые запросы всего процесса."""
        installed, _ = self.selected_warp()
        script_xray_state(self.box, ActiveState='active', SubState='running', MainPID='4321')
        for source in ('observatory', 'burstObservatory', 'observer-proxy', 'dns-global', 'dns-server', 'dns-untagged'):
            with self.subTest(source=source):
                config = deepcopy(installed)
                route_test.add_forced_inbound(config, 'probe', 10808, 'cascade-de')
                if source in ('observatory', 'burstObservatory'):
                    config[source] = {'subjectSelector': ['warp-']}
                elif source == 'observer-proxy':
                    config['outbounds'].append({'tag': 'background-proxy', 'protocol': 'freedom',
                                                'proxySettings': {'tag': 'warp-out'}})
                    config['observatory'] = {'subjectSelector': ['background-']}
                else:
                    server = {'address': 'https://1.1.1.1/dns-query'}
                    config['dns'] = {'servers': [server]}
                    if source != 'dns-untagged':
                        tag = 'dns-probe-root'
                        (config['dns'] if source == 'dns-global' else server)['tag'] = tag
                        config['routing']['rules'].insert(0, {
                            'type': 'field', 'inboundTag': [tag], 'outboundTag': 'warp-out'})
                    cascade = next(o for o in config['outbounds'] if o['tag'] == 'cascade-de')
                    cascade['streamSettings'] = {'sockopt': {'domainStrategy': 'UseIPv4'}}
                original = deepcopy(config)
                before = self.snapshot()
                with self.assertRaisesRegex(ConflictError, 'requires xray.service to be confirmed stopped'):
                    with route_test.probe_config(config, ['probe']):
                        self.fail('background WG probe yielded with active service')
                self.assertEqual(config, original)
                self.assertEqual(self.box.processes.children, [])
                self.assertFalse(any(call[0] == 'curl' for call in self.box.processes.calls))
                self.assert_clean(before)

    def test_internal_sources_without_wireguard_preserve_independent_probe(self):
        config, _ = self.selected_warp()
        route_test.add_forced_inbound(config, 'probe', 10808, 'cascade-de')
        config['observatory'] = {'subjectSelector': ['direct']}
        config['burstObservatory'] = {'subjectSelector': ['cascade-']}
        config['dns'] = {'tag': 'dns-direct', 'servers': ['https://1.1.1.1/dns-query']}
        config['routing']['rules'].insert(0, {'type': 'field', 'inboundTag': ['dns-direct'], 'outboundTag': 'direct'})
        script_xray_state(self.box, ActiveState='active', SubState='running', MainPID='4321')
        before = self.snapshot()
        with route_test.probe_config(config, ['probe']):
            probe = self.box.processes.probes[-1]
            for key in ('dns', 'observatory', 'burstObservatory'):
                self.assertEqual(probe[key], config[key])
        self.assert_clean(before)

    def test_all_three_failed_curl_probes_keep_working_files(self):
        self.box.processes.script_program('curl', lambda *_a, **_k: self.box.processes.result(1))
        for url in (*IP_URLS, 'https://www.cloudflare.com/cdn-cgi/trace'):
            for port, bypass in ((10808, False), (10809, False), (10809, True)):
                self.box.processes.script({curl(port, url, bypass=bypass): self.box.processes.result(1)})
        for argv in (('cascade', 'test', 'de'), ('bypass', 'test', 'ru'), ('warp', 'test')):
            with self.subTest(argv=argv):
                before = self.snapshot()
                self.assertEqual(self.box.run_cli(*argv).exit_code, 1)
                self.assert_clean(before)

    def test_copy_preserves_route_dependencies_and_order_without_live_listeners(self):
        config = deepcopy(self.config)
        config['dns'] = {'servers': ['192.0.2.53']}
        config['routing']['balancers'] = [{'tag': 'custom', 'selector': ['cascade-']}]
        config['outbounds'][0]['proxySettings'] = {'tag': 'cascade-de'}
        original = deepcopy(config)
        with route_test.probe_config(config, ['probe']) as log:
            probe = self.box.processes.probes[-1]
            self.assertEqual(probe['outbounds'], original['outbounds'])
            self.assertEqual(probe['dns'], original['dns'])
            self.assertEqual(probe['routing'], {**original['routing'], 'rules': [r for r in original['routing']['rules'] if r.get('outboundTag') != 'api']})
            self.assertEqual([x['tag'] for x in probe['inbounds']], ['probe'])
            self.assertEqual(probe['log']['access'], str(log))
            self.assertNotEqual(log, self.box.paths.access_log)
            path = self.box.processes.probe_paths[-1]
            self.assertEqual(path.stat().st_mode & 0o777, 0o640)
            self.assertEqual(path.parent.stat().st_mode & 0o777, 0o710)
            request = self.box.processes.requests[-1][1]
            self.assertEqual(request['env']['XRAY_LOCATION_ASSET'], str(self.box.paths.asset_dir))
            self.assertTrue(request['start_new_session'])
        self.assertEqual(config, original)

    def test_reverse_portal_dependencies_are_rejected_before_child_without_mutation(self):
        """158-R07: сохранённая ссылка на живой portal не становится ложной пробой."""
        for dependency in ('rule', 'proxy', 'dialer', 'fallback', 'selector',
                           'imported rule', 'imported fallback', 'imported selector'):
            with self.subTest(dependency=dependency):
                config = deepcopy(self.config)
                config['reverse'] = {'portals': [{'tag': 'reverse-portal', 'domain': 'reverse.example'}]}
                if dependency == 'rule':
                    config['routing']['rules'].insert(0, {
                        'type': 'field', 'domain': ['full:ifconfig.me'], 'outboundTag': 'reverse-portal'})
                elif dependency == 'proxy':
                    config['outbounds'][0]['proxySettings'] = {'tag': 'reverse-portal'}
                elif dependency == 'dialer':
                    config['outbounds'][0]['streamSettings'] = {'sockopt': {'dialerProxy': 'reverse-portal'}}
                elif dependency in ('fallback', 'selector'):
                    config['routing']['balancers'] = [{
                        'tag': 'pool', **({'fallbackTag': 'reverse-portal'} if dependency == 'fallback'
                                          else {'selector': ['reverse-']})}]
                elif dependency == 'imported rule':
                    config['Routing'] = {'Rules': [{'Type': 'field', 'OutboundTag': 'reverse-portal'}]}
                else:
                    config['Routing'] = {'Balancers': [{
                        'Tag': 'pool', **({'FallbackTag': 'reverse-portal'} if dependency == 'imported fallback'
                                          else {'Selector': 'cascade-,reverse-'})}]}
                original = deepcopy(config)
                before = self.snapshot()
                with mock.patch.object(process, 'background') as start:
                    with self.assertRaisesRegex(ConflictError, 'cannot reuse the live reverse connection'):
                        with route_test.probe_config(config, ['probe']):
                            self.fail('reverse-dependent probe yielded')
                start.assert_not_called()
                self.assertEqual(config, original)
                self.assertEqual(self.box.processes.children, [])
                self.assertEqual(self.box.processes.calls, [])
                self.assert_clean(before)

    def test_unused_reverse_portal_does_not_block_independent_probe(self):
        config = deepcopy(self.config)
        config['reverse'] = {'portals': [{'tag': 'unused-portal', 'domain': 'reverse.example'}]}
        original = deepcopy(config)
        before = self.snapshot()
        with route_test.probe_config(config, ['probe']):
            probe = self.box.processes.probes[-1]
            self.assertNotIn('reverse', probe)
            self.assertEqual(probe['routing'], {
                **original['routing'], 'rules': [r for r in original['routing']['rules'] if r.get('outboundTag') != 'api']})
            self.assertEqual(probe['outbounds'], original['outbounds'])
        self.assertEqual(config, original)
        self.assert_clean(before)

    def test_lifecycle_cleans_success_error_timeout_and_cancel(self):
        for error in (None, RuntimeError('probe failed'), subprocess.TimeoutExpired('curl', 25), KeyboardInterrupt()):
            with self.subTest(error=error):
                before = self.snapshot()
                try:
                    with route_test.probe_config(self.config, ['probe']):
                        if error is not None:
                            raise error
                except BaseException as caught:
                    self.assertIs(caught, error)
                self.assert_clean(before)

    def test_start_exit_timeout_and_cancellation_clean_before_any_curl(self):
        before = self.snapshot()
        for phase in ('exit', 'timeout', 'cancel', 'spawn'):
            with self.subTest(phase=phase):
                def start(*_a, **_k):
                    if phase == 'spawn':
                        raise OSError('cannot execute Xray')
                    return FakeBackground(1 if phase == 'exit' else None)
                script_probe(self.box, start)
                with mock.patch.object(process, 'tcp_endpoint_open', side_effect=KeyboardInterrupt() if phase == 'cancel' else lambda *_a: False):
                    expected = KeyboardInterrupt if phase == 'cancel' else ApplyConfigError
                    with self.assertRaises(expected):
                        with route_test.probe_config(self.config, ['probe'], ready_timeout=0):
                            self.fail('unready process yielded')
                self.assert_clean(before)

    def test_signal_during_directory_creation_still_removes_new_directory(self):
        created = []
        before = self.snapshot()
        previous = {s: signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGHUP)}
        def create(*args, **kwargs):
            temporary = TemporaryDirectory(*args, **kwargs)
            created.append(Path(temporary.name))
            handler = signal.getsignal(signal.SIGTERM)
            self.assertTrue(callable(handler))
            handler(signal.SIGTERM, None)
            return temporary
        with mock.patch('xray_vps_manager.xray.apply.TemporaryDirectory', side_effect=create):
            with self.assertRaises(Cancelled):
                with route_test.probe_config(self.config, ['probe']):
                    self.fail('cancelled directory creation yielded')
        self.assertTrue(created)
        self.assertFalse(created[0].exists())
        self.assertEqual({s: signal.getsignal(s) for s in previous}, previous)
        self.assertEqual(self.box.processes.children, [])
        self.assert_clean(before)

    def test_signal_during_child_registration_is_deferred_until_cleanup_can_own_it(self):
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            with self.subTest(sig=sig):
                before = self.snapshot()
                previous = {s: signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGHUP)}
                def start(*_a, **_kw):
                    handler = signal.getsignal(sig)
                    self.assertTrue(callable(handler))
                    handler(sig, None)
                    return FakeBackground()
                children = len(self.box.processes.children)
                script_probe(self.box, start)
                with self.assertRaises(Cancelled) as caught:
                    with route_test.probe_config(self.config, ['probe']):
                        self.fail('cancelled spawn yielded')
                self.assertEqual(caught.exception.exit_code, 128 + sig)
                self.assertEqual({s: signal.getsignal(s) for s in previous}, previous)
                self.assertEqual(len(self.box.processes.children), children + 1)
                self.assert_clean(before)

    def test_early_exit_retains_bounded_output_and_error_log_after_cleanup(self):
        def start(argv, **kwargs):
            kwargs['stdout'].write(b'Failed to start: fixture-protocol\n')
            kwargs['stdout'].flush()
            access_log(self.box).with_suffix('.log.error').write_text('error detail\n' * 20)
            return FakeBackground(7)
        script_probe(self.box, start)
        before = self.snapshot()
        result = self.box.run_cli('cascade', 'test', 'de')
        self.assertEqual(result.exit_code, 1)
        self.assertIn('Xray exit code: 7', result.stderr)
        self.assertIn('Failed to start: fixture-protocol', result.stderr)
        self.assertIn('error detail', result.stderr)
        self.assertLessEqual(len(result.stderr.splitlines()), 14)
        self.assert_clean(before)

    def test_verify_disabled_has_meaningful_exit_and_timeout_reason(self):
        for timeout in (False, True):
            with self.subTest(timeout=timeout):
                script_probe(self.box, lambda *_a, **_k: FakeBackground(None if timeout else 1))
                with mock.patch.object(process, 'tcp_endpoint_open', return_value=False), \
                        mock.patch('time.monotonic', side_effect=count(0, 11).__next__):
                    result = self.box.run_cli('warp', 'verify-disabled')
                self.assertEqual(result.exit_code, 1)
                self.assertIn('not ready after 10s' if timeout else 'Xray exit code: 1', result.stderr)
                for path in self.box.processes.probe_paths:
                    self.assertFalse(path.parent.exists())
                self.box.assert_restarted(0)

    def test_verify_disabled_identifies_disk_probe_when_live_service_differs(self):
        """158-R08: warp=off временного процесса не подтверждает маршрут живой службы."""
        disk_config = self.box.config()
        live_config, _ = self.selected_warp()
        self.box.paths.config.write_text(json.dumps(disk_config))
        self.assertNotEqual(live_config['routing'], disk_config['routing'])
        self.box.processes.script({curl(10819, 'https://www.cloudflare.com/cdn-cgi/trace'):
                                   self.box.processes.ok('warp=off')})
        for live_state in ('active-with-stale-warp-config', 'stopped'):
            with self.subTest(live_state=live_state):
                # У временной пробы свой trace; доступ к трафику службы не настроен.
                self.box.processes.script({('systemctl', 'is-active', 'xray'):
                                           self.box.processes.result(0 if live_state.startswith('active') else 3)})
                before = self.snapshot()
                result = self.box.run_cli('warp', 'verify-disabled')
                self.assertEqual(result.exit_code, 0, result.stderr)
                self.assertIn('config.json routing in temporary Xray', result.stdout)
                self.assertIn('OK configured route in temporary Xray does not use WARP', result.stdout)
                self.assertIn('live xray.service traffic was not checked', result.stdout)
                self.assertNotIn('OK normal Xray route', result.stdout)
                self.assertEqual(self.box.processes.probes[-1]['outbounds'], disk_config['outbounds'])
                output = StringIO()
                with mock.patch.object(sys, 'stdin', StringIO('y\n')), redirect_stdout(output):
                    menu.warp_menu_handlers()['8'][1]()
                self.assertIn('live xray.service traffic was not checked', output.getvalue())
                self.assertIn('OK configured route in temporary Xray', output.getvalue())
                self.assertNotIn(('systemctl', 'is-active', 'xray'), self.box.processes.calls)
                self.assert_clean(before)

    def test_foreign_listener_after_preflight_does_not_make_probe_ready(self):
        """158-R06: живой ребёнок и доступный чужой TCP не разрешают curl."""
        script_probe(self.box, claim_listeners=False)
        before = self.snapshot()
        def preflight(port, host):
            self.box.processes.listeners[(host, port)] = 99999
            return False
        self.port_busy.side_effect = preflight
        self.endpoint.return_value = True
        with self.assertRaises(ApplyConfigError) as caught:
            with route_test.probe_config(self.config, ['probe'], ready_timeout=0):
                self.fail('foreign listener yielded')
        self.assertIn('listener ownership', caught.exception.detail)
        self.assertFalse(any(argv[0] == 'curl' for argv in self.box.processes.calls))
        self.assert_clean(before)

    def test_busy_port_stops_before_start(self):
        self.port_busy.return_value = True
        with self.assertRaises(ConflictError):
            with route_test.probe_config(self.config, ['probe']):
                self.fail('busy port yielded')
        self.assertEqual(self.box.processes.children, [])

    def test_cascade_uses_another_port_and_preserves_existing_test_inbound(self):
        config = self.box.config()
        socks.add_inbound(config, 'cascade-test-socks', 10808)
        self.box.paths.config.write_text(json.dumps(config))
        before = self.snapshot()
        self.port_busy.side_effect = lambda port, host: port == 10808
        with mock.patch.object(process, 'available_loopback_port', return_value=10809):
            result = self.box.run_cli('cascade', 'test', 'de')
        self.assertEqual(result.exit_code, 0, result.stderr)
        self.assertIn('Temporary SOCKS inbound: 127.0.0.1:10809', result.stdout)
        self.assertEqual(self.box.processes.probes[0]['inbounds'][0]['port'], 10809)
        self.assertEqual([cmd for cmd in self.box.processes.calls if cmd[0] == 'curl'],
                         [curl(10809, url) for url in IP_URLS])
        self.assert_clean(before)

    def test_cascade_retries_collision_after_preflight(self):
        before = self.snapshot()
        children = iter([FakeBackground(returncode=1), FakeBackground()])
        script_probe(self.box, lambda *_args, **_kwargs: next(children))
        self.port_busy.side_effect = [False, True, False]
        with mock.patch.object(process, 'available_loopback_port', return_value=10809):
            result = self.box.run_cli('cascade', 'test', 'de')
        self.assertEqual(result.exit_code, 0, result.stderr)
        self.assertEqual([cfg['inbounds'][0]['port'] for cfg in self.box.processes.probes], [10808, 10809])
        self.assertEqual([cmd for cmd in self.box.processes.calls if cmd[0] == 'curl'],
                         [curl(10809, url) for url in IP_URLS])
        self.assertEqual(self.snapshot(), before)
        self.box.assert_restarted(0)
        self.assertTrue(all(not p.parent.exists() for p in self.box.processes.probe_paths))

    def test_cascade_bounds_port_retries_and_preserves_unrelated_start_failure(self):
        before = self.snapshot()
        self.port_busy.return_value = True
        with mock.patch.object(process, 'available_loopback_port', side_effect=[19001, 19002, 19003]) as allocate:
            result = self.box.run_cli('cascade', 'test', 'de')
        self.assertEqual(result.exit_code, 1)
        self.assertIn('Temporary SOCKS port conflict: 19003', result.stderr)
        self.assertEqual(allocate.call_count, 3)
        self.assert_clean(before)
        self.port_busy.return_value = False
        script_probe(self.box, lambda *_args, **_kwargs: FakeBackground(returncode=1))
        with mock.patch.object(process, 'available_loopback_port') as allocate:
            result = self.box.run_cli('cascade', 'test', 'de')
        self.assertEqual(result.exit_code, 1)
        self.assertIn('Temporary Xray did not start', result.stderr)
        allocate.assert_not_called()
        self.assertFalse(any(cmd[0] == 'curl' for cmd in self.box.processes.calls))

    def test_cascade_retries_recorded_bind_collision_after_port_is_released(self):
        before = self.snapshot()
        def start(_argv, **kwargs):
            if len(self.box.processes.probes) == 1:
                kwargs['stdout'].write(b'listen tcp 127.0.0.1:10808: bind: address already in use\n')
                kwargs['stdout'].flush()
                return FakeBackground(returncode=1)
            return FakeBackground()

        script_probe(self.box, start)
        with mock.patch.object(process, 'available_loopback_port', return_value=10809):
            result = self.box.run_cli('cascade', 'test', 'de')
        self.assertEqual(result.exit_code, 0, result.stderr)
        self.assertEqual([cmd for cmd in self.box.processes.calls if cmd[0] == 'curl'],
                         [curl(10809, url) for url in IP_URLS])
        self.assertEqual(self.snapshot(), before)
        self.box.assert_restarted(0)

    def test_cascade_cancellation_after_fallback_cleans_up_before_returning(self):
        before = self.snapshot()
        previous = signal.getsignal(signal.SIGTERM)
        self.port_busy.side_effect = lambda port, host: port == 10808
        def cancel(*_args):
            os.kill(os.getpid(), signal.SIGTERM)
        with (mock.patch.object(process, 'available_loopback_port', return_value=10809),
              mock.patch('xray_vps_manager.routing.cascade._probe', side_effect=cancel)):
            result = self.box.run_cli('cascade', 'test', 'de')
        self.assertEqual(result.exit_code, 128 + signal.SIGTERM)
        self.assertEqual(signal.getsignal(signal.SIGTERM), previous)
        self.assert_clean(before)

    def test_bypass_split_reads_only_private_access_log(self):
        from xray_vps_manager.routing import bypass
        def response(argv, **_kwargs):
            host = 'target.example' if 'target' in argv[-1] else 'example.com'
            outbound = 'geoip-warning-RU' if host.startswith('target') else 'direct'
            with access_log(self.box).open('a') as handle:
                handle.write(f'2026/06/26 14:22:33 accepted tcp:{host}:443 [bypass-route-test-socks -> {outbound}]\n')
            return self.box.processes.ok('200')
        self.box.processes.script_program('curl', response)
        before = self.snapshot()
        config = deepcopy(self.config)
        bypass.add_test_inbounds(config, 'bypass-ru')
        with route_test.probe_config(config, ['bypass-test-socks', 'bypass-route-test-socks']) as log:
            self.assertTrue(bypass.test_route_split(
                'RU', 'https://target.example/', lambda _: None, config=config, routes={}, tag='bypass-ru', log_path=log,
            ))
        self.assert_clean(before)

    def test_each_menu_probe_warns_and_decline_has_no_side_effects(self):
        actions = [menu.cascade_menu_handlers()[key][1] for key in ('4', '5')]
        actions += [menu.warp_menu_handlers()[key][1] for key in ('6', '8')]
        actions += [menu.geoip_bypass_menu_handlers()['7'][1]]
        for action in actions:
            with self.subTest(action=action):
                before = self.snapshot()
                output = StringIO()
                with mock.patch.object(sys, 'stdin', StringIO('n\n')), redirect_stdout(output):
                    action()
                self.assertIn('отдельный временный Xray', output.getvalue())
                self.assertIn('Запустить проверку?', output.getvalue())
                self.assertIn('Действие отменено.', output.getvalue())
                self.assertEqual(self.box.processes.calls, [])
                self.assert_clean(before)

    def test_menu_acceptance_runs_each_probe_after_confirmation(self):
        trace = 'https://www.cloudflare.com/cdn-cgi/trace'
        self.box.processes.script({curl(10819, trace): self.box.processes.ok('warp=off')})
        actions = [(menu.cascade_menu_handlers()[key][1], 'y\n1\n') for key in ('4', '5')]
        actions += [(menu.warp_menu_handlers()[key][1], 'y\n') for key in ('6', '8')]
        actions += [(menu.geoip_bypass_menu_handlers()['7'][1], 'y\n1\n')]
        for action, answers in actions:
            with self.subTest(action=action):
                before = self.snapshot()
                count = len(self.box.processes.probes)
                output = StringIO()
                with mock.patch.object(sys, 'stdin', StringIO(answers)), redirect_stdout(output):
                    action()
                self.assertIn('Запустить проверку?', output.getvalue())
                self.assertEqual(len(self.box.processes.probes), count + 1)
                self.assert_clean(before)


class BackgroundProcessTests(TestCase):
    def test_real_sigint_after_exec_before_popen_assignment_reaps_child(self):
        """158-SR-002: отмена после exec откладывается до регистрации владельца."""
        original = subprocess.Popen._execute_child
        created = []
        previous = signal.getsignal(signal.SIGINT)

        def interrupt_after_exec(child, *args, **kwargs):
            original(child, *args, **kwargs)
            created.append(child)
            os.kill(os.getpid(), signal.SIGINT)

        try:
            with TemporaryFile() as output, mock.patch.object(subprocess.Popen, '_execute_child', interrupt_after_exec):
                with self.assertRaises((Cancelled, KeyboardInterrupt)) as caught:
                    with process.background([sys.executable, '-c', 'import time; time.sleep(30)'], output=output):
                        self.fail('cancelled process yielded')
            self.assertIsInstance(caught.exception, Cancelled)
            self.assertEqual(caught.exception.exit_code, 130)
            self.assertEqual(len(created), 1)
            self.assertIsNotNone(created[0].poll(), 'child survived background cleanup')
            self.assertEqual(signal.getsignal(signal.SIGINT), previous)
        finally:
            # Сломанная реализация тоже не должна оставлять процесс самого теста.
            for child in created:
                if child.poll() is None:
                    try:
                        os.killpg(child.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                child.wait()

    def test_real_process_ignoring_term_is_killed_and_reaped_on_cancel(self):
        with TemporaryFile() as output:
            with self.assertRaises(KeyboardInterrupt):
                with process.background([sys.executable, '-c',
                    'import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); print("ready",flush=True); time.sleep(30)'],
                    output=output, stop_timeout=0.05) as child:
                    deadline = time.monotonic() + 3
                    while True:
                        output.seek(0)
                        if b'ready' in output.read():
                            break
                        self.assertLess(time.monotonic(), deadline)
                        time.sleep(0.01)
                    raise KeyboardInterrupt()
            self.assertEqual(child.poll(), -signal.SIGKILL)
