"""158-R04: проба запускается с credentials и ограничениями службы, без root fallback."""
import os
from types import SimpleNamespace
import unittest
from unittest import mock

from tests.support.sandbox import Sandbox
from tests.support.route_probe import script_probe
from xray_vps_manager.core import fs, process, systemd
from xray_vps_manager.core.errors import ApplyConfigError
from xray_vps_manager.xray import socks
from xray_vps_manager.xray.apply import isolated_probe


class ProbeIdentityTests(unittest.TestCase):
    def setUp(self):
        self.box = self.enterContext(Sandbox())
        script_probe(self.box)
        self.query = ('systemctl', 'show', '--property=' + systemd.XRAY_IDENTITY_PROPERTIES, '--all', 'xray')
        self.properties = ('LoadState=loaded\nUser=probe-user\nGroup=probe-group\nSupplementaryGroups=extra-group\n'
                           'CapabilityBoundingSet=cap_net_bind_service cap_net_admin\n'
                           'AmbientCapabilities=cap_net_bind_service\nNoNewPrivileges=yes\n')
        self.box.processes.script({self.query: self.box.processes.ok(self.properties)})
        self.enterContext(mock.patch.object(systemd.pwd, 'getpwnam', return_value=SimpleNamespace(
            pw_uid=32145, pw_gid=32146, pw_name='probe-user')))
        self.enterContext(mock.patch.object(systemd.grp, 'getgrnam', side_effect=lambda name: SimpleNamespace(
            gr_gid={'probe-group':32146, 'extra-group':32147}[name])))
        self.enterContext(mock.patch.object(systemd.os, 'getgrouplist', return_value=[32146, 32148]))
        self.enterContext(mock.patch.object(process, 'tcp_port_in_use', return_value=False))
        self.enterContext(mock.patch.object(process, 'tcp_endpoint_open', return_value=True))
        self.config = {'inbounds':[socks.inbound('probe',10808)],
                       'outbounds':[{'tag':'direct','protocol':'freedom'}], 'routing':{'rules':[]}}

    def test_service_identity_groups_capabilities_and_private_file_ownership(self):
        before = self.box.paths.config.read_bytes()
        with mock.patch.object(fs.os, 'chown', wraps=fs.os.chown) as owned:
            with isolated_probe(self.config, {'probe'}) as log:
                root = log.parent
                command, kwargs = self.box.processes.requests[-1]
                self.assertIn('--reuid=32145', command)
                self.assertIn('--regid=32146', command)
                self.assertIn('--groups=32146,32147,32148', command)
                self.assertIn('--inh-caps=-all,+net_bind_service', command)
                self.assertIn('--ambient-caps=-all,+net_bind_service', command)
                self.assertIn('--bounding-set=-all,+net_admin,+net_bind_service', command)
                self.assertIn('--no-new-privs', command)
                self.assertEqual(command[command.index('--')+1:],
                                 (str(self.box.paths.xray_bin),'run','-config',str(root/'config.json')))
                self.assertTrue(kwargs['start_new_session'])
                for path, gid, mode in (
                    (root, 32146, 0o710),
                    (root / 'config.json', 32146, 0o640),
                    (root / 'access.log', 32146, 0o620),
                    (root / 'access.log.error', 32146, 0o620),
                    (root / 'process.log', os.getegid(), 0o600),
                ):
                    self.assertEqual(path.stat().st_mode & 0o777, mode)
                    self.assertIn(mock.call(path, 0, gid), owned.call_args_list)
                self.assertEqual(os.fstat(kwargs['stdout'].fileno()).st_ino, (root / 'process.log').stat().st_ino)
                self.assertEqual(owned.call_args_list[-1], mock.call(root, 0, 32146))
            self.assertFalse(root.exists())
        self.assertEqual(self.box.paths.config.read_bytes(), before)
        self.box.assert_restarted(0)

    def test_unavailable_or_incomplete_context_never_falls_back_to_root(self):
        for case in ('missing-user','missing-unit','malformed-caps','missing-setpriv'):
            with self.subTest(case=case):
                script_probe(self.box)
                properties = self.properties
                if case == 'missing-user':
                    properties = properties.replace('User=probe-user\n','')
                if case == 'missing-unit':
                    properties = properties.replace('LoadState=loaded','LoadState=not-found')
                if case == 'malformed-caps':
                    properties = properties.replace('AmbientCapabilities=cap_net_bind_service','AmbientCapabilities=unrecognised')
                self.box.processes.script({self.query:self.box.processes.ok(properties)})
                if case == 'missing-setpriv':
                    self.box.processes.executables.pop('setpriv')
                with self.assertRaises(ApplyConfigError) as caught:
                    with isolated_probe(self.config, {'probe'}):
                        self.fail('unsafe launch yielded')
                self.assertEqual(caught.exception.stage,'start')
                self.assertTrue(caught.exception.detail)
                self.assertEqual(self.box.processes.children,[])
        self.box.assert_restarted(0)
