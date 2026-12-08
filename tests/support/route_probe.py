"""Фоновый Xray пробы в Sandbox без настоящих процессов и сети."""
import json
from pathlib import Path

from tests.support.sandbox import FakeBackground
from xray_vps_manager.core import systemd


def script_xray_state(box, **overrides):
    state = {'LoadState': 'loaded', 'ActiveState': 'inactive', 'SubState': 'dead',
             'MainPID': '0', 'ControlPID': '0', 'Job': ''}
    state.update(overrides)
    box.processes.script({
        ('systemctl', 'show', '--property=' + systemd.XRAY_STOPPED_PROPERTIES, '--all', 'xray'):
            box.processes.ok(''.join(f'{key}={value}\n' for key, value in state.items())),
    })


def script_probe(box, handler=None, *, claim_listeners=True):
    script_xray_state(box)
    box.processes.probes = []
    box.processes.probe_paths = []
    box.processes.listeners = {}
    wrapper = str(box.paths.xray_bin.with_name('setpriv'))
    box.processes.executables['setpriv'] = wrapper
    box.processes.script({
        ('systemctl', 'show', '--property=' + systemd.XRAY_IDENTITY_PROPERTIES, '--all', 'xray'):
            box.processes.ok('LoadState=loaded\nUser=0\nGroup=0\nSupplementaryGroups=\n'
                             'CapabilityBoundingSet=cap_net_bind_service\n'
                             'AmbientCapabilities=cap_net_bind_service\nNoNewPrivileges=yes\n'),
    })

    def start(argv, **kwargs):
        argv = argv[argv.index('--') + 1:] if '--' in argv else argv
        assert argv[1:3] == ['run', '-config'], argv
        path = Path(argv[3])
        config = json.loads(path.read_text())
        box.processes.probes.append(config)
        box.processes.probe_paths.append(path)
        child = FakeBackground() if handler is None else handler(argv, **kwargs)
        if claim_listeners:
            for inbound in config['inbounds']:
                box.processes.listeners[(inbound['listen'], inbound['port'])] = child.pid
        return child

    box.processes.script_background(wrapper, start)


def access_log(box):
    return Path(box.processes.probes[-1]['log']['access'])
