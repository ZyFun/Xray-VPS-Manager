"""158-R06: inode LISTEN должен принадлежать FD ожидаемого PID, а не чужому процессу."""
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from tests.support.sandbox import Sandbox
from xray_vps_manager.core import paths, process


class ListenerOwnershipTests(unittest.TestCase):
    def setUp(self):
        self.box = self.enterContext(Sandbox())
        self.proc = self.box.paths.proc_root
        self.pid = 41
        self.folder = self.proc / str(self.pid)
        (self.folder / 'net').mkdir(parents=True)
        (self.folder / 'fd').mkdir()
        (self.folder / 'fd/3').symlink_to('socket:[12345]')
        self.address = '0100007F' if sys.byteorder == 'little' else '7F000001'

    @staticmethod
    def row(address, port, inode, state='0A'):
        return f' 0: {address}:{port:04X} 00000000:0000 {state} 00000000:00000000 00:00000000 00000000 1000 0 {inode}\n'

    def records(self, *rows, family='tcp'):
        (self.folder / 'net' / family).write_text('sl local_address rem_address st tx_queue rx_queue uid timeout inode\n' + ''.join(rows))

    def owned(self, host='127.0.0.1'):
        return process.tcp_listener_owned_by(self.pid, host, 10808, proc_root=self.proc)

    def test_matching_listen_inode_is_owned_by_child(self):
        self.records(self.row(self.address,10808,12345))
        self.assertTrue(self.owned())

    def test_foreign_inode_wrong_port_wrong_address_and_non_listener_are_rejected(self):
        for row in (self.row(self.address,10808,99999), self.row(self.address,10809,12345),
                    self.row('0200007F',10808,12345), self.row(self.address,10808,12345,state='01')):
            with self.subTest(row=row):
                self.records(row)
                self.assertFalse(self.owned())

    def test_own_listener_alongside_foreign_wildcard_is_not_sufficient(self):
        self.records(self.row(self.address,10808,12345), self.row('00000000',10808,99999))
        self.assertFalse(self.owned())

    def test_missing_process_data_does_not_confirm_ownership(self):
        self.assertFalse(self.owned())
        self.records(self.row(self.address,10808,12345))
        (self.folder / 'fd/3').unlink()
        self.assertFalse(self.owned())
        self.assertFalse(process.tcp_listener_owned_by(0,'127.0.0.1',10808,proc_root=self.proc))

    def test_ipv6_listener_inode_uses_native_kernel_word_order(self):
        address = '00000000000000000000000001000000' if sys.byteorder == 'little' else '00000000000000000000000000000001'
        self.records(self.row(address,10808,12345),family='tcp6')
        self.assertTrue(self.owned('::1'))


class CanonicalProcPathTests(unittest.TestCase):
    def test_default_reader_uses_relocated_proc_root(self):
        """Реальный файловый reader читает только временную proc-фикстуру через Paths."""
        with TemporaryDirectory() as directory, paths.use(paths.Paths.under(Path(directory))):
            root = paths.paths().proc_root
            self.assertEqual(root, Path(directory) / 'proc')
            folder = root / '41'
            (folder / 'net').mkdir(parents=True)
            (folder / 'fd').mkdir()
            (folder / 'fd/3').symlink_to('socket:[12345]')
            address = '0100007F' if sys.byteorder == 'little' else '7F000001'
            (folder / 'net/tcp').write_text('header\n' + ListenerOwnershipTests.row(address, 10808, 12345))
            self.assertTrue(process.tcp_listener_owned_by(41, '127.0.0.1', 10808))
