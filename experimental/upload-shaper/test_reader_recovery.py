import signal
import unittest
from unittest.mock import Mock, patch
from pathlib import Path

from test_controller import m1


class ReaderRecovery(unittest.TestCase):
    def setUp(self):
        self.c = object.__new__(m1.Controller)
        self.c.base = Path('/bundled')
        self.c.recover_readers = True
        self.c.proof_source = 'iterator_with_proc_fallback'
        self.c.proof_worker = self.proof = Mock()
        self.c.socket_worker = self.sock = Mock()
        for w in self.proof, self.sock:
            w.process.poll.return_value = -signal.SIGKILL

    def test_idle_socket_and_shared_restart_budget(self):
        self.c.check_reader('socket_worker')
        self.sock.close.assert_called_once_with()
        self.assertIsNone(self.c.socket_worker.process)
        self.assertEqual(self.c.reader_restarts, 1)
        with self.assertRaisesRegex(RuntimeError, 'restart limit'):
            self.c.check_reader('proof_worker')
        self.proof.close.assert_not_called()

    def test_does_not_restart_map_writer_or_failed_proof(self):
        with self.assertRaisesRegex(RuntimeError, 'invalid reader'):
            self.c.check_reader('kernel_worker')
        for result in (None, 0, 1, -signal.SIGTERM):
            self.proof.process.poll.return_value = result
            self.c.check_reader('proof_worker')
        self.c.recover_readers = False
        self.proof.process.poll.return_value = -signal.SIGKILL
        self.c.check_reader('proof_worker')
        self.proof.close.assert_not_called()

    def test_proof_handshake_repeated_before_any_request(self):
        with patch.object(m1, 'KernelWorker') as create:
            create.return_value.call.return_value = 'ready\n'
            self.c.check_reader('proof_worker')
            create.return_value.call.assert_called_once_with('start', 1)
            self.proof.close.assert_called_once()
            self.assertEqual(self.c.last_reader, 'proof_worker')
            self.assertIsNone(self.c.proof_tables)

    def test_cannot_downgrade_on_restart(self):
        with patch.object(m1, 'KernelWorker') as create:
            create.return_value.call.return_value = 'bad\n'
            with self.assertRaisesRegex(RuntimeError, 'readiness failed'):
                self.c.check_reader('proof_worker')
            create.return_value.call.assert_called_once_with('start', 1)

    def test_opened_object_must_match(self):
        w = m1.KernelWorker(['/usr/bin/true'])
        # In a disposable user namespace system files can be mapped to
        # the overflow UID. Exercise the real metadata check separately.
        st = m1.os.stat('/usr/bin/true')
        if st.st_uid:
            with self.assertRaisesRegex(RuntimeError, 'invalid shaping reader'):
                m1.reader_identity(st)
        def identity(st):
            return st.st_dev, st.st_ino, st.st_ctime_ns, st.st_size
        w.reader_pin = identity(st)
        if st.st_uid:
            stub = patch.object(m1, 'reader_identity', identity)
            stub.start()
            self.addCleanup(stub.stop)
        else:
            self.assertEqual(w.reader_pin, m1.reader_identity(st))
        p = w.spawn()
        self.assertEqual(p.wait(timeout=2), 0)
        p.stdin.close()
        p.stdout.close()
        w.reader_pin = (*w.reader_pin[:-1], 0)
        with self.assertRaisesRegex(RuntimeError, 'reader changed'):
            w.spawn()

    def test_dead_pipe_cleanup_does_not_replay(self):
        w = m1.KernelWorker(['unused'])
        p = w.process = Mock()
        p.stdin.close.side_effect = BrokenPipeError()
        w.close()
        self.assertIsNone(w.process)
        p.wait.assert_called_once()
        p.stdout.close.assert_called_once()
