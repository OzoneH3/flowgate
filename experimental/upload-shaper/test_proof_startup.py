import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, Mock

from test_controller import m1


class ProofStartupTests(unittest.TestCase):
    def setUp(self):
        self.c = object.__new__(m1.Controller)
        self.c.base = Path('/bundled/shaping')

    def test_explicit_only(self):
        worker = self.c.start_proof_worker()
        self.assertEqual(worker.command, ['/bundled/shaping/probe', 'serve-proof'])
        self.assertIsNone(worker.process)

    def test_no_proof_data_before_readiness(self):
        with patch.object(m1, 'KernelWorker') as factory:
            candidate = factory.return_value
            candidate.call.return_value = 'ready\n'
            self.assertIs(self.c.start_proof_worker(True), candidate)
            candidate.call.assert_called_once_with('start', 1)
            self.assertEqual(candidate.timeout, 3)

    def test_malformed_handshake_selects_new_ordinary_worker(self):
        first, second = Mock(), Mock()
        first.call.return_value = 'ready'
        with patch.object(m1, 'KernelWorker', side_effect=[first, second]):
            self.assertIs(self.c.start_proof_worker(True), second)
        first.close.assert_called_once()
        self.assertEqual(self.c.proof_source, 'proc_after_startup_failure')

    def test_sleeping_loader_cannot_consume_proof_deadline(self):
        with tempfile.TemporaryDirectory() as d:
            self.c.base = Path(d)
            script = self.c.base / 'probe'
            script.write_text('#!/bin/sh\nread op arg\nsleep 30 &\nwait\n')
            script.chmod(0o700)
            worker = self.c.start_proof_worker(True)
            self.assertEqual(self.c.proof_source, 'proc_after_timeout')
            self.assertEqual(worker.command, [str(script), 'serve-proof'])
            self.assertIsNone(worker.process)
