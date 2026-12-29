"""The drill can pass its accounting check even when transport loses records."""
import importlib.util
from pathlib import Path
import unittest

SPEC = importlib.util.spec_from_file_location(
    "check_windows_recovery", Path(__file__).with_name("check_windows_recovery.py"))
check = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(check)


class RecoveryTest(unittest.TestCase):
    def setUp(self):
        rows = [f"15,01/15/25,12:30:00,NACK,192.0.2.77,node{i},020000000043\r\n".encode()
                for i in range(5)]
        self.records = check.manifest(rows)
        self.history = [(key, user, "192.0.2.77", "dhcp", 15, "denied")
                        for key, user in self.records.items()]
        self.log = "\n".join(
            f"Counts {{ received: 5, pending: {p}, sent: {s}, dropped: 2, "
            f"retries: {r}, peak_pending: 3 }}"
            for p, s, r in [(3, 0, 0), (1, 2, 1), (0, 3, 2)])
        self.assertEqual(int(self.history[1][0]) - int(self.history[0][0]), len(rows[0]))
        self.assertGreater(int(self.history[0][0]), 2 ** 53)

    def test_loss_and_repeat_do_not_cancel_out(self):
        first, missing, last = self.history[:3]
        result = check.reconcile(self.records, self.log, [first, first, last], 3, legacy=True)
        self.assertEqual(result["engine_rows"], result["sent"])
        self.assertEqual(result["missing_ids"], [missing[0]])
        self.assertEqual(result["missing_lines"], [2])
        self.assertEqual(result["duplicate_copies"], {first[0]: 1})

    def test_requires_full_buffer_interruption_and_balance(self):
        for log in (self.log.split("\n", 1)[1], self.log.replace("retries: 1", "retries: 0"),
                    self.log.replace("sent: 2", "sent: 1"), self.log.rsplit("\n", 1)[0]):
            with self.subTest(log=log), self.assertRaises(ValueError):
                check.reconcile(self.records, log, self.history[:3], 3, legacy=True)

    def test_rejects_foreign_or_unfinished_replay(self):
        for rows in (self.history, self.history[:2], [self.history[0], self.history[2][:-1] + ("success",)]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                check.reconcile(self.records, self.log, rows, 3, legacy=True)

    def test_legacy_prefix(self):
        result = check.reconcile(self.records, self.log, self.history[:3], 3, legacy=True)
        self.assertEqual((result["missing_ids"], result["duplicate_copies"]), ([], {}))


    def test_replay_reads_paused_tail_and_requires_commit_tokens(self):
        log = "\n".join(
            f"Counts {{ received: {p+s}, pending: {p}, sent: {s}, dropped: 0, "
            f"retries: {r}, peak_pending: 3 }}"
            for p, s, r in [(3, 0, 0), (3, 1, 1), (0, 5, 2)])
        history = [row + (f"{i:032x}",) for i, row in enumerate(self.history)]
        result = check.reconcile(self.records, log, history, 3)
        self.assertEqual((result["engine_unique"], result["sent"], result["dropped"]), (5, 5, 0))
        for bad in [None, "bad", history[0][-1]]:
            with self.assertRaises(ValueError):
                check.reconcile(self.records, log, history[:-1] + [history[-1][:-1] + (bad,)], 3)
        with self.assertRaises(ValueError):
            check.reconcile(self.records, self.log, history, 3)


if __name__ == "__main__":
    unittest.main()
