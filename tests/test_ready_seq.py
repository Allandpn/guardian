import tempfile
import unittest
from pathlib import Path

from guardian.gateway import db as gdb


class ReadySeqMonotonicTest(unittest.TestCase):
    def _store(self) -> gdb.Store:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return gdb.Store(str(Path(tmp.name) / "g.db"))

    def test_ready_seq_never_resets_after_purge_empties_commands(self):
        s = self._store()
        for ctr in (1, 2, 3):
            self.assertIsNotNone(s.enqueue("dev1", "g_1", ctr, {"ctr": ctr}, ready=True))
        rows = s.ready_after("dev1", 0)
        self.assertEqual([r["ready_seq"] for r in rows], [1, 2, 3])
        cursor = rows[-1]["ready_seq"]

        # Simula 14 dias sem comandos: purge apaga todas as linhas de commands.
        s.x("UPDATE commands SET created = 0")
        s.purge()
        self.assertEqual(s.one("SELECT COUNT(*) c FROM commands")["c"], 0)

        # Novo comando precisa ter ready_seq > cursor, senão o aparelho o ignora para sempre.
        self.assertIsNotNone(s.enqueue("dev1", "g_1", 4, {"ctr": 4}, ready=True))
        after_rows = s.ready_after("dev1", cursor)
        self.assertEqual(len(after_rows), 1)
        self.assertGreater(after_rows[0]["ready_seq"], cursor)

    def test_recovers_from_legacy_empty_commands_via_sqlite_sequence(self):
        s = self._store()
        for ctr in range(1, 6):
            s.enqueue("dev1", "g_1", ctr, {"ctr": ctr}, ready=True)
        # Simula banco antigo: purge já apagou commands antes de meta['ready_seq'] existir.
        s.x("DELETE FROM commands")
        s.x("DELETE FROM meta WHERE k='ready_seq'")

        s.enqueue("dev1", "g_1", 6, {"ctr": 6}, ready=True)
        rows = s.ready_after("dev1", 5)
        self.assertEqual(len(rows), 1)
        self.assertGreater(rows[0]["ready_seq"], 5)

    def test_make_ready_stays_monotonic_after_purge(self):
        s = self._store()
        s.enqueue("dev1", "g_1", 1, {"ctr": 1}, ready=True)
        s.enqueue("dev1", "g_1", 2, {"ctr": 2}, ready=True)
        cursor = s.ready_after("dev1", 0)[-1]["ready_seq"]

        s.x("UPDATE commands SET created = 0")
        s.purge()
        cid = s.enqueue("dev1", "g_1", 3, {"ctr": 3}, ready=False)
        self.assertIsNotNone(cid)
        s.make_ready(cid, {"ctr": 3, "cosigned": True})

        rows = s.ready_after("dev1", cursor)
        self.assertEqual(len(rows), 1)
        self.assertGreater(rows[0]["ready_seq"], cursor)


if __name__ == "__main__":
    unittest.main()
