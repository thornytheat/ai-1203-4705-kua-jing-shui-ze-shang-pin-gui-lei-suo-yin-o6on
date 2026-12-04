"""M7 回执编号复核旧申报：完整性核对、版本化复现与追溯作废后的申报依据裁决。"""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from customs_hs_bulletin.bulletin_pipeline import CustomsBulletinPipeline
from customs_hs_bulletin.chapter_bm25_engine.service import ChapterBm25Engine
from customs_hs_bulletin.cli_runner import main as cli_main
from customs_hs_bulletin.customs_replay_audit.service import (
    CustomsReplayAuditService,
    ReceiptIntegrityError,
)
from customs_hs_bulletin.hs_revision_vault.service import HsRevisionVaultService
from customs_hs_bulletin.shadow_index_pub.service import ShadowIndexPublisher
from customs_hs_bulletin.tariff_db import TariffSqliteGateway
from customs_hs_bulletin.tariff_entry_ingest.service import TariffEntryIngestService


class TestReceiptRecheck(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "recheck.sqlite3"
        self.snap_dir = Path(self._tmp.name) / "snapshots"
        self.gateway = TariffSqliteGateway(self.db_path)
        self.ingest = TariffEntryIngestService()
        self.vault = HsRevisionVaultService(self.gateway)
        self.publisher = ShadowIndexPublisher(self.gateway, self.vault)
        self.engine = ChapterBm25Engine(self.publisher)
        self.audit = CustomsReplayAuditService(
            self.gateway, self.snap_dir, engine=self.engine, vault=self.vault, publisher=self.publisher
        )
        self.cfg = {"k1": 1.35, "b": 0.72, "title_boost": 2.0, "fusion_method": "zscore_calibrated", "top_k": 5}

        rows = [
            {
                "ruling_id": "RUL-A",
                "hs_code": "03021400",
                "chapter": "03",
                "goods_name": "冰鲜大西洋鲑鱼",
                "spec_notes": "三文鱼 整条冷链 原 7% 税率",
                "mfn_rate": 7.0,
                "effective_from": "2026-01-01",
                "effective_to": "2026-12-31",
            },
            {
                "ruling_id": "RUL-B",
                "hs_code": "85076000",
                "chapter": "85",
                "goods_name": "锂离子蓄电池组",
                "spec_notes": "储能模组 磷酸铁锂 原 10% 税率",
                "mfn_rate": 10.0,
                "effective_from": "2026-01-01",
                "effective_to": "2026-12-31",
            },
        ]
        rep = self.ingest.ingest_rows(rows)
        self.vault.commit_revision_batch("B-BASE", "base", rep.accepted)
        self.gen1 = self.publisher.publish_generation("2026-06-30", self.cfg, role="active", note="gen1")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _record(self, query: str):
        resp = self.engine.classify(query, self.cfg, role="active")
        return resp, self.audit.record_classification_receipt(resp, revocation_version=0)

    # ------------------------------------------------------------------
    # 完整性：税号 / 最惠国税率 / 落盘摘要
    # ------------------------------------------------------------------
    def test_recheck_reproduces_history_after_same_id_rate_and_name_revision(self) -> None:
        """同号税率与品名修订后，旧世代仍原样复现，旧回执可复核。"""
        resp, receipt = self._record("冰鲜大西洋鲑鱼三文鱼")

        revised = self.ingest.ingest_rows(
            [
                {
                    "ruling_id": "RUL-A",
                    "hs_code": "03021400",
                    "chapter": "03",
                    "goods_name": "冰鲜去鳃大西洋鲑鱼整条修订版",
                    "spec_notes": "三文鱼 修订后 9.5% 税率",
                    "mfn_rate": 9.5,
                    "effective_from": "2026-01-01",
                    "effective_to": "2026-12-31",
                }
            ]
        )
        self.vault.commit_revision_batch("B-REV", "rev", revised.accepted, supersede_previous=False)
        self.publisher.publish_generation("2026-06-30", self.cfg, role="active", note="gen2 revised")

        # 旧版修订历史保留，当前库内已变为新版本
        revisions = self.vault.list_ruling_revisions("RUL-A")
        self.assertEqual([r.revision_version for r in revisions], [0, 1])
        self.assertEqual(revisions[0].mfn_rate, 7.0)
        self.assertEqual(revisions[1].mfn_rate, 9.5)
        self.assertEqual(self.vault.latest_revision_version("RUL-A"), 1)

        report = self.audit.recheck_receipt(receipt.receipt_id, self.cfg)
        self.assertTrue(report.integrity.tampered is False)
        self.assertTrue(report.replay.consistent)
        self.assertTrue(report.replay.rate_matched)
        self.assertEqual(report.replay.replayed_mfn_rate, 7.0)  # 旧税率，未被同号修订串版
        self.assertEqual(report.replay.replayed_hs_code, "03021400")
        self.assertTrue(report.reproducible)

        # 线上新世代确实已切换到修订版税率，说明复现用的是固化旧快照而非当前版本
        fresh = self.engine.classify("冰鲜大西洋鲑鱼三文鱼", self.cfg, role="active")
        self.assertEqual(fresh.candidates[0].mfn_rate, 9.5)

    def test_recheck_detects_snapshot_tampering(self) -> None:
        """落盘快照税号被篡改时，摘要不一致必须报错。"""
        _, receipt = self._record("冰鲜大西洋鲑鱼")
        snap = Path(receipt.snapshot_path)
        data = json.loads(snap.read_text(encoding="utf-8"))
        data["top_hs_code"] = "03021900"
        snap.write_text(json.dumps(data, ensure_ascii=False, sort_keys=True), encoding="utf-8")

        with self.assertRaises(ReceiptIntegrityError):
            self.audit.recheck_receipt(receipt.receipt_id, self.cfg)

    def test_recheck_detects_snapshot_rate_tampering_with_recomputed_digest(self) -> None:
        """即便篡改者重算 payload_sha256，登记落盘摘要仍能捕捉税率篡改。"""
        _, receipt = self._record("冰鲜大西洋鲑鱼")
        snap = Path(receipt.snapshot_path)
        data = json.loads(snap.read_text(encoding="utf-8"))
        data["top_mfn_rate"] = 3.5
        data["classification"]["candidates"][0]["mfn_rate"] = 3.5
        body = {k: v for k, v in data.items() if k != "payload_sha256"}
        import hashlib

        data["payload_sha256"] = hashlib.sha256(
            json.dumps(body, ensure_ascii=False, sort_keys=True).encode("utf-8")
        ).hexdigest()
        snap.write_text(json.dumps(data, ensure_ascii=False, sort_keys=True), encoding="utf-8")

        with self.assertRaises(ReceiptIntegrityError):
            self.audit.recheck_receipt(receipt.receipt_id, self.cfg)

    def test_recheck_detects_database_payload_tampering(self) -> None:
        """SQLite 回执 payload 被改动且自校验摘要不符时报错。"""
        _, receipt = self._record("冰鲜大西洋鲑鱼")
        row = self.gateway.fetch_one(
            "SELECT payload_json FROM audit_receipts WHERE receipt_id = ?", (receipt.receipt_id,)
        )
        payload = json.loads(row["payload_json"])  # type: ignore[index]
        payload["top_hs_code"] = "85076000"
        with self.gateway.transaction() as conn:
            conn.execute(
                "UPDATE audit_receipts SET payload_json = ? WHERE receipt_id = ?",
                (json.dumps(payload, ensure_ascii=False), receipt.receipt_id),
            )
        with self.assertRaises(ReceiptIntegrityError):
            self.audit.recheck_receipt(receipt.receipt_id, self.cfg)

    def test_missing_receipt_raises(self) -> None:
        with self.assertRaises(ValueError):
            self.audit.recheck_receipt("AUD-NOT-EXIST", self.cfg)

    # ------------------------------------------------------------------
    # 追溯作废后的申报依据裁决
    # ------------------------------------------------------------------
    def test_revoked_ruling_without_replacement_loses_declaration_basis(self) -> None:
        _, receipt = self._record("冰鲜大西洋鲑鱼")
        self.vault.update_ruling_statuses(["RUL-A"], "revoked")

        report = self.audit.recheck_receipt(receipt.receipt_id, self.cfg)
        basis = report.declaration_basis
        self.assertTrue(basis.original_ruling_revoked)
        self.assertFalse(basis.usable)
        self.assertEqual(basis.basis_status, "NO_VALID_BASIS")
        self.assertIsNone(basis.replacement_ruling_id)
        # 归类结果本身仍可复现，只是不再具备申报依据效力
        self.assertTrue(report.reproducible)

    def test_revoked_ruling_with_equivalent_active_ruling_remains_usable(self) -> None:
        _, receipt = self._record("冰鲜大西洋鲑鱼")
        self.vault.update_ruling_statuses(["RUL-A"], "revoked")

        replacement = self.ingest.ingest_rows(
            [
                {
                    "ruling_id": "RUL-A-REPL",
                    "hs_code": "03021400",
                    "chapter": "03",
                    "goods_name": "冰鲜大西洋鲑鱼替代裁定",
                    "spec_notes": "同税号同税率 7% 承接原裁定",
                    "mfn_rate": 7.0,
                    "effective_from": "2026-01-01",
                    "effective_to": "2026-12-31",
                }
            ]
        )
        self.vault.commit_revision_batch("B-REPL", "repl", replacement.accepted, supersede_previous=False)

        report = self.audit.recheck_receipt(receipt.receipt_id, self.cfg)
        basis = report.declaration_basis
        self.assertTrue(basis.original_ruling_revoked)
        self.assertTrue(basis.usable)
        self.assertEqual(basis.basis_status, "FALLBACK_SAME_HS_RATE")
        self.assertEqual(basis.replacement_ruling_id, "RUL-A-REPL")
        self.assertIn("同税号", basis.reason)

    def test_recheck_and_online_classify_do_not_cross_versions_under_switch(self) -> None:
        """复核与线上检索并发遇到换版时，各自归类依据不串版。"""
        import threading

        _, receipt = self._record("冰鲜大西洋鲑鱼")
        revised = self.ingest.ingest_rows(
            [
                {
                    "ruling_id": "RUL-A",
                    "hs_code": "03021400",
                    "chapter": "03",
                    "goods_name": "冰鲜大西洋鲑鱼修订版",
                    "spec_notes": "修订后 9.5% 税率",
                    "mfn_rate": 9.5,
                    "effective_from": "2026-01-01",
                    "effective_to": "2026-12-31",
                },
                {
                    "ruling_id": "RUL-C",
                    "hs_code": "03021900",
                    "chapter": "03",
                    "goods_name": "冰鲜大西洋鲑鱼鱼块",
                    "spec_notes": "新增子目 12% 税率",
                    "mfn_rate": 12.0,
                    "effective_from": "2026-01-01",
                    "effective_to": "2026-12-31",
                },
            ]
        )
        self.vault.commit_revision_batch("B-REV2", "rev2", revised.accepted, supersede_previous=False)

        results: dict[str, list] = {"recheck": [], "online": []}
        barrier = threading.Barrier(2)

        def run_recheck() -> None:
            barrier.wait()
            for _ in range(5):
                rep = self.audit.recheck_receipt(receipt.receipt_id, self.cfg)
                results["recheck"].append(
                    (rep.replay.generation_matched, rep.replay.replayed_mfn_rate)
                )

        def run_online() -> None:
            barrier.wait()
            for i in range(5):
                # 并发期间线上多次换版
                self.publisher.publish_generation("2026-06-30", self.cfg, role="active", note=f"switch-{i}")
                resp = self.engine.classify("冰鲜大西洋鲑鱼", self.cfg, role="active")
                results["online"].append((resp.generation_id, resp.candidates[0].mfn_rate))

        threads = [threading.Thread(target=run_recheck), threading.Thread(target=run_online)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()

        for _, rate in results["recheck"]:
            self.assertEqual(rate, 7.0)
        self.assertTrue(all(gen_ok for gen_ok, _ in results["recheck"]))
        # 线上换版后只会看到修订版税率，绝不会倒灌固定历史版本；复核始终固定 7.0
        for _, rate in results["online"]:
            self.assertIn(rate, {9.5, 12.0})
        self.assertNotIn(7.0, {rate for _, rate in results["online"]})

    def test_active_ruling_keeps_original_basis(self) -> None:
        _, receipt = self._record("冰鲜大西洋鲑鱼")
        report = self.audit.recheck_receipt(receipt.receipt_id, self.cfg)
        basis = report.declaration_basis
        self.assertTrue(basis.usable)
        self.assertEqual(basis.basis_status, "ORIGINAL_RULING_ACTIVE")
        self.assertFalse(basis.original_ruling_revoked)

    def test_superseded_ruling_without_equivalent_loses_basis(self) -> None:
        """原裁定被新修订取代且无同税号同税率接续时，旧回执不再具备申报依据。"""
        _, receipt = self._record("冰鲜大西洋鲑鱼")
        newer = self.ingest.ingest_rows(
            [
                {
                    "ruling_id": "RUL-A-NEW",
                    "hs_code": "03021400",
                    "chapter": "03",
                    "goods_name": "冰鲜大西洋鲑鱼暂定税率",
                    "spec_notes": "取代原裁定，税率 5%",
                    "mfn_rate": 5.0,
                    "effective_from": "2026-04-01",
                    "effective_to": "2026-12-31",
                }
            ]
        )
        self.vault.commit_revision_batch("B-NEW", "new", newer.accepted, supersede_previous=True)
        self.assertEqual(self.vault.list_rulings(status="superseded")[0].ruling_id, "RUL-A")

        report = self.audit.recheck_receipt(receipt.receipt_id, self.cfg)
        basis = report.declaration_basis
        self.assertFalse(basis.usable)
        self.assertEqual(basis.basis_status, "SUPERSEDED_NO_EQUIVALENT")
        self.assertFalse(basis.original_ruling_revoked)


class TestReceiptRecheckEntrypoints(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.db_path = self.tmp_dir / "e2e.sqlite3"
        self.snap_dir = self.tmp_dir / "snapshots"
        self.root = Path(__file__).resolve().parent.parent

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_cli_recheck_reports_consistent_receipt(self) -> None:
        pipe = CustomsBulletinPipeline(
            db_path=self.db_path,
            snapshot_dir=self.snap_dir,
            policy_path=self.root / "configs/tariff_policy.json",
            weights_path=self.root / "configs/bm25_weights.json",
        )
        pipe.ingest_jsonl_file("B-Q1", self.root / "sample_data/hs_bulletin_2026q1.jsonl")
        pipe.publish_index(as_of_date="2026-06-30", role="active")
        receipt = pipe.classify_and_audit("冰鲜大西洋鲑鱼三文鱼")["audit_receipt"]

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(
                [
                    "--db", str(self.db_path),
                    "--snapshots", str(self.snap_dir),
                    "--policy", str(self.root / "configs/tariff_policy.json"),
                    "--weights", str(self.root / "configs/bm25_weights.json"),
                    "recheck",
                    "--receipt-id", receipt["receipt_id"],
                ]
            )
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertTrue(out["reproducible"])
        self.assertTrue(out["declaration_basis"]["usable"])
        self.assertEqual(out["replay"]["expected_mfn_rate"], 7.0)


if __name__ == "__main__":
    unittest.main()
