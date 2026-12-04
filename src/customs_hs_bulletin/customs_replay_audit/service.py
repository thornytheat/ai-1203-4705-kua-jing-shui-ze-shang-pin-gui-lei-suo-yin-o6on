"""M7 税则归类审计回执服务：SQLite WAL 持久化与原子临时文件 JSON 导出。"""

from __future__ import annotations

import hashlib
import json
import uuid
from pathlib import Path
from typing import Any, Sequence

from customs_hs_bulletin.chapter_bm25_engine.contracts import ClassificationResponse
from customs_hs_bulletin.chapter_bm25_engine.service import ChapterBm25Engine
from customs_hs_bulletin.customs_replay_audit.contracts import (
    AuditReceipt,
    DeclarationBasis,
    IntegrityReport,
    ReceiptRecheckReport,
    ReplayVerification,
)
from customs_hs_bulletin.duty_conflict_check.contracts import ShadowComparisonReport
from customs_hs_bulletin.hs_revision_vault.service import HsRevisionVaultService, is_effective_on
from customs_hs_bulletin.shadow_index_pub.service import ShadowIndexPublisher
from customs_hs_bulletin.tariff_db import (
    TariffSqliteGateway,
    atomic_write_json,
    utc_now_iso,
)


class ReceiptIntegrityError(ValueError):
    """审计回执落盘内容与登记摘要不一致（疑似被篡改）。"""


def _sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _payload_digest(payload: dict[str, Any]) -> str:
    """按去除 payload_sha256 后的规范化内容重算回执自校验摘要。"""
    body = {key: value for key, value in payload.items() if key != "payload_sha256"}
    canonical = json.dumps(body, ensure_ascii=False, sort_keys=True).encode("utf-8")
    return _sha256_bytes(canonical)


class CustomsReplayAuditService:
    """记录绑定税则世代与撤单版本的归类审计回执，并支持原子 JSON 快照导出与重放验证。"""

    def __init__(
        self,
        gateway: TariffSqliteGateway,
        snapshot_dir: str | Path,
        engine: ChapterBm25Engine | None = None,
        vault: HsRevisionVaultService | None = None,
        publisher: ShadowIndexPublisher | None = None,
    ) -> None:
        self.gateway = gateway
        self.snapshot_dir = Path(snapshot_dir)
        self.snapshot_dir.mkdir(parents=True, exist_ok=True)
        self.engine = engine
        self.vault = vault
        self.publisher = publisher

    def _row_to_receipt(self, row: dict[str, Any]) -> AuditReceipt:
        return AuditReceipt(
            receipt_id=str(row["receipt_id"]),
            query_text=str(row["query_text"]),
            as_of_date=str(row["as_of_date"]),
            active_generation=int(row["active_generation"]),
            shadow_generation=int(row["shadow_generation"]) if row["shadow_generation"] is not None else None,
            revocation_version=int(row["revocation_version"]),
            config_fingerprint=str(row["config_fingerprint"]),
            top_hs_code=str(row["top_hs_code"]) if row["top_hs_code"] is not None else None,
            status_code=str(row["status_code"]),
            snapshot_path=str(row["snapshot_path"]),
            created_at=str(row["created_at"]),
            payload=json.loads(str(row["payload_json"])),
            top_mfn_rate=float(row["top_mfn_rate"]) if row.get("top_mfn_rate") is not None else None,
            snapshot_sha256=str(row.get("snapshot_sha256") or ""),
        )

    def record_classification_receipt(
        self,
        response: ClassificationResponse,
        revocation_version: int,
        shadow_report: ShadowComparisonReport | None = None,
        extra_metadata: dict[str, Any] | None = None,
    ) -> AuditReceipt:
        """持久化归类审计回执并原子写入带校验摘要的 JSON 快照文件。"""
        receipt_id = f"AUD-{uuid.uuid4().hex[:12].upper()}"
        created_at = utc_now_iso()
        top_hs = response.candidates[0].hs_code if response.candidates else None
        top_rate = response.candidates[0].mfn_rate if response.candidates else None
        shadow_gen = shadow_report.shadow_generation if shadow_report is not None else None

        payload: dict[str, Any] = {
            "receipt_id": receipt_id,
            "created_at": created_at,
            "active_generation": response.generation_id,
            "shadow_generation": shadow_gen,
            "revocation_version": revocation_version,
            "config_fingerprint": response.config_fingerprint,
            "top_hs_code": top_hs,
            "top_mfn_rate": top_rate,
            "classification": response.to_dict(),
        }
        if shadow_report is not None:
            payload["shadow_comparison"] = shadow_report.to_dict()
        if extra_metadata:
            payload["metadata"] = dict(extra_metadata)

        canonical_bytes = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
        payload["payload_sha256"] = hashlib.sha256(canonical_bytes).hexdigest()

        snapshot_file = self.snapshot_dir / f"{receipt_id}.json"
        atomic_write_json(snapshot_file, payload)
        snapshot_sha = _sha256_bytes(snapshot_file.read_bytes())

        with self.gateway.transaction() as conn:
            conn.execute(
                """
                INSERT INTO audit_receipts
                (receipt_id, query_text, as_of_date, active_generation, shadow_generation,
                 revocation_version, config_fingerprint, top_hs_code, top_mfn_rate, status_code,
                 payload_json, snapshot_path, snapshot_sha256, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    receipt_id,
                    response.query_text,
                    response.as_of_date,
                    response.generation_id,
                    shadow_gen,
                    revocation_version,
                    response.config_fingerprint,
                    top_hs,
                    top_rate,
                    response.status_code,
                    json.dumps(payload, ensure_ascii=False),
                    str(snapshot_file),
                    snapshot_sha,
                    created_at,
                ),
            )

        return AuditReceipt(
            receipt_id=receipt_id,
            query_text=response.query_text,
            as_of_date=response.as_of_date,
            active_generation=response.generation_id,
            shadow_generation=shadow_gen,
            revocation_version=revocation_version,
            config_fingerprint=response.config_fingerprint,
            top_hs_code=top_hs,
            status_code=response.status_code,
            snapshot_path=str(snapshot_file),
            created_at=created_at,
            payload=payload,
            top_mfn_rate=top_rate,
            snapshot_sha256=snapshot_sha,
        )

    def get_receipt(self, receipt_id: str) -> AuditReceipt | None:
        """按回执编号查询持久化审计记录。"""
        row = self.gateway.fetch_one(
            "SELECT * FROM audit_receipts WHERE receipt_id = ?",
            (receipt_id,),
        )
        return self._row_to_receipt(row) if row is not None else None

    def list_receipts(self, limit: int = 50) -> list[AuditReceipt]:
        """按创建时间倒序返回最近的审计回执列表。"""
        rows = self.gateway.fetch_all(
            "SELECT * FROM audit_receipts ORDER BY created_at DESC, receipt_id DESC LIMIT ?",
            (max(1, int(limit)),),
        )
        return [self._row_to_receipt(row) for row in rows]

    def export_state_snapshot(self, file_name: str, summary_payload: dict[str, Any]) -> Path:
        """原子导出全局索引与审计状态快照到指定 JSON 文件。"""
        target = self.snapshot_dir / file_name
        enriched = {
            "exported_at": utc_now_iso(),
            "receipt_count": len(self.list_receipts(limit=500)),
            **summary_payload,
        }
        return atomic_write_json(target, enriched)

    def verify_replay(
        self,
        receipt: AuditReceipt,
        replayed_response: ClassificationResponse,
    ) -> ReplayVerification:
        """核验按审计回执指定世代重放的结果与历史落盘回执是否一致。

        同时核对税号、最惠国税率、世代与配置指纹；世代已固化的文档快照会保证
        同号修订或线上换版不会改变历史重放结果。
        """
        replayed_hs = replayed_response.candidates[0].hs_code if replayed_response.candidates else None
        replayed_rate = replayed_response.candidates[0].mfn_rate if replayed_response.candidates else None
        expected_rate = receipt.top_mfn_rate
        if expected_rate is None:
            expected_rate = self._committed_top_rate(receipt.payload)
        gen_ok = replayed_response.generation_id == receipt.active_generation
        fp_ok = replayed_response.config_fingerprint == receipt.config_fingerprint
        hs_ok = replayed_hs == receipt.top_hs_code
        rate_ok = expected_rate == replayed_rate
        consistent = gen_ok and fp_ok and hs_ok and rate_ok
        if consistent:
            note = "重放世代、配置指纹、首选 HS 编码与最惠国税率均与落盘回执完全一致"
        else:
            note = (
                f"重放存在偏差(gen_ok={gen_ok}, fp_ok={fp_ok}, hs_ok={hs_ok}, rate_ok={rate_ok}, "
                f"expected_hs={receipt.top_hs_code}, got_hs={replayed_hs}, "
                f"expected_rate={expected_rate}, got_rate={replayed_rate})"
            )
        return ReplayVerification(
            receipt_id=receipt.receipt_id,
            expected_hs_code=receipt.top_hs_code,
            replayed_hs_code=replayed_hs,
            generation_matched=gen_ok,
            fingerprint_matched=fp_ok,
            consistent=consistent,
            note=note,
            expected_mfn_rate=expected_rate,
            replayed_mfn_rate=replayed_rate,
            rate_matched=rate_ok,
        )

    # ------------------------------------------------------------------
    # 回执完整性核对与按回执编号复核旧申报
    # ------------------------------------------------------------------

    @staticmethod
    def _committed_top_hs(payload: dict[str, Any]) -> str | None:
        value = payload.get("top_hs_code")
        if value is not None:
            return str(value)
        candidates = (payload.get("classification") or {}).get("candidates") or []
        return str(candidates[0]["hs_code"]) if candidates else None

    @staticmethod
    def _committed_top_rate(payload: dict[str, Any]) -> float | None:
        value = payload.get("top_mfn_rate")
        if value is not None:
            return float(value)
        candidates = (payload.get("classification") or {}).get("candidates") or []
        return float(candidates[0]["mfn_rate"]) if candidates else None

    @staticmethod
    def _committed_top_ruling(payload: dict[str, Any]) -> str | None:
        candidates = (payload.get("classification") or {}).get("candidates") or []
        return str(candidates[0]["ruling_id"]) if candidates else None

    def _snapshot_path_for(self, receipt: AuditReceipt) -> Path:
        recorded = Path(receipt.snapshot_path)
        if recorded.name == f"{receipt.receipt_id}.json" and recorded.parent == self.snapshot_dir:
            return recorded
        # 以回执编号推导标准落盘路径，防止登记路径被改写绕过校验
        return self.snapshot_dir / f"{receipt.receipt_id}.json"

    def verify_receipt_integrity(self, receipt: AuditReceipt) -> IntegrityReport:
        """核对回执的税号、最惠国税率与落盘摘要，疑似篡改即抛出 ReceiptIntegrityError。"""
        issues: list[str] = []
        db_payload = receipt.payload
        committed_hs = self._committed_top_hs(db_payload)
        committed_rate = self._committed_top_rate(db_payload)

        snapshot_file = self._snapshot_path_for(receipt)
        snapshot_present = snapshot_file.is_file()
        snapshot_sha256_ok = False
        payload_sha256_ok = False
        file_payload: dict[str, Any] = {}

        if not snapshot_present:
            issues.append(f"SNAPSHOT_MISSING:{snapshot_file}")
        else:
            raw = snapshot_file.read_bytes()
            registered = receipt.snapshot_sha256
            if registered:
                snapshot_sha256_ok = _sha256_bytes(raw) == registered
                if not snapshot_sha256_ok:
                    issues.append("SNAPSHOT_SHA256_MISMATCH")
            else:
                # 旧版回执尚未登记落盘摘要，仅能借助回执自校验摘要兜底
                snapshot_sha256_ok = True
                issues.append("SNAPSHOT_DIGEST_UNREGISTERED")
            try:
                loaded = json.loads(raw.decode("utf-8"))
                if isinstance(loaded, dict):
                    file_payload = loaded
                else:
                    issues.append("SNAPSHOT_NOT_OBJECT")
            except (ValueError, UnicodeDecodeError):
                issues.append("SNAPSHOT_UNPARSEABLE")

            file_digest = _payload_digest(file_payload)
            file_registered = str(file_payload.get("payload_sha256") or "")
            db_digest = _payload_digest(db_payload)
            db_registered = str(db_payload.get("payload_sha256") or "")
            payload_sha256_ok = (
                file_digest == file_registered
                and db_digest == db_registered
                and file_registered == db_registered
            )
            if not payload_sha256_ok:
                issues.append("PAYLOAD_SHA256_MISMATCH")

        file_hs = self._committed_top_hs(file_payload) if file_payload else None
        top_hs_code_ok = (
            file_hs == committed_hs
            and receipt.top_hs_code == committed_hs
        )
        if not top_hs_code_ok:
            issues.append("TOP_HS_CODE_MISMATCH")

        file_rate = self._committed_top_rate(file_payload) if file_payload else None
        top_mfn_rate_ok = (
            file_rate == committed_rate
            and (receipt.top_mfn_rate is None or float(receipt.top_mfn_rate) == committed_rate)
        )
        if not top_mfn_rate_ok:
            issues.append("TOP_MFN_RATE_MISMATCH")

        tampered = (
            not snapshot_present
            or not snapshot_sha256_ok
            or not payload_sha256_ok
            or not top_hs_code_ok
            or not top_mfn_rate_ok
        )
        report = IntegrityReport(
            receipt_id=receipt.receipt_id,
            snapshot_present=snapshot_present,
            snapshot_sha256_ok=snapshot_sha256_ok,
            payload_sha256_ok=payload_sha256_ok,
            top_hs_code_ok=top_hs_code_ok,
            top_mfn_rate_ok=top_mfn_rate_ok,
            tampered=tampered,
            issues=tuple(issues),
        )
        if tampered:
            raise ReceiptIntegrityError(
                f"RECEIPT_TAMPERED:{receipt.receipt_id}:{','.join(issues)}"
            )
        return report

    def _find_replacement_ruling(
        self,
        committed_hs: str | None,
        committed_rate: float | None,
        as_of_date: str,
        revoked_ruling_id: str | None,
        pinned_ids: Sequence[str] | None,
    ) -> str | None:
        """在原裁定被作废后寻找同税号同税率、且在申报日有效的替代有效裁定。"""
        if self.vault is None or committed_hs is None:
            return None
        candidates = [
            ruling
            for ruling in self.vault.list_rulings(status="active")
            if ruling.hs_code == committed_hs
            and ruling.ruling_id != revoked_ruling_id
            and ruling.mfn_rate == committed_rate
            and is_effective_on(
                ruling.effective_from, ruling.effective_to, as_of_date, ruling.interval_mode
            )
        ]
        if pinned_ids:
            pinned_set = set(pinned_ids)
            preferred = [r for r in candidates if r.ruling_id in pinned_set]
            if preferred:
                candidates = preferred
        if not candidates:
            return None
        # 优先复用原回执世代范围内、优先级更高的裁定
        candidates.sort(key=lambda r: (-r.priority, r.ruling_id))
        return candidates[0].ruling_id

    def adjudicate_declaration_basis(
        self,
        receipt: AuditReceipt,
        pinned_ruling_ids: Sequence[str] | None = None,
    ) -> DeclarationBasis:
        """判断原裁定被追溯作废后，该回执是否仍能作为申报依据并说明理由。"""
        committed_hs = self._committed_top_hs(receipt.payload)
        committed_rate = self._committed_top_rate(receipt.payload)
        original_ruling_id = self._committed_top_ruling(receipt.payload)

        if original_ruling_id is None:
            return DeclarationBasis(
                receipt_id=receipt.receipt_id,
                ruling_id=None,
                hs_code=committed_hs,
                mfn_rate=committed_rate,
                usable=False,
                basis_status="NO_RULING_BINDING",
                original_ruling_revoked=False,
                replacement_ruling_id=None,
                reason="该回执为空命中，未绑定任何税则裁定，不具备申报依据效力",
            )

        status = "unknown"
        if self.vault is not None:
            current = self.vault.list_rulings(ruling_ids=[original_ruling_id])
            status = current[0].status if current else "missing"

        if status in {"active", "overlap_flagged"}:
            return DeclarationBasis(
                receipt_id=receipt.receipt_id,
                ruling_id=original_ruling_id,
                hs_code=committed_hs,
                mfn_rate=committed_rate,
                usable=True,
                basis_status="ORIGINAL_RULING_ACTIVE",
                original_ruling_revoked=False,
                replacement_ruling_id=None,
                reason=f"原裁定 {original_ruling_id} 仍为有效状态({status})，回执可直接作为申报依据",
            )

        replacement = self._find_replacement_ruling(
            committed_hs,
            committed_rate,
            receipt.as_of_date,
            original_ruling_id,
            pinned_ruling_ids,
        )
        revoked = status == "revoked"
        superseded = status == "superseded"
        if replacement is not None:
            successor_note = (
                "已被追溯作废" if revoked else "已被新修订取代" if superseded else f"当前状态为 {status}"
            )
            return DeclarationBasis(
                receipt_id=receipt.receipt_id,
                ruling_id=original_ruling_id,
                hs_code=committed_hs,
                mfn_rate=committed_rate,
                usable=True,
                basis_status="FALLBACK_SAME_HS_RATE",
                original_ruling_revoked=revoked,
                replacement_ruling_id=replacement,
                reason=(
                    f"原裁定 {original_ruling_id} {successor_note}，但存在同税号 {committed_hs}、"
                    f"同最惠国税率 {committed_rate:g}% 且在申报日有效的替代裁定 {replacement}，"
                    "该回执的归类结论仍可作为申报依据"
                ),
            )
        if revoked:
            basis_status = "NO_VALID_BASIS"
            reason = (
                f"原裁定 {original_ruling_id} 已被追溯作废(status=revoked)，"
                "且未找到同税号同税率的有效替代裁定，该回执失去申报依据，需重新归类申报"
            )
        elif superseded:
            basis_status = "SUPERSEDED_NO_EQUIVALENT"
            reason = (
                f"原裁定 {original_ruling_id} 已被新修订裁定取代(status=superseded)，"
                "且未找到同税号同税率的有效替代裁定，该回执不再具备申报依据，需按现行裁定重新申报"
            )
        else:
            basis_status = "BASIS_UNCONFIRMED"
            reason = f"原裁定 {original_ruling_id} 当前状态为 {status}，无法确认申报依据有效性，需人工复核"
        return DeclarationBasis(
            receipt_id=receipt.receipt_id,
            ruling_id=original_ruling_id,
            hs_code=committed_hs,
            mfn_rate=committed_rate,
            usable=False,
            basis_status=basis_status,
            original_ruling_revoked=revoked,
            replacement_ruling_id=None,
            reason=reason,
        )

    def recheck_receipt(
        self,
        receipt_id: str,
        config: dict[str, Any],
        chapter_hint: str | None = None,
        top_k: int | None = None,
    ) -> ReceiptRecheckReport:
        """按回执编号复核旧申报：完整性核对 → 指定世代重放 → 申报依据有效性裁决。

        完整性核对发现篡改会抛出 ReceiptIntegrityError；重放固定在回执登记的正式世代上，
        即使线上已换版或同号裁定被修订，也使用该世代固化快照复现历史归类。
        """
        receipt = self.get_receipt(receipt_id)
        if receipt is None:
            raise ValueError(f"RECEIPT_NOT_FOUND:{receipt_id}")

        integrity = self.verify_receipt_integrity(receipt)

        if self.engine is None:
            raise ValueError("RECHECK_ENGINE_NOT_CONFIGURED")
        replayed = self.engine.classify(
            query_text=receipt.query_text,
            config=config,
            generation_id=receipt.active_generation,
            chapter_hint=chapter_hint,
            top_k=top_k,
        )
        verification = self.verify_replay(receipt, replayed)
        pinned_ids: list[str] | None = None
        if self.publisher is not None:
            pinned_ids = [r.ruling_id for r in self.publisher.list_pinned_rulings(receipt.active_generation)]
        basis = self.adjudicate_declaration_basis(receipt, pinned_ruling_ids=pinned_ids)

        return ReceiptRecheckReport(
            receipt_id=receipt.receipt_id,
            integrity=integrity,
            replay=verification,
            declaration_basis=basis,
            reproducible=integrity.tampered is False and verification.consistent,
            replayed_role=replayed.role,
        )
