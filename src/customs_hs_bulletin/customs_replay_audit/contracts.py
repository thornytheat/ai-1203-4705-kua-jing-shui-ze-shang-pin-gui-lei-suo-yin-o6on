"""M7 税则归类审计回执的数据契约。"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class AuditReceipt:
    """绑定生效税则世代、撤单版本与配置指纹的归类审计回执。"""

    receipt_id: str
    query_text: str
    as_of_date: str
    active_generation: int
    shadow_generation: int | None
    revocation_version: int
    config_fingerprint: str
    top_hs_code: str | None
    status_code: str
    snapshot_path: str
    created_at: str
    payload: dict[str, Any]
    top_mfn_rate: float | None = None
    snapshot_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "receipt_id": self.receipt_id,
            "query_text": self.query_text,
            "as_of_date": self.as_of_date,
            "active_generation": self.active_generation,
            "shadow_generation": self.shadow_generation,
            "revocation_version": self.revocation_version,
            "config_fingerprint": self.config_fingerprint,
            "top_hs_code": self.top_hs_code,
            "top_mfn_rate": self.top_mfn_rate,
            "status_code": self.status_code,
            "snapshot_path": self.snapshot_path,
            "snapshot_sha256": self.snapshot_sha256,
            "created_at": self.created_at,
            "payload": self.payload,
        }


@dataclass(frozen=True)
class ReplayVerification:
    """按历史世代重放审计回执的一致性校验结果。"""

    receipt_id: str
    expected_hs_code: str | None
    replayed_hs_code: str | None
    generation_matched: bool
    fingerprint_matched: bool
    consistent: bool
    note: str
    expected_mfn_rate: float | None = None
    replayed_mfn_rate: float | None = None
    rate_matched: bool = True
    snapshot_matched: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "receipt_id": self.receipt_id,
            "expected_hs_code": self.expected_hs_code,
            "replayed_hs_code": self.replayed_hs_code,
            "expected_mfn_rate": self.expected_mfn_rate,
            "replayed_mfn_rate": self.replayed_mfn_rate,
            "generation_matched": self.generation_matched,
            "fingerprint_matched": self.fingerprint_matched,
            "rate_matched": self.rate_matched,
            "snapshot_matched": self.snapshot_matched,
            "consistent": self.consistent,
            "note": self.note,
        }


@dataclass(frozen=True)
class IntegrityReport:
    """回执“税号 + 最惠国税率 + 落盘摘要”三重完整性核对结果。"""

    receipt_id: str
    snapshot_present: bool
    snapshot_sha256_ok: bool
    payload_sha256_ok: bool
    top_hs_code_ok: bool
    top_mfn_rate_ok: bool
    tampered: bool
    issues: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "receipt_id": self.receipt_id,
            "snapshot_present": self.snapshot_present,
            "snapshot_sha256_ok": self.snapshot_sha256_ok,
            "payload_sha256_ok": self.payload_sha256_ok,
            "top_hs_code_ok": self.top_hs_code_ok,
            "top_mfn_rate_ok": self.top_mfn_rate_ok,
            "tampered": self.tampered,
            "issues": list(self.issues),
        }


@dataclass(frozen=True)
class DeclarationBasis:
    """原回执在裁定追溯作废后是否仍可作为申报依据的裁决结果。"""

    receipt_id: str
    ruling_id: str | None
    hs_code: str | None
    mfn_rate: float | None
    usable: bool
    basis_status: str
    original_ruling_revoked: bool
    replacement_ruling_id: str | None
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "receipt_id": self.receipt_id,
            "ruling_id": self.ruling_id,
            "hs_code": self.hs_code,
            "mfn_rate": self.mfn_rate,
            "usable": self.usable,
            "basis_status": self.basis_status,
            "original_ruling_revoked": self.original_ruling_revoked,
            "replacement_ruling_id": self.replacement_ruling_id,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class ReceiptRecheckReport:
    """按回执编号复核旧申报的完整结果：完整性 → 重放一致性 → 申报依据有效性。"""

    receipt_id: str
    integrity: IntegrityReport
    replay: ReplayVerification
    declaration_basis: DeclarationBasis
    reproducible: bool
    replayed_role: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "receipt_id": self.receipt_id,
            "integrity": self.integrity.to_dict(),
            "replay": self.replay.to_dict(),
            "declaration_basis": self.declaration_basis.to_dict(),
            "reproducible": self.reproducible,
            "replayed_role": self.replayed_role,
        }
