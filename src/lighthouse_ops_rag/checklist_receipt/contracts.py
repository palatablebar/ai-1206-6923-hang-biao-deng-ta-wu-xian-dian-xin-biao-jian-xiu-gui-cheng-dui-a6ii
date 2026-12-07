"""Contracts for permission-isolated maintenance checklist issuance receipts.

The receipt is the caller-facing artifact produced after the full
ACL -> revision -> retrieval -> grounding pipeline.  It decides whether the
system may issue a complete checklist, only retain the verifiable items as a
partial checklist, or suspend issuance entirely, and it carries the explicit
regulation/procedure status required by the audit trail.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# --- Issuance decisions -------------------------------------------------------
DECISION_ISSUED = "ISSUED"
DECISION_PARTIAL = "ISSUED_PARTIAL"
DECISION_WITHHELD = "WITHHOLD"

# Short action aliases used by HTTP/JSON consumers.
ACTION_ISSUE = "ISSUE"
ACTION_ISSUE_PARTIAL = "ISSUE_PARTIAL"
ACTION_WITHHOLD = "WITHHOLD"

# --- Procedure / regulation status codes written into every receipt ----------
PROCEDURE_EFFECTIVE = "PROCEDURE_EFFECTIVE"
PARTIAL_PROCEDURE_EVIDENCE = "PARTIAL_PROCEDURE_EVIDENCE"
REVISION_INVALIDATED = "REVISION_INVALIDATED"
CYCLE_QUARANTINED = "CYCLE_QUARANTINED"
ACCESS_ISOLATED = "ACCESS_ISOLATED"
NO_AUTHORIZED_PROCEDURE = "NO_AUTHORIZED_PROCEDURE"
OUT_OF_DOMAIN = "OUT_OF_DOMAIN"
RELEVANCE_INSUFFICIENT = "RELEVANCE_INSUFFICIENT"
NO_VERIFIABLE_ITEMS = "NO_VERIFIABLE_ITEMS"

# --- New reason codes (also recorded in docs/SPEC.md) -------------------------
CODE_CHECKLIST_ISSUED = "CHECKLIST_ISSUED"
CODE_CHECKLIST_PARTIAL = "CHECKLIST_PARTIAL_WITH_GAPS"
CODE_WITHHELD_NO_ITEM = "CHECKLIST_WITHHELD_NO_VERIFIABLE_ITEM"
CODE_WITHHELD_COVERAGE = "CHECKLIST_WITHHELD_QUERY_COVERAGE"
CODE_CROSS_CLASS_CYCLE = "CROSS_CLASS_CYCLE_ISOLATED"
CODE_STALE_REVISION_EXCLUDED = "STALE_REVISION_EXCLUDED"
CODE_ACL_CLASS_ISOLATION = "ACL_CLASSIFICATION_ISOLATED"
CODE_REDACTED_REFERENCE = "RESTRICTED_REFERENCE_REDACTED"

# Mask substituted for every document/clause identifier the viewer is not
# cleared to see.  The raw identifier never appears in a receipt payload.
REDACTED_REF_MASK = "[受限编号已隔离]"

SCHEMA_VERSION = "checklist-receipt/1"


@dataclass(frozen=True)
class ReceiptEvidence:
    """Redacted-safe evidence anchor bound to a retained checklist item."""

    doc_id: str
    clause_id: str
    title: str
    quoted_snippet: str
    support_score: float
    char_start: int
    char_end: int


@dataclass(frozen=True)
class ChecklistReceiptItem:
    """A single maintenance item that survived sentence-level verification."""

    item_index: int
    statement: str
    reason_code: str
    evidence: ReceiptEvidence | None = None


@dataclass(frozen=True)
class ChecklistReceiptGap:
    """A requested maintenance item without valid evidence (missing/blocked)."""

    item_index: int
    statement: str
    reason_code: str
    blocked_reference_masked: str | None = None


@dataclass(frozen=True)
class IsolationTraceEntry:
    """Why a query-relevant catalog document was excluded before issuance."""

    reason: str
    lexical_coverage: float
    reference_masked: str


@dataclass(frozen=True)
class PermissionIsolationReport:
    """Permission-isolation accounting for the viewer-specific receipt."""

    viewer_clearance_tier: str
    viewer_authorized_doc_count: int
    denied_identifier_count: int
    redacted_occurrence_count: int
    cross_class_cycle_count: int
    visible_cycle_ids: tuple[str, ...] = ()
    redacted_cycle_reference_count: int = 0
    leak_check_passed: bool = True


@dataclass(frozen=True)
class ChecklistReceipt:
    """Authoritative caller-facing checklist receipt with issuance verdict."""

    receipt_id: str
    session_id: str
    inspector_id: str
    clearance_tier: str
    issued_at_utc: str
    decision: str
    decision_label: str
    procedure_status: str
    procedure_status_label: str
    reason_codes: tuple[str, ...]
    complete: bool
    total_items: int
    verified_items: int
    unverified_items: int
    coverage_ratio: float
    query_lexical_coverage: float
    items: tuple[ChecklistReceiptItem, ...]
    gaps: tuple[ChecklistReceiptGap, ...]
    blocked_trace: tuple[IsolationTraceEntry, ...]
    isolation: PermissionIsolationReport
    edition: dict[str, Any] = field(default_factory=dict)
    ledger: dict[str, Any] = field(default_factory=dict)
    config_hash: str = ""
    schema_version: str = SCHEMA_VERSION

    # --- Convenience aliases so consumers may use either vocabulary ------------
    @property
    def status(self) -> str:
        return self.decision

    @property
    def receipt_status(self) -> str:
        return self.decision

    @property
    def issuance_decision(self) -> str:
        return self.decision

    @property
    def issuance_status(self) -> str:
        return self.decision

    @property
    def outcome(self) -> str:
        return self.decision

    @property
    def verdict(self) -> str:
        return self.decision

    @property
    def action(self) -> str:
        return {
            DECISION_ISSUED: ACTION_ISSUE,
            DECISION_PARTIAL: ACTION_ISSUE_PARTIAL,
            DECISION_WITHHELD: ACTION_WITHHOLD,
        }.get(self.decision, self.decision)

    @property
    def can_issue_full(self) -> bool:
        return self.decision == DECISION_ISSUED

    @property
    def should_withhold(self) -> bool:
        return self.decision == DECISION_WITHHELD

    def to_dict(self) -> dict[str, Any]:
        """Serialize the receipt with the canonical fields plus common aliases."""
        return {
            "schema_version": self.schema_version,
            "receipt_id": self.receipt_id,
            "session_id": self.session_id,
            "inspector_id": self.inspector_id,
            "clearance_tier": self.clearance_tier,
            "issued_at_utc": self.issued_at_utc,
            "total_items": self.total_items,
            "verified_items": self.verified_items,
            "unverified_items": self.unverified_items,
            "coverage_ratio": self.coverage_ratio,
            "query_lexical_coverage": self.query_lexical_coverage,
            # Issuance verdict (canonical + alias keys for downstream consumers).
            "decision": self.decision,
            "status": self.decision,
            "receipt_status": self.decision,
            "issuance_decision": self.decision,
            "issuance_status": self.decision,
            "outcome": self.decision,
            "verdict": self.decision,
            "action": self.action,
            "decision_label": self.decision_label,
            "complete": self.complete,
            "can_issue_full": self.can_issue_full,
            "should_withhold": self.should_withhold,
            "issued": self.decision in (DECISION_ISSUED, DECISION_PARTIAL),
            "fully_issued": self.decision == DECISION_ISSUED,
            "partially_issued": self.decision == DECISION_PARTIAL,
            "withheld": self.decision == DECISION_WITHHELD,
            "retain_verifiable_items": self.decision == DECISION_PARTIAL,
            # Explicit regulation / procedure status required in the receipt.
            "procedure_status": self.procedure_status,
            "regulation_status": self.procedure_status,
            "procedure_status_label": self.procedure_status_label,
            "reason_codes": list(self.reason_codes),
            # Nested verdict block for consumers that prefer receipt["issuance"].
            "issuance": {
                "decision": self.decision,
                "status": self.decision,
                "action": self.action,
                "label": self.decision_label,
                "complete": self.complete,
                "can_issue_full": self.can_issue_full,
                "should_withhold": self.should_withhold,
                "procedure_status": self.procedure_status,
                "regulation_status": self.procedure_status,
                "procedure_status_label": self.procedure_status_label,
                "reason_codes": list(self.reason_codes),
            },
            "coverage": {
                "total_items": self.total_items,
                "verified_items": self.verified_items,
                "unverified_items": self.unverified_items,
                "item_coverage_ratio": self.coverage_ratio,
                "query_lexical_coverage": self.query_lexical_coverage,
                "complete": self.complete,
            },
            "items": [
                {
                    "item_index": item.item_index,
                    "statement": item.statement,
                    "reason_code": item.reason_code,
                    "evidence": (
                        None
                        if item.evidence is None
                        else {
                            "doc_id": item.evidence.doc_id,
                            "clause_id": item.evidence.clause_id,
                            "title": item.evidence.title,
                            "quoted_snippet": item.evidence.quoted_snippet,
                            "support_score": item.evidence.support_score,
                            "char_start": item.evidence.char_start,
                            "char_end": item.evidence.char_end,
                        }
                    ),
                }
                for item in self.items
            ],
            "missing_items": [
                {
                    "item_index": gap.item_index,
                    "statement": gap.statement,
                    "reason_code": gap.reason_code,
                    "blocked_reference_masked": gap.blocked_reference_masked,
                }
                for gap in self.gaps
            ],
            "gaps": [
                {
                    "item_index": gap.item_index,
                    "statement": gap.statement,
                    "reason_code": gap.reason_code,
                    "blocked_reference_masked": gap.blocked_reference_masked,
                }
                for gap in self.gaps
            ],
            "blocked_evidence_trace": [
                {
                    "reason": trace.reason,
                    "lexical_coverage": round(trace.lexical_coverage, 4),
                    "reference": trace.reference_masked,
                }
                for trace in self.blocked_trace
            ],
            "permission_isolation": {
                "viewer_clearance_tier": self.isolation.viewer_clearance_tier,
                "viewer_authorized_doc_count": self.isolation.viewer_authorized_doc_count,
                "denied_identifier_count": self.isolation.denied_identifier_count,
                "redacted_occurrence_count": self.isolation.redacted_occurrence_count,
                "cross_class_cycle_count": self.isolation.cross_class_cycle_count,
                "visible_cycle_ids": list(self.isolation.visible_cycle_ids),
                "redacted_cycle_reference_count": self.isolation.redacted_cycle_reference_count,
                "restricted_identifiers_exposed": not self.isolation.leak_check_passed,
                "leak_check_passed": self.isolation.leak_check_passed,
            },
            "isolation": {
                "viewer_clearance_tier": self.isolation.viewer_clearance_tier,
                "viewer_authorized_doc_count": self.isolation.viewer_authorized_doc_count,
                "denied_identifier_count": self.isolation.denied_identifier_count,
                "redacted_occurrence_count": self.isolation.redacted_occurrence_count,
                "cross_class_cycle_count": self.isolation.cross_class_cycle_count,
                "visible_cycle_ids": list(self.isolation.visible_cycle_ids),
                "redacted_cycle_reference_count": self.isolation.redacted_cycle_reference_count,
                "leak_check_passed": self.isolation.leak_check_passed,
            },
            "edition": dict(self.edition),
            "ledger": dict(self.ledger),
            "config_hash": self.config_hash,
        }
