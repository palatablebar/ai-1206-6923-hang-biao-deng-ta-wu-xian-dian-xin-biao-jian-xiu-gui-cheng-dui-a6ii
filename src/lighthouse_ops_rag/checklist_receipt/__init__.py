"""Permission-isolated checklist receipt and retain/withhold issuance decision."""

from .contracts import (
    ACTION_ISSUE,
    ACTION_ISSUE_PARTIAL,
    ACTION_WITHHOLD,
    CODE_ACL_CLASS_ISOLATION,
    CODE_CHECKLIST_ISSUED,
    CODE_CHECKLIST_PARTIAL,
    CODE_CROSS_CLASS_CYCLE,
    CODE_REDACTED_REFERENCE,
    CODE_STALE_REVISION_EXCLUDED,
    CODE_WITHHELD_COVERAGE,
    CODE_WITHHELD_NO_ITEM,
    DECISION_ISSUED,
    DECISION_PARTIAL,
    DECISION_WITHHELD,
    NO_AUTHORIZED_PROCEDURE,
    NO_VERIFIABLE_ITEMS,
    OUT_OF_DOMAIN,
    PARTIAL_PROCEDURE_EVIDENCE,
    PROCEDURE_EFFECTIVE,
    ACCESS_ISOLATED,
    CYCLE_QUARANTINED,
    RELEVANCE_INSUFFICIENT,
    REVISION_INVALIDATED,
    REDACTED_REF_MASK,
    SCHEMA_VERSION,
    ChecklistReceipt,
    ChecklistReceiptGap,
    ChecklistReceiptItem,
    IsolationTraceEntry,
    PermissionIsolationReport,
    ReceiptEvidence,
)
from .service import (
    ChecklistReceiptService,
    IdentifierRedactor,
    json_contains_identifier,
    redact_deep,
    salient_query_terms,
    lexical_coverage,
)

__all__ = [
    # decisions / statuses / codes
    "DECISION_ISSUED",
    "DECISION_PARTIAL",
    "DECISION_WITHHELD",
    "ACTION_ISSUE",
    "ACTION_ISSUE_PARTIAL",
    "ACTION_WITHHOLD",
    "PROCEDURE_EFFECTIVE",
    "PARTIAL_PROCEDURE_EVIDENCE",
    "REVISION_INVALIDATED",
    "CYCLE_QUARANTINED",
    "ACCESS_ISOLATED",
    "NO_AUTHORIZED_PROCEDURE",
    "OUT_OF_DOMAIN",
    "RELEVANCE_INSUFFICIENT",
    "NO_VERIFIABLE_ITEMS",
    "CODE_CHECKLIST_ISSUED",
    "CODE_CHECKLIST_PARTIAL",
    "CODE_WITHHELD_NO_ITEM",
    "CODE_WITHHELD_COVERAGE",
    "CODE_CROSS_CLASS_CYCLE",
    "CODE_STALE_REVISION_EXCLUDED",
    "CODE_ACL_CLASS_ISOLATION",
    "CODE_REDACTED_REFERENCE",
    "REDACTED_REF_MASK",
    "SCHEMA_VERSION",
    # contracts
    "ChecklistReceipt",
    "ChecklistReceiptItem",
    "ChecklistReceiptGap",
    "ReceiptEvidence",
    "IsolationTraceEntry",
    "PermissionIsolationReport",
    # service / helpers
    "ChecklistReceiptService",
    "IdentifierRedactor",
    "redact_deep",
    "json_contains_identifier",
    "salient_query_terms",
    "lexical_coverage",
]

# Vocabulary aliases for the same implementation (issuance decision / receipt
# builder naming used by downstream callers and tests).
ChecklistIssuanceService = ChecklistReceiptService
ChecklistReceiptBuilder = ChecklistReceiptService
ChecklistIssuanceReceipt = ChecklistReceipt
InspectionChecklistReceipt = ChecklistReceipt
InspectionReceipt = ChecklistReceipt

