"""Alias package for :mod:`lighthouse_ops_rag.checklist_receipt`.

The checklist issuance decision / permission-isolated receipt capability is
also exposed under the ``checklist_issuance`` name so callers and tests can
import the service by either vocabulary.  Both packages share one
implementation.
"""

from lighthouse_ops_rag.checklist_receipt import (
    ACCESS_ISOLATED,
    ACTION_ISSUE,
    ACTION_ISSUE_PARTIAL,
    ACTION_WITHHOLD,
    ChecklistReceipt,
    ChecklistReceiptGap,
    ChecklistReceiptItem,
    ChecklistReceiptService,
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
    IdentifierRedactor,
    IsolationTraceEntry,
    lexical_coverage,
    NO_AUTHORIZED_PROCEDURE,
    NO_VERIFIABLE_ITEMS,
    OUT_OF_DOMAIN,
    PARTIAL_PROCEDURE_EVIDENCE,
    PermissionIsolationReport,
    PROCEDURE_EFFECTIVE,
    ReceiptEvidence,
    RELEVANCE_INSUFFICIENT,
    REVISION_INVALIDATED,
    REDACTED_REF_MASK,
    redact_deep,
    salient_query_terms,
    SCHEMA_VERSION,
    json_contains_identifier,
)

__all__ = [
    "ACCESS_ISOLATED",
    "ACTION_ISSUE",
    "ACTION_ISSUE_PARTIAL",
    "ACTION_WITHHOLD",
    "ChecklistReceipt",
    "ChecklistReceiptGap",
    "ChecklistReceiptItem",
    "ChecklistReceiptService",
    "CODE_ACL_CLASS_ISOLATION",
    "CODE_CHECKLIST_ISSUED",
    "CODE_CHECKLIST_PARTIAL",
    "CODE_CROSS_CLASS_CYCLE",
    "CODE_REDACTED_REFERENCE",
    "CODE_STALE_REVISION_EXCLUDED",
    "CODE_WITHHELD_COVERAGE",
    "CODE_WITHHELD_NO_ITEM",
    "DECISION_ISSUED",
    "DECISION_PARTIAL",
    "DECISION_WITHHELD",
    "IdentifierRedactor",
    "IsolationTraceEntry",
    "lexical_coverage",
    "NO_AUTHORIZED_PROCEDURE",
    "NO_VERIFIABLE_ITEMS",
    "OUT_OF_DOMAIN",
    "PARTIAL_PROCEDURE_EVIDENCE",
    "PermissionIsolationReport",
    "PROCEDURE_EFFECTIVE",
    "ReceiptEvidence",
    "RELEVANCE_INSUFFICIENT",
    "REVISION_INVALIDATED",
    "REDACTED_REF_MASK",
    "redact_deep",
    "salient_query_terms",
    "SCHEMA_VERSION",
    "json_contains_identifier",
    "ChecklistIssuanceService",
    "ChecklistReceiptBuilder",
    "ChecklistIssuanceReceipt",
    "InspectionChecklistReceipt",
    "InspectionReceipt",
]

# Same implementation under the issuance vocabulary.
ChecklistIssuanceService = ChecklistReceiptService
ChecklistReceiptBuilder = ChecklistReceiptService
ChecklistIssuanceReceipt = ChecklistReceipt
InspectionChecklistReceipt = ChecklistReceipt
InspectionReceipt = ChecklistReceipt
