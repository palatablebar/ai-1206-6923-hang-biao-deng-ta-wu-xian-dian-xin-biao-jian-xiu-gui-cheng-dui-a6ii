"""Service re-export for the ``checklist_issuance`` alias package."""

from lighthouse_ops_rag.checklist_receipt.service import (
    ChecklistReceiptService,
    IdentifierRedactor,
    json_contains_identifier,
    lexical_coverage,
    redact_deep,
    salient_query_terms,
)

# Vocabulary alias for the issuance-decision service.
ChecklistIssuanceService = ChecklistReceiptService
ChecklistReceiptBuilder = ChecklistReceiptService

__all__ = [
    "ChecklistReceiptService",
    "ChecklistIssuanceService",
    "ChecklistReceiptBuilder",
    "IdentifierRedactor",
    "redact_deep",
    "json_contains_identifier",
    "salient_query_terms",
    "lexical_coverage",
]
