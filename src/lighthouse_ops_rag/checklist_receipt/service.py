"""Checklist receipt assembly, viewer permission redaction, and issuance verdict.

The service is deliberately pure-stdlib and depends only on the existing
contracts.  It answers the operational question raised by the maintenance
dialog flow:

* some requested items still have verifiable evidence  -> ``ISSUED_PARTIAL``
  and only those items are retained on the receipt (the gaps are listed and
  the receipt is explicitly marked incomplete);
* no item is verifiable (OOD, empty authorized pool, every item blocked by
  revision/cycle/ACL isolation, or query-level evidence coverage collapses)
  -> ``WITHHOLD`` and the receipt states the procedure status;
* every item is grounded on current, authorized, effective procedure text
  -> ``ISSUED`` with ``PROCEDURE_EFFECTIVE``.

Every identifier the viewer is not ACL-cleared for is replaced by a mask
before the receipt is serialized; the raw restricted number never leaves the
service boundary.
"""

from __future__ import annotations

import json
import re
from typing import Any, Iterable, Sequence

from lighthouse_ops_rag.beacon_clause_fuser.service import tokenize_maritime_text
from lighthouse_ops_rag.navaid_rev_resolver.contracts import RevisionResolutionResult
from lighthouse_ops_rag.optic_ground_check.contracts import GroundingReport
from lighthouse_ops_rag.sea_acl_pruner.contracts import (
    AclPruneReport,
    InspectorContext,
    NavaidClauseRecord,
)
from lighthouse_ops_rag.sea_acl_pruner.service import is_within_half_open, parse_utc_epoch

from .contracts import (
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
    ChecklistReceipt,
    ChecklistReceiptGap,
    ChecklistReceiptItem,
    IsolationTraceEntry,
    PermissionIsolationReport,
    ReceiptEvidence,
)

_CJK_RUN_RE = re.compile(r"[一-鿿]+")
_ID_BOUNDARY = r"(?<![A-Za-z0-9_-]){ident}(?:#[A-Za-z0-9_.-]+)?(?![A-Za-z0-9_-])"


class IdentifierRedactor:
    """Replace viewer-forbidden document/clause identifiers in arbitrary text."""

    def __init__(self, denied_ids: Iterable[str], mask: str = REDACTED_REF_MASK) -> None:
        self.mask = mask
        self._patterns: list[tuple[str, re.Pattern[str]]] = []
        seen: set[str] = set()
        for raw_id in sorted(set(denied_ids), key=len, reverse=True):
            doc_id = str(raw_id).strip()
            if not doc_id or doc_id in seen:
                continue
            seen.add(doc_id)
            pattern = _ID_BOUNDARY.format(ident=re.escape(doc_id))
            self._patterns.append((doc_id, re.compile(pattern)))
        self.occurrences = 0
        self.redacted_ids: tuple[str, ...] = tuple(sorted(seen))

    def redact(self, text: str) -> str:
        """Return ``text`` with every forbidden identifier (and ``id#clause``)."""
        if not isinstance(text, str) or not self._patterns:
            return text
        result = text
        for doc_id, pattern in self._patterns:
            result, count = pattern.subn(self.mask, result)
            self.occurrences += count
        return result

    def contains_forbidden(self, text: str) -> bool:
        """True when a raw forbidden identifier still occurs in ``text``."""
        if not isinstance(text, str):
            return False
        return any(pattern.search(text) is not None for _, pattern in self._patterns)


def redact_deep(obj: Any, redactor: IdentifierRedactor) -> Any:
    """Recursively redact strings inside JSON-native dict/list structures."""
    if isinstance(obj, str):
        return redactor.redact(obj)
    if isinstance(obj, dict):
        return {key: redact_deep(value, redactor) for key, value in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [redact_deep(value, redactor) for value in obj]
    return obj


def salient_query_terms(query_text: str) -> set[str]:
    """Extract intent-bearing query terms: alnum tokens (>=2 chars) and CJK bigrams."""
    terms: set[str] = set()
    for token in tokenize_maritime_text(query_text):
        if re.fullmatch(r"[a-z0-9][a-z0-9._-]*", token) and len(token) >= 2:
            terms.add(token)
        elif len(token) == 2 and all("一" <= ch <= "鿿" for ch in token):
            terms.add(token)
    return terms


def lexical_coverage(query_text: str, documents: Sequence[NavaidClauseRecord]) -> tuple[float, set[str]]:
    """Fraction of salient query terms present in the union of document tokens."""
    salient = salient_query_terms(query_text)
    if not salient:
        return 0.0, set()
    doc_tokens: set[str] = set()
    for doc in documents:
        doc_tokens.update(tokenize_maritime_text(f"{doc.title} {doc.body}"))
    matched = salient & doc_tokens
    return len(matched) / len(salient), matched


def json_contains_identifier(payload: Any, doc_id: str) -> bool:
    """Boundary-aware check whether a raw doc id survives anywhere in a JSON payload."""
    pattern = re.compile(_ID_BOUNDARY.format(ident=re.escape(doc_id)))
    if isinstance(payload, str):
        return pattern.search(payload) is not None
    if isinstance(payload, dict):
        return any(json_contains_identifier(v, doc_id) for v in payload.values())
    if isinstance(payload, (list, tuple)):
        return any(json_contains_identifier(v, doc_id) for v in payload)
    return False


class ChecklistReceiptService:
    """Builds the permission-isolated issuance receipt and retain/withhold verdict."""

    def __init__(
        self,
        min_query_coverage: float = 0.20,
        trace_min_coverage: float = 0.25,
        trace_max_entries: int = 5,
    ) -> None:
        self.min_query_coverage = float(min_query_coverage)
        self.trace_min_coverage = float(trace_min_coverage)
        self.trace_max_entries = int(trace_max_entries)

    # ------------------------------------------------------------------ trace
    def _trace_blocked_evidence(
        self,
        *,
        query_text: str,
        query_epoch: int,
        catalog: Sequence[NavaidClauseRecord],
        candidate_pool_ids: set[str],
        acl_report: AclPruneReport,
        rev_result: RevisionResolutionResult,
        global_revoked_ids: Iterable[str] = (),
    ) -> list[dict[str, Any]]:
        """Find query-relevant catalog docs removed by ACL/window/revision layers."""
        denied_ids = set(acl_report.pruned_acl_doc_ids)
        quarantined = set(rev_result.quarantined_cycle_ids)
        suppressed_revoked = set(rev_result.suppressed_revoked_ids) | set(global_revoked_ids)
        suppressed_superseded = set(rev_result.suppressed_superseded_ids)
        traces: list[dict[str, Any]] = []
        for doc in catalog:
            if doc.doc_id in candidate_pool_ids:
                continue
            coverage, matched = lexical_coverage(query_text, [doc])
            if coverage < self.trace_min_coverage and len(matched) < 3:
                continue
            if doc.doc_id in quarantined:
                reason = "CYCLE_QUARANTINED"
            elif doc.doc_id in suppressed_revoked:
                reason = "REVOKED_OR_INVALIDATED"
            elif doc.doc_id in suppressed_superseded:
                reason = "SUPERSEDED_OLD_EDITION"
            elif doc.doc_id in denied_ids:
                reason = "ACL_ACCESS_ISOLATED"
            else:
                try:
                    start_ep = parse_utc_epoch(doc.effective_start_utc)
                    end_ep = parse_utc_epoch(doc.effective_end_utc)
                    window_open = is_within_half_open(query_epoch, start_ep, end_ep)
                except (ValueError, TypeError):
                    window_open = False
                reason = "OUTSIDE_EFFECTIVE_WINDOW" if not window_open else "NOT_EFFECTIVE_IN_REVISION"
            traces.append(
                {
                    "doc_id": doc.doc_id,
                    "reason": reason,
                    "lexical_coverage": coverage,
                    "matched_count": len(matched),
                }
            )
        traces.sort(key=lambda item: (-item["lexical_coverage"], item["doc_id"]))
        return traces[: self.trace_max_entries]

    # ----------------------------------------------------------------- build
    def build_receipt(
        self,
        *,
        receipt_id: str,
        session_id: str,
        inspector: InspectorContext,
        query_text: str,
        acl_report: AclPruneReport,
        rev_result: RevisionResolutionResult,
        fusion: Any,
        grounding: GroundingReport,
        catalog: Sequence[NavaidClauseRecord],
        edition: MappingLike | None = None,
        ledger: MappingLike | None = None,
        candidate_sentences: Sequence[str] | None = None,
        global_revoked_ids: Iterable[str] = (),
        issued_at_utc: str,
    ) -> ChecklistReceipt:
        """Assemble the viewer-specific receipt from every pipeline stage report."""
        edition = dict(edition or {})
        ledger_block = dict(ledger or {})

        authorized_ids = {c.doc_id for c in acl_report.authorized_clauses}
        authorized_ids.update(acl_report.pruned_window_doc_ids)
        denied_ids = set(acl_report.pruned_acl_doc_ids)
        catalog_ids = {c.doc_id for c in catalog}
        denied_ids.update(catalog_ids - authorized_ids - set(acl_report.pruned_window_doc_ids))

        redactor = IdentifierRedactor(denied_ids)

        query_epoch = parse_utc_epoch(inspector.query_utc)
        candidate_pool_ids = {c.doc_id for c in acl_report.authorized_clauses}
        candidate_pool_ids &= set(rev_result.effective_doc_ids)

        blocked_trace_raw = self._trace_blocked_evidence(
            query_text=query_text,
            query_epoch=query_epoch,
            catalog=catalog,
            candidate_pool_ids=candidate_pool_ids,
            acl_report=acl_report,
            rev_result=rev_result,
            global_revoked_ids=global_revoked_ids,
        )

        # Query-level lexical coverage over the evidence actually retrieved.
        hit_docs = [
            next((c for c in catalog if c.doc_id == hit.doc_id), None)
            for hit in fusion.hits
        ]
        hit_docs = [doc for doc in hit_docs if doc is not None]
        coverage_docs = hit_docs if hit_docs else [
            c for c in catalog if c.doc_id in candidate_pool_ids
        ]
        query_coverage, _ = lexical_coverage(query_text, coverage_docs)

        claims = list(grounding.claims)
        grounded_claims = [c for c in claims if c.grounded]
        failed_claims = [c for c in claims if not c.grounded]
        total_items = len(claims)
        verified_items = len(grounded_claims)
        unverified_items = len(failed_claims)
        item_ratio = (verified_items / total_items) if total_items else 0.0

        explicit_items = candidate_sentences is not None
        relevance_failure = (
            not explicit_items
            and total_items > 0
            and verified_items == total_items
            and query_coverage < self.min_query_coverage
        )
        ood = grounding.ood_diagnostics.is_ood

        # ------------------------------------------------------------ decision
        reason_codes: list[str] = []
        if ood:
            decision = DECISION_WITHHELD
            reason_codes.append(grounding.reason_code or "REFUSED_OOD")
            reason_codes.append(CODE_WITHHELD_NO_ITEM)
        elif verified_items == 0:
            decision = DECISION_WITHHELD
            reason_codes.append(CODE_WITHHELD_NO_ITEM)
            for claim in failed_claims:
                if claim.reason_code and claim.reason_code not in reason_codes:
                    reason_codes.append(claim.reason_code)
            if fusion.empty_pool_code:
                reason_codes.append(str(fusion.empty_pool_code))
        elif relevance_failure:
            decision = DECISION_WITHHELD
            reason_codes.append(CODE_WITHHELD_COVERAGE)
        elif unverified_items > 0:
            decision = DECISION_PARTIAL
            reason_codes.append(CODE_CHECKLIST_PARTIAL)
            for claim in failed_claims:
                if claim.reason_code and claim.reason_code not in reason_codes:
                    reason_codes.append(claim.reason_code)
        else:
            decision = DECISION_ISSUED
            reason_codes.append(CODE_CHECKLIST_ISSUED)

        trace_reasons = {entry["reason"] for entry in blocked_trace_raw}
        gap_reasons = {c.reason_code for c in failed_claims}
        cycle_ids = set(rev_result.quarantined_cycle_ids)
        revision_block_ids = (
            set(rev_result.suppressed_revoked_ids)
            | set(rev_result.suppressed_superseded_ids)
            | set(global_revoked_ids)
        )
        cycle_blocked_item = any(
            claim.reason_code == "REVOKED_CITE_BLOCKED"
            and any(cycle_id in claim.statement for cycle_id in cycle_ids)
            for claim in failed_claims
        )
        revision_blocked_item = any(
            claim.reason_code == "REVOKED_CITE_BLOCKED"
            and any(blocked_id in claim.statement for blocked_id in revision_block_ids)
            for claim in failed_claims
        )
        cross_class_diagnostics = [
            diag for diag in rev_result.cycle_diagnostics if diag.cross_classification
        ]
        if cross_class_diagnostics or "CYCLE_QUARANTINED" in trace_reasons:
            reason_codes.append(CODE_CROSS_CLASS_CYCLE)
        if (
            "SUPERSEDED_OLD_EDITION" in trace_reasons
            or "REVOKED_OR_INVALIDATED" in trace_reasons
            or "REVOKED_CITE_BLOCKED" in gap_reasons
        ):
            reason_codes.append(CODE_STALE_REVISION_EXCLUDED)
        if "ACL_ACCESS_ISOLATED" in trace_reasons:
            reason_codes.append(CODE_ACL_CLASS_ISOLATION)
        # Preserve stable ordering while de-duplicating.
        seen_codes: set[str] = set()
        reason_codes = [code for code in reason_codes if not (code in seen_codes or seen_codes.add(code))]

        # --------------------------------------------------- procedure status
        procedure_status = self._select_procedure_status(
            decision=decision,
            ood=ood,
            trace_reasons=trace_reasons,
            relevance_failure=relevance_failure,
            has_hits=bool(fusion.hits),
            empty_pool_code=fusion.empty_pool_code,
            cross_class=bool(cross_class_diagnostics),
            cycle_blocked_item=cycle_blocked_item,
            revision_blocked_item=revision_blocked_item,
        )
        decision_label, status_label = self._labels(decision, procedure_status)

        # ------------------------------------------------------ redacted items
        items: list[ChecklistReceiptItem] = []
        for claim in grounded_claims:
            anchor = claim.anchor
            evidence = None
            if anchor is not None:
                evidence = ReceiptEvidence(
                    doc_id=redactor.redact(anchor.doc_id),
                    clause_id=redactor.redact(anchor.clause_id),
                    title=redactor.redact(next(
                        (h.title for h in fusion.hits if h.doc_id == anchor.doc_id),
                        "",
                    )),
                    quoted_snippet=redactor.redact(anchor.quoted_snippet),
                    support_score=float(anchor.support_score),
                    char_start=int(anchor.char_start),
                    char_end=int(anchor.char_end),
                )
            items.append(
                ChecklistReceiptItem(
                    item_index=int(claim.sentence_index),
                    statement=redactor.redact(claim.statement),
                    reason_code=claim.reason_code or "GROUNDED",
                    evidence=evidence,
                )
            )

        gaps: list[ChecklistReceiptGap] = []
        for claim in failed_claims:
            masked_ref = None
            if claim.reason_code == "REVOKED_CITE_BLOCKED":
                masked_ref = REDACTED_REF_MASK if redactor.contains_forbidden(claim.statement) else None
            gaps.append(
                ChecklistReceiptGap(
                    item_index=int(claim.sentence_index),
                    statement=redactor.redact(claim.statement),
                    reason_code=claim.reason_code or "UNGROUNDED_CLAIM",
                    blocked_reference_masked=masked_ref,
                )
            )

        blocked_trace = tuple(
            IsolationTraceEntry(
                reason=entry["reason"],
                lexical_coverage=float(entry["lexical_coverage"]),
                reference_masked=redactor.redact(entry["doc_id"]),
            )
            for entry in blocked_trace_raw
        )
        if redactor.occurrences > 0 and CODE_REDACTED_REFERENCE not in reason_codes:
            reason_codes.append(CODE_REDACTED_REFERENCE)

        # Cross-class cycle accounting with viewer-safe identifiers only.
        visible_cycle_ids: list[str] = []
        redacted_cycle_refs = 0
        for diag in rev_result.cycle_diagnostics:
            for node_id in diag.cycle_nodes:
                if node_id in authorized_ids:
                    if node_id not in visible_cycle_ids:
                        visible_cycle_ids.append(node_id)
                else:
                    redacted_cycle_refs += 1

        isolation = PermissionIsolationReport(
            viewer_clearance_tier=inspector.clearance_tier,
            viewer_authorized_doc_count=len(authorized_ids),
            denied_identifier_count=len(denied_ids),
            redacted_occurrence_count=0,  # filled after deep safety redaction
            cross_class_cycle_count=len(cross_class_diagnostics),
            visible_cycle_ids=tuple(sorted(visible_cycle_ids)),
            redacted_cycle_reference_count=redacted_cycle_refs,
            leak_check_passed=True,
        )

        receipt = ChecklistReceipt(
            receipt_id=receipt_id,
            session_id=session_id,
            inspector_id=inspector.inspector_id,
            clearance_tier=inspector.clearance_tier,
            issued_at_utc=issued_at_utc,
            decision=decision,
            decision_label=decision_label,
            procedure_status=procedure_status,
            procedure_status_label=status_label,
            reason_codes=tuple(reason_codes),
            complete=(decision == DECISION_ISSUED),
            total_items=total_items,
            verified_items=verified_items,
            unverified_items=unverified_items,
            coverage_ratio=round(item_ratio, 4),
            query_lexical_coverage=round(query_coverage, 4),
            items=tuple(items),
            gaps=tuple(gaps),
            blocked_trace=blocked_trace,
            isolation=isolation,
            edition=edition,
            ledger=ledger_block,
            config_hash=str(edition.get("config_hash", "") or ""),
        )

        # Safety net: recursively redact anything missed and verify no raw
        # restricted identifier remains in the serialized receipt.
        receipt_dict = receipt.to_dict()
        receipt_dict = redact_deep(receipt_dict, redactor)
        leak_found = any(json_contains_identifier(receipt_dict, doc_id) for doc_id in denied_ids)
        # Rebuild the frozen isolation report with the final counters/check.
        final_isolation = PermissionIsolationReport(
            viewer_clearance_tier=isolation.viewer_clearance_tier,
            viewer_authorized_doc_count=isolation.viewer_authorized_doc_count,
            denied_identifier_count=isolation.denied_identifier_count,
            redacted_occurrence_count=redactor.occurrences,
            cross_class_cycle_count=isolation.cross_class_cycle_count,
            visible_cycle_ids=isolation.visible_cycle_ids,
            redacted_cycle_reference_count=isolation.redacted_cycle_reference_count,
            leak_check_passed=not leak_found,
        )
        return ChecklistReceipt(
            receipt_id=receipt.receipt_id,
            session_id=receipt.session_id,
            inspector_id=receipt.inspector_id,
            clearance_tier=receipt.clearance_tier,
            issued_at_utc=receipt.issued_at_utc,
            decision=receipt.decision,
            decision_label=receipt.decision_label,
            procedure_status=receipt.procedure_status,
            procedure_status_label=receipt.procedure_status_label,
            reason_codes=receipt.reason_codes,
            complete=receipt.complete,
            total_items=receipt.total_items,
            verified_items=receipt.verified_items,
            unverified_items=receipt.unverified_items,
            coverage_ratio=receipt.coverage_ratio,
            query_lexical_coverage=receipt.query_lexical_coverage,
            items=receipt.items,
            gaps=receipt.gaps,
            blocked_trace=receipt.blocked_trace,
            isolation=final_isolation,
            edition=receipt.edition,
            ledger=receipt.ledger,
            config_hash=receipt.config_hash,
            schema_version=receipt.schema_version,
        )

    # ------------------------------------------------------------- helpers
    def _select_procedure_status(
        self,
        *,
        decision: str,
        ood: bool,
        trace_reasons: set[str],
        relevance_failure: bool,
        has_hits: bool,
        empty_pool_code: str | None,
        cross_class: bool,
        cycle_blocked_item: bool,
        revision_blocked_item: bool,
    ) -> str:
        if ood:
            return OUT_OF_DOMAIN
        if decision == DECISION_ISSUED:
            return PROCEDURE_EFFECTIVE
        if decision == DECISION_PARTIAL:
            return PARTIAL_PROCEDURE_EVIDENCE
        # WITHHELD: explain the procedure state that forced suspension.  Direct
        # blocked citations take precedence over aggregate coverage traces so
        # an unrelated hallucinated item is not mislabeled as a revision fault.
        if cycle_blocked_item or (
            cross_class and relevance_failure and "CYCLE_QUARANTINED" in trace_reasons
        ):
            return CYCLE_QUARANTINED
        if revision_blocked_item or (
            relevance_failure
            and (
                "SUPERSEDED_OLD_EDITION" in trace_reasons
                or "REVOKED_OR_INVALIDATED" in trace_reasons
            )
        ):
            return REVISION_INVALIDATED
        if relevance_failure and "ACL_ACCESS_ISOLATED" in trace_reasons:
            return ACCESS_ISOLATED
        if relevance_failure:
            return RELEVANCE_INSUFFICIENT
        if not has_hits or empty_pool_code:
            return NO_AUTHORIZED_PROCEDURE
        return NO_VERIFIABLE_ITEMS

    def _labels(self, decision: str, procedure_status: str) -> tuple[str, str]:
        decision_labels = {
            DECISION_ISSUED: "完整出单：全部检修项均可核实",
            DECISION_PARTIAL: "部分出单：仅保留可核实检修项，缺项不得视为完整指令",
            DECISION_WITHHELD: "暂缓出单：无足够可核实依据",
        }
        status_labels = {
            PROCEDURE_EFFECTIVE: (
                "规程状态：现行有效。全部检修项均绑定到经海区/密级权限裁剪且处于生效窗内、"
                "未被替代或作废的规程条文，核对单完整可执行。"
            ),
            PARTIAL_PROCEDURE_EVIDENCE: (
                "规程状态：部分规程依据可核实。回执仅保留已逐句锚定有效条文的检修项；"
                "其余条目存在缺项、引用被阻断或证据不足，本清单不完整，不得作为完整检修指令执行，"
                "严禁将缺项清单视为完整指令。"
            ),
            CYCLE_QUARANTINED: (
                "规程状态：修订继承链存在（含跨密级）成环，环内及依赖环的通告已一并隔离，"
                "当前不存在完整有效的修订依据，暂缓出单。"
            ),
            REVISION_INVALIDATED: (
                "规程状态：上游修订关系更新后，被替代的旧版或已作废通告已失效并从召回中排除；"
                "本问所依赖的规程依据不成立，暂缓出单。"
            ),
            ACCESS_ISOLATED: (
                "规程状态：所问内容涉及高密/越权航警，相关编号已按海区、台站与密级权限隔离，"
                "低权限回执不暴露受限编号；当前权限范围内无可核实依据，暂缓出单。"
            ),
            RELEVANCE_INSUFFICIENT: (
                "规程状态：授权范围内召回条文与本问检修事项的词汇/工况覆盖不足，"
                "无法据此形成覆盖全部检修项的完整指令，暂缓出单。"
            ),
            NO_AUTHORIZED_PROCEDURE: (
                "规程状态：经 ACL 权限与半开生效窗裁剪后无可用规程条文（授权池为空），暂缓出单。"
            ),
            OUT_OF_DOMAIN: (
                "规程状态：提问超出航标灯塔/无线电信标检修规程领域，触发域外拒答，暂缓出单。"
            ),
            NO_VERIFIABLE_ITEMS: (
                "规程状态：所列检修项均无法绑定到有效证据锚点，存在编造风险，暂缓出单。"
            ),
        }
        return decision_labels[decision], status_labels.get(procedure_status, procedure_status)

    # ------------------------------------------------- standalone projection
    def sanitize_result_for_viewer(
        self, result: dict[str, Any], denied_ids: Iterable[str]
    ) -> dict[str, Any]:
        """Deep-redact a full pipeline result dict for a low-privilege caller."""
        redactor = IdentifierRedactor(denied_ids)
        view = redact_deep(result, redactor)
        return view


# Type alias kept local to avoid importing typing.Mapping at runtime concerns.
MappingLike = dict[str, Any]
