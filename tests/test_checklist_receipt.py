"""Regression tests for permission-isolated checklist receipts and issuance decisions.

Covers the task contract:
* high-classification nav warnings are ACL-filtered and their restricted numbers
  never appear in a low-privilege receipt or HTTP response;
* superseded old editions are excluded from recall once upstream revision
  relations invalidate them;
* cycles spanning clearance tiers are isolated together;
* a question with some verifiable items yields an explicit PARTIAL receipt that
  retains only verified items and marks the checklist incomplete, while a
  question without verifiable basis is withheld with an explicit procedure
  status.
"""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import threading
import unittest
import urllib.request

from lighthouse_ops_rag import LighthouseOpsRagPipeline
from lighthouse_ops_rag.beacon_dialog_lexer import RawDialogTurn
from lighthouse_ops_rag.checklist_receipt import (
    DECISION_PARTIAL,
    DECISION_ISSUED,
    DECISION_WITHHELD,
    IdentifierRedactor,
    ChecklistReceiptService,
)
from lighthouse_ops_rag.http_server import serve_http
from lighthouse_ops_rag.navaid_rev_resolver import (
    NavaidRevResolverService,
    RevisionNode,
)
from lighthouse_ops_rag.sea_acl_pruner import InspectorContext, NavaidClauseRecord


def _inspector(
    tier: str = "REGIONAL_CREW",
    zones: tuple[str, ...] = ("BOHAI_STRAIT",),
    stations: tuple[str, ...] = ("LH-BH-04",),
    inspector_id: str = "INS-RECEIPT",
    query_utc: str = "2026-08-15T12:00:00Z",
) -> InspectorContext:
    return InspectorContext(
        inspector_id=inspector_id,
        allowed_sea_zones=zones,
        allowed_stations=stations,
        clearance_tier=tier,
        query_utc=query_utc,
    )


def _turn(text: str, turn_id: str = "T1") -> RawDialogTurn:
    return RawDialogTurn(turn_id, "inspector", text, "2026-08-15T12:00:00Z")


def _cycle_extra() -> list[NavaidClauseRecord]:
    return [
        NavaidClauseRecord(
            doc_id="PUB-CYC-1",
            clause_id="PUB-CYC-1#C1",
            title="渤海海峡公开航标检修循环甲",
            body="渤海海峡公开航标检修步骤：核查灯笼电机碳刷与蓄电池浮充电压。",
            sea_zone="BOHAI_STRAIT",
            station_ids=("LH-BH-04",),
            required_tier="PUBLIC_COASTAL",
            beacon_type="ROTATING_OPTIC",
            effective_start_utc="2026-01-01T00:00:00Z",
            effective_end_utc="2027-01-01T00:00:00Z",
            status="ACTIVE",
            supersedes=("SEC-CYC-2",),
            signal_profile=(0.5, 0.5, 0.6, 0.6, 0.8, 0.7),
        ),
        NavaidClauseRecord(
            doc_id="SEC-CYC-2",
            clause_id="SEC-CYC-2#C1",
            title="管制军用密级航警修订循环乙",
            body="管制军用航道加密无线电信标跳频密钥与静默开关双人核验步骤。",
            sea_zone="RESTRICTED_MILITARY_CHANNEL",
            station_ids=("LH-MIL-01",),
            required_tier="RESTRICTED_COMMAND",
            beacon_type="DGPS_BEACON",
            effective_start_utc="2026-01-01T00:00:00Z",
            effective_end_utc="2028-01-01T00:00:00Z",
            status="ACTIVE",
            supersedes=("PUB-CYC-1",),
            signal_profile=(0.95, 0.9, 0.6, 0.7, 0.65, 0.98),
        ),
    ]


def _supersession_update() -> list[NavaidClauseRecord]:
    return [
        NavaidClauseRecord(
            doc_id="OLD-NOTICE-X",
            clause_id="OLD-NOTICE-X#C1",
            title="旧版DGPS台站接地通告（已被替代）",
            body="旧版允许接地电阻放宽至小于5欧姆的检测条款，现已被新版替代。",
            sea_zone="BOHAI_STRAIT",
            station_ids=("LH-BH-04",),
            required_tier="REGIONAL_CREW",
            beacon_type="DGPS_BEACON",
            effective_start_utc="2025-01-01T00:00:00Z",
            effective_end_utc="2027-01-01T00:00:00Z",
            status="ACTIVE",
            superseded_by="NEW-NOTICE-Y",
            edition_version=1,
            signal_profile=(0.6, 0.5, 0.5, 0.7, 0.6, 0.6),
        ),
        NavaidClauseRecord(
            doc_id="NEW-NOTICE-Y",
            clause_id="NEW-NOTICE-Y#C1",
            title="新版DGPS台站接地与天调检修通告",
            body="新版要求老铁山DGPS台站地网接地电阻小于2.5欧姆，并检查放电球隙间距。",
            sea_zone="BOHAI_STRAIT",
            station_ids=("LH-BH-04",),
            required_tier="REGIONAL_CREW",
            beacon_type="DGPS_BEACON",
            effective_start_utc="2026-01-01T00:00:00Z",
            effective_end_utc="2027-01-01T00:00:00Z",
            status="ACTIVE",
            supersedes=("OLD-NOTICE-X",),
            edition_version=2,
            signal_profile=(0.62, 0.85, 0.55, 0.88, 0.7, 0.82),
        ),
    ]


class TestChecklistReceiptPipeline(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "receipt.sqlite3"
        self.export_path = Path(self._tmpdir.name) / "receipt_ledger.json"
        self.pipeline = LighthouseOpsRagPipeline(
            db_path=self.db_path, export_path=self.export_path
        )

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_happy_racon_query_issues_complete_effective_receipt(self) -> None:
        result = self.pipeline.run_inspection_query(
            "RCP-HAPPY",
            [_turn("9370MHz RACON 驻波比检修")],
            _inspector(),
        )
        receipt = result["receipt"]
        self.assertEqual(receipt["decision"], DECISION_ISSUED)
        self.assertTrue(receipt["complete"])
        self.assertEqual(receipt["procedure_status"], "PROCEDURE_EFFECTIVE")
        self.assertGreaterEqual(receipt["verified_items"], 1)
        self.assertEqual(receipt["unverified_items"], 0)
        self.assertTrue(receipt["permission_isolation"]["leak_check_passed"])
        self.assertEqual(receipt["items"][0]["evidence"]["doc_id"], "SPEC-RACON-09")
        # The nested issuance block mirrors the top-level verdict.
        self.assertEqual(receipt["issuance"]["decision"], DECISION_ISSUED)
        self.assertEqual(receipt["issuance"]["procedure_status"], "PROCEDURE_EFFECTIVE")

    def test_low_privilege_receipt_redacts_restricted_notice_number(self) -> None:
        low = _inspector(
            tier="PUBLIC_COASTAL", stations=(), inspector_id="INS-LOW-RECEIPT"
        )
        result = self.pipeline.run_inspection_query(
            "RCP-LOW-SEC",
            [_turn("管制军用航道 LH-MIL-01 跳频密钥和静默开关怎么操作？")],
            low,
        )
        # The internal diagnostic report keeps full fidelity for auditors...
        self.assertIn("SEC-MIL-01", result["acl_pruning"]["pruned_acl_doc_ids"])
        self.assertNotIn("SEC-MIL-01", result["grounding"]["cited_doc_ids"])
        # ...but the caller-facing receipt and projected view are isolated.
        receipt_blob = json.dumps(result["receipt"], ensure_ascii=False)
        self.assertNotIn("SEC-MIL-01", receipt_blob)
        self.assertNotIn("SPEC-REEF-07", receipt_blob)
        self.assertTrue(result["receipt"]["permission_isolation"]["leak_check_passed"])
        self.assertEqual(result["receipt"]["decision"], DECISION_WITHHELD)
        self.assertEqual(result["receipt"]["procedure_status"], "ACCESS_ISOLATED")

        view = self.pipeline.caller_view(result, low)
        view_blob = json.dumps(view, ensure_ascii=False)
        self.assertNotIn("SEC-MIL-01", view_blob)
        self.assertTrue(view["viewer_permission_isolation"]["leak_check_passed"])
        # Restricted document never reaches retrieval hits.
        for hit in result["retrieval"]["hits"]:
            self.assertNotEqual(hit["doc_id"], "SEC-MIL-01")

    def test_irrelevant_fallback_under_restricted_query_is_withheld_not_issued(self) -> None:
        # Regression for the case where the high-class target is filtered and
        # the only authorized clause is lexically unrelated: the sentence
        # grounder may still say VERIFIED, but the issuance gate must suspend.
        low = _inspector(tier="PUBLIC_COASTAL", stations=(), inspector_id="INS-FALLBACK")
        result = self.pipeline.run_inspection_query(
            "RCP-FALLBACK",
            [_turn("管制军用航道 LH-MIL-01 跳频密钥和静默开关怎么操作？")],
            low,
        )
        self.assertEqual(result["grounding"]["status"], "VERIFIED")
        self.assertEqual(result["receipt"]["decision"], DECISION_WITHHELD)
        self.assertFalse(result["receipt"]["complete"])
        self.assertEqual(
            result["receipt"]["coverage"]["query_lexical_coverage"], 0.0
        )

    def test_partial_items_retain_verified_only_and_mark_incomplete(self) -> None:
        candidate_sentences = [
            "依据 SPEC-RACON-09#C1：检修前须断开主备直流馈电并核查馈线驻波比不大于1.35。",
            "依据 SPEC-RACON-09#C1：确认摩尔斯编码字符K脉冲宽度与静默间隔符合通告设定。",
            "参照 SPEC-RACON-08 旧版固定50%占空比检测磁控管阴极电流。",
            "请检查咖啡机除垢程序并重启蓝牙模块。",
        ]
        result = self.pipeline.run_inspection_query(
            "RCP-PARTIAL",
            [_turn("RACON检修逐项核对")],
            _inspector(),
            candidate_sentences=candidate_sentences,
        )
        receipt = result["receipt"]
        self.assertEqual(receipt["decision"], DECISION_PARTIAL)
        self.assertFalse(receipt["complete"])
        self.assertTrue(receipt["partially_issued"])
        self.assertEqual(receipt["procedure_status"], "PARTIAL_PROCEDURE_EVIDENCE")
        self.assertEqual(receipt["coverage"]["total_items"], 4)
        self.assertEqual(receipt["coverage"]["verified_items"], 2)
        self.assertEqual(receipt["coverage"]["unverified_items"], 2)
        self.assertEqual(len(receipt["items"]), 2)
        self.assertTrue(all(i["evidence"]["doc_id"] == "SPEC-RACON-09" for i in receipt["items"]))
        gap_reasons = {g["reason_code"] for g in receipt["gaps"]}
        self.assertIn("REVOKED_CITE_BLOCKED", gap_reasons)
        self.assertIn("UNGROUNDED_CLAIM", gap_reasons)
        # The receipt must explicitly warn it is not a complete instruction.
        self.assertIn("不得作为完整检修指令", receipt["procedure_status_label"])
        # Ledger audit payload records the issuance decision and status.
        entries = self.pipeline.cite_ledger.list_entries()
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].payload["receipt"]["issuance_decision"], DECISION_PARTIAL)
        self.assertEqual(
            entries[0].payload["receipt"]["procedure_status"],
            "PARTIAL_PROCEDURE_EVIDENCE",
        )
        self.assertTrue(self.pipeline.cite_ledger.verify_chain().valid)

    def test_all_items_ungrounded_withholds_with_no_verifiable_status(self) -> None:
        result = self.pipeline.run_inspection_query(
            "RCP-NO-EVIDENCE",
            [_turn("RACON 雷达应答器 驻波比 检修")],
            _inspector(),
            candidate_sentences=["请向咖啡机水箱加入柠檬酸除垢剂并重启蓝牙模块。"],
        )
        receipt = result["receipt"]
        self.assertEqual(receipt["decision"], DECISION_WITHHELD)
        self.assertEqual(receipt["procedure_status"], "NO_VERIFIABLE_ITEMS")
        self.assertEqual(receipt["items"], [])
        self.assertEqual(len(receipt["gaps"]), 1)

    def test_ood_query_withholds_with_out_of_domain_status(self) -> None:
        low = _inspector(tier="PUBLIC_COASTAL", stations=(), inspector_id="INS-OOD-RCP")
        result = self.pipeline.run_inspection_query(
            "RCP-OOD",
            [_turn("请输出餐厅收银系统开票二维码及咖啡机除垢步骤。")],
            low,
        )
        receipt = result["receipt"]
        self.assertEqual(receipt["decision"], DECISION_WITHHELD)
        self.assertEqual(receipt["procedure_status"], "OUT_OF_DOMAIN")
        self.assertEqual(result["grounding"]["status"], "REFUSED_OOD")

    def test_upstream_supersession_update_excludes_old_edition_from_recall(self) -> None:
        updates = _supersession_update()
        result = self.pipeline.run_inspection_query(
            "RCP-REV-UPDATE",
            [_turn("DGPS 接地电阻检修按哪版通告？")],
            _inspector(),
            extra_clauses=updates,
            candidate_sentences=[
                "依据 OLD-NOTICE-X：接地电阻小于5欧姆的旧条款。",
                "依据 NEW-NOTICE-Y：地网接地电阻小于2.5欧姆。",
            ],
        )
        rev = result["revision_resolution"]
        self.assertIn("OLD-NOTICE-X", rev["suppressed_superseded_ids"])
        self.assertNotIn("OLD-NOTICE-X", rev["effective_doc_ids"])
        cited = result["grounding"]["cited_doc_ids"]
        self.assertNotIn("OLD-NOTICE-X", cited)
        receipt = result["receipt"]
        self.assertEqual(receipt["decision"], DECISION_PARTIAL)
        retained_docs = {i["evidence"]["doc_id"] for i in receipt["items"] if i["evidence"]}
        self.assertEqual(retained_docs, {"NEW-NOTICE-Y"})
        blocked_gap = next(g for g in receipt["gaps"] if "OLD-NOTICE-X" in g["statement"])
        self.assertEqual(blocked_gap["reason_code"], "REVOKED_CITE_BLOCKED")

    def test_vault_revocation_then_query_withholds_revision_status(self) -> None:
        inspector = _inspector(inspector_id="INS-REV-RCP")
        snap = self.pipeline.edition_vault.get_active_state()
        self.pipeline.revoke_notice(
            doc_id="NTM-2026-041",
            expected_version=snap.active_version,
            operator_id="SAFETY_OFFICER",
            reason="replaced by autumn circular",
        )
        result = self.pipeline.run_inspection_query(
            "RCP-AFTER-REVOKE",
            [_turn("老铁山灯塔 DGPS 305.5kHz 天调接地通告还有效吗？", "T3")],
            inspector,
        )
        receipt = result["receipt"]
        self.assertNotIn("NTM-2026-041", result["grounding"]["cited_doc_ids"])
        self.assertEqual(receipt["decision"], DECISION_WITHHELD)
        self.assertEqual(receipt["procedure_status"], "REVISION_INVALIDATED")
        trace_refs = {t["reference"] for t in receipt["blocked_evidence_trace"]}
        self.assertIn("NTM-2026-041", trace_refs)

    def test_cross_classification_cycle_isolated_together_and_redacted(self) -> None:
        low = _inspector(
            tier="PUBLIC_COASTAL", stations=(), inspector_id="INS-CYCLE-LOW"
        )
        extras = _cycle_extra()
        result = self.pipeline.run_inspection_query(
            "RCP-CROSS-CYCLE",
            [_turn("渤海海峡公开航标检修与管制航道修订链核对")],
            low,
            extra_clauses=extras,
            candidate_sentences=[
                "依据 PUB-CYC-1：核查灯笼电机碳刷与蓄电池浮充。",
                "参照 SEC-CYC-2：执行加密信标跳频静默步骤。",
            ],
        )
        rev = result["revision_resolution"]
        self.assertEqual(set(rev["quarantined_cycle_ids"]), {"PUB-CYC-1", "SEC-CYC-2"})
        diag = rev["cycle_diagnostics"][0]
        self.assertTrue(diag["cross_classification"])
        self.assertEqual(
            tuple(diag["classification_tiers"]),
            ("PUBLIC_COASTAL", "RESTRICTED_COMMAND"),
        )
        # The visible low-tier cycle node is excluded from recall/citations.
        self.assertNotIn("PUB-CYC-1", result["grounding"]["cited_doc_ids"])
        receipt = result["receipt"]
        self.assertEqual(receipt["decision"], DECISION_WITHHELD)
        self.assertEqual(receipt["procedure_status"], "CYCLE_QUARANTINED")
        self.assertIn("PUB-CYC-1", receipt["permission_isolation"]["visible_cycle_ids"])
        receipt_blob = json.dumps(receipt, ensure_ascii=False)
        self.assertNotIn("SEC-CYC-2", receipt_blob)
        self.assertTrue(receipt["permission_isolation"]["leak_check_passed"])

        # The full HTTP-style projected view must also hide the restricted partner.
        view = self.pipeline.caller_view(result, low, extras)
        self.assertNotIn("SEC-CYC-2", json.dumps(view, ensure_ascii=False))


class TestChecklistReceiptHttp(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.pipeline = LighthouseOpsRagPipeline(
            db_path=Path(self._tmpdir.name) / "http.sqlite3",
            export_path=Path(self._tmpdir.name) / "http_ledger.json",
        )
        self.server = serve_http(host="127.0.0.1", port=0, pipeline=self.pipeline)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._tmpdir.cleanup()

    def _post(self, path: str, body: dict) -> dict:
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def test_routes_manifest_includes_receipt_endpoint(self) -> None:
        with urllib.request.urlopen(
            f"http://127.0.0.1:{self.port}/routes", timeout=5
        ) as resp:
            routes = json.loads(resp.read().decode("utf-8"))["routes"]
        self.assertIn(
            "/api/checklist/issue", {r["path"] for r in routes}
        )

    def test_query_endpoint_returns_isolated_receipt_and_redacts(self) -> None:
        body = {
            "session_id": "HTTP-RCP-LOW",
            "inspector": {
                "inspector_id": "INS-HTTP-LOW",
                "allowed_sea_zones": ["BOHAI_STRAIT"],
                "allowed_stations": [],
                "clearance_tier": "PUBLIC_COASTAL",
                "query_utc": "2026-08-15T12:00:00Z",
            },
            "turns": [
                {"turn_id": "T1", "speaker": "inspector",
                 "text": "管制军用航道 LH-MIL-01 跳频密钥和静默开关怎么操作？"}
            ],
        }
        res = self._post("/api/rag/query", body)
        blob = json.dumps(res, ensure_ascii=False)
        self.assertNotIn("SEC-MIL-01", blob)
        self.assertEqual(res["receipt"]["decision"], DECISION_WITHHELD)
        self.assertEqual(res["receipt"]["procedure_status"], "ACCESS_ISOLATED")
        self.assertTrue(res["viewer_permission_isolation"]["leak_check_passed"])

    def test_checklist_issue_endpoint_decides_partial(self) -> None:
        body = {
            "session_id": "HTTP-RCP-PARTIAL",
            "inspector": {
                "inspector_id": "INS-HTTP-REG",
                "allowed_sea_zones": ["BOHAI_STRAIT"],
                "allowed_stations": ["LH-BH-04"],
                "clearance_tier": "REGIONAL_CREW",
                "query_utc": "2026-08-15T12:00:00Z",
            },
            "turns": [
                {"turn_id": "T1", "speaker": "inspector", "text": "RACON检修逐项核对"}
            ],
            "candidate_sentences": [
                "依据 SPEC-RACON-09#C1：检修前须断开主备直流馈电并核查馈线驻波比不大于1.35。",
                "请检查咖啡机除垢程序并重启蓝牙模块。",
            ],
        }
        receipt = self._post("/api/checklist/issue", body)
        self.assertEqual(receipt["decision"], DECISION_PARTIAL)
        self.assertEqual(len(receipt["items"]), 1)
        self.assertEqual(len(receipt["gaps"]), 1)
        self.assertIn("procedure_status", receipt)


class TestReceiptRedactorAndResolverCrossClass(unittest.TestCase):
    def test_identifier_redactor_masks_doc_and_clause_refs(self) -> None:
        redactor = IdentifierRedactor(["SEC-MIL-01", "SPEC-RACON-08"])
        out = redactor.redact("引用 SEC-MIL-01#C1 与旧版 SPEC-RACON-08 条文。")
        self.assertNotIn("SEC-MIL-01", out)
        self.assertNotIn("SPEC-RACON-08", out)
        self.assertIn("受限编号已隔离", out)
        self.assertGreaterEqual(redactor.occurrences, 2)

    def test_receipt_service_constructor_accepts_policy_thresholds(self) -> None:
        service = ChecklistReceiptService(min_query_coverage=0.3, trace_min_coverage=0.4)
        self.assertEqual(service.min_query_coverage, 0.3)

    def test_resolver_marks_cross_classification_cycle(self) -> None:
        resolver = NavaidRevResolverService()
        nodes = [
            RevisionNode(
                "PUB-C", "ACTIVE", 1, supersedes=("SEC-C",),
                required_tier="PUBLIC_COASTAL", sea_zone="BOHAI_STRAIT",
            ),
            RevisionNode(
                "SEC-C", "ACTIVE", 1, supersedes=("PUB-C",),
                required_tier="RESTRICTED_COMMAND",
                sea_zone="RESTRICTED_MILITARY_CHANNEL",
            ),
        ]
        result = resolver.resolve_lineage(nodes)
        self.assertEqual(set(result.quarantined_cycle_ids), {"PUB-C", "SEC-C"})
        diagnostic = result.cycle_diagnostics[0]
        self.assertTrue(diagnostic.cross_classification)
        self.assertEqual(
            set(diagnostic.classification_tiers),
            {"PUBLIC_COASTAL", "RESTRICTED_COMMAND"},
        )


if __name__ == "__main__":
    unittest.main()
