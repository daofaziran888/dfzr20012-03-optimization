"""条款扫描领域服务：一次扫描只做一次完整推断。

扫描开始时先固定一份「实际生效规则」快照，报告的风险等级、命中条数、
风险记录和回执全部由同一份快照的同一批命中产生，避免报告生成与风险回传
之间规则启停变化导致两边不一致。

扫描报告保存 ``_scan_snapshot``（规则快照）、``_scan_findings``（命中明细）
和 ``_scan_receipt``（首次回执）。同一请求再次提交时直接取回原回执，不再
执行匹配，也不会新增风险待办。
"""
from __future__ import annotations

import hashlib
import re
from typing import Any

from app.services.base import BaseModuleService
from app.services.rule_engine import (
    build_rule_snapshot,
    calculate_overall_risk,
    get_effective_rules,
    scan_clause,
)
from app.store import store

# 已经生成过报告的「扫描结果」文本，不再当作条款正文重复匹配。
_SUMMARY_PATTERN = re.compile(r"^共发现\s*\d+\s*项风险$")


class ClauseScannerService(BaseModuleService):
    MODULE = "clause_scanner"
    ENTITY = "扫描报告"
    OPERATION_TERM = "确认扫描"
    LIST_FIELDS = ["被扫合同", "扫描范围", "扫描结果", "风险等级", "登记编号", "负责人", "生效版本", "备注说明"]
    REQUIRED_FIELDS = ["被扫合同", "扫描范围", "扫描结果"]
    STATUS_ORDER = ["草稿", "待确认", "已确认", "已撤回"]
    ACTION_RULES = {"确认扫描": "已确认", "提交确认": "待确认", "撤回记录": "已撤回"}
    NEGATIVE_ACTIONS = ["撤回记录"]

    # ------------------------------------------------------------------
    # 登记入口：表单里「扫描结果」若是条款正文，走一次完整扫描推断
    # ------------------------------------------------------------------
    def create_entry(self, values: dict[str, Any]) -> tuple[dict[str, Any] | None, list[str]]:
        clause_text = str(values.get("扫描结果") or "").strip()
        if not self._is_clause_text(clause_text):
            with store.edit(self.MODULE):
                return self._create_entry(values)

        missing = [
            field for field in self.REQUIRED_FIELDS
            if not str(values.get(field) or "").strip()
        ]
        if missing:
            return None, missing

        request_id = (
            values.get("请求编号")
            or values.get("request_id")
            or values.get("_request_id")
        )
        entry, _receipt, _replayed = self._execute_scan(
            contract_name=str(values.get("被扫合同") or ""),
            clause_text=clause_text,
            scan_range=str(values.get("扫描范围") or "全部条款"),
            extra=values,
            request_id=str(request_id) if request_id else None,
        )
        return entry, []

    def _create_entry(self, values: dict[str, Any]) -> tuple[dict[str, Any] | None, list[str]]:
        """不包含条款正文时按普通记录登记（不再触发规则匹配）。"""
        return super()._create_entry(values)

    # ------------------------------------------------------------------
    # 扫描主流程
    # ------------------------------------------------------------------
    def scan_contract(
        self,
        contract_name: str,
        clause_text: str,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        """对指定合同执行一次条款扫描，返回扫描回执。

        同一 ``request_id``（未提供时用「合同名 + 条款正文」生成）再次调用
        会直接返回首次回执，不会重新匹配或新增风险待办。若要在规则变更后
        对相同条款做一次新扫描，请传入新的 ``request_id``。
        """
        _entry, receipt, replayed = self._execute_scan(
            contract_name=contract_name,
            clause_text=clause_text,
            scan_range="全部条款",
            request_id=request_id,
        )
        result = dict(receipt)
        result["replayed"] = replayed
        return result

    def _execute_scan(
        self,
        *,
        contract_name: str,
        clause_text: str,
        scan_range: str,
        extra: dict[str, Any] | None = None,
        request_id: str | None = None,
    ) -> tuple[dict[str, Any], dict[str, Any], bool]:
        request_key = request_id or self._content_request_id(contract_name, clause_text)

        existing = self._find_completed_scan(request_key)
        if existing is not None:
            receipt = dict(existing.get("_scan_receipt") or {})
            receipt["replayed"] = True
            return existing, receipt, True

        # —— 单次推断：规则快照、命中、汇总都只算这一遍 ——
        rules = get_effective_rules()
        extra = extra or {}
        rows = store.rows(self.MODULE)
        scan_id = max((int(row.get("id", 0)) for row in rows), default=0) + 1
        snapshot = build_rule_snapshot(rules, scan_id)
        findings = scan_clause(clause_text, rules)
        risk_summary = calculate_overall_risk(findings)

        # 先用同一批命中写风险记录，风险条目与报告绑定同一快照。
        risk_entry_ids = self._auto_create_risk_entries(
            contract_name=contract_name,
            scan_id=scan_id,
            findings=findings,
            snapshot=snapshot,
            request_key=request_key,
        )

        receipt: dict[str, Any] = {
            "scan_id": scan_id,
            "contract_name": contract_name,
            "request_id": request_key,
            "risk_summary": risk_summary,
            "findings_count": len(findings),
            "findings": findings,
            "enabled_rules_count": snapshot["rule_count"],
            "rule_snapshot": snapshot,
            "risk_entry_ids": risk_entry_ids,
        }

        entry = {
            "id": scan_id,
            "status": self.STATUS_ORDER[0],
            "pending": True,
            "abnormal": False,
            "被扫合同": contract_name,
            "扫描范围": scan_range,
            "扫描结果": f"共发现{len(findings)}项风险",
            "风险等级": risk_summary["overall_risk"],
            "登记编号": str(extra.get("登记编号") or f"CLAU-{scan_id:04d}"),
            "负责人": str(extra.get("负责人") or "系统自动"),
            "生效版本": snapshot["snapshot_id"],
            "备注说明": (
                f"扫描完成：高风险{risk_summary['high_count']}项、"
                f"中风险{risk_summary['medium_count']}项、"
                f"低风险{risk_summary['low_count']}项"
            ),
            # 实际用到的规则组合与命中明细，供报告刷新和按快照处置
            "_scan_request_id": request_key,
            "_scan_snapshot": snapshot,
            "_scan_findings": findings,
            "_scan_summary": risk_summary,
            "_scan_risk_ids": risk_entry_ids,
            "_scan_receipt": receipt,
        }

        with store.edit(self.MODULE):
            store.rows(self.MODULE).append(entry)
            stored = store.find(self.MODULE, scan_id)

        # 回执里带上与报告一致的可见字段，便于调用方逐项核对。
        receipt["风险等级"] = stored.get("风险等级")
        receipt["扫描结果"] = stored.get("扫描结果")
        receipt["生效版本"] = stored.get("生效版本")
        return stored, receipt, False

    # ------------------------------------------------------------------
    # 幂等：同一请求取回原回执
    # ------------------------------------------------------------------
    @staticmethod
    def _content_request_id(contract_name: str, clause_text: str) -> str:
        digest = hashlib.sha256(
            f"{contract_name}\n{clause_text}".encode("utf-8")
        ).hexdigest()[:12]
        return f"scan-{digest}"

    def _find_completed_scan(self, request_key: str) -> dict[str, Any] | None:
        return next(
            (
                row for row in store.rows(self.MODULE)
                if row.get("_scan_request_id") == request_key
                and row.get("_scan_receipt")
            ),
            None,
        )

    @staticmethod
    def _is_clause_text(text: str) -> bool:
        if not text or text == "—":
            return False
        return not _SUMMARY_PATTERN.match(text)

    # ------------------------------------------------------------------
    # 风险记录写入：与报告共用同一份命中
    # ------------------------------------------------------------------
    def _auto_create_risk_entries(
        self,
        *,
        contract_name: str,
        scan_id: int,
        findings: list[dict[str, Any]],
        snapshot: dict[str, Any],
        request_key: str,
    ) -> list[int]:
        """把本次扫描的每项命中写成风险记录，并回传记录 id。"""
        snapshot_id = snapshot["snapshot_id"]
        risk_ids: list[int] = []
        with store.edit("risk_entry"):
            risk_rows = store.rows("risk_entry")
            max_id = max((int(row.get("id", 0)) for row in risk_rows), default=0)

            for finding in findings:
                max_id += 1
                risk_ids.append(max_id)
                risk_record = {
                    "id": max_id,
                    "风险类型": finding["rule_name"],
                    "涉及条款": contract_name,
                    "严重程度": finding["risk_level"],
                    "处置状态": "待处置",
                    "登记编号": f"RISK-{max_id:04d}",
                    "负责人": "系统自动",
                    "生效版本": snapshot_id,
                    "备注说明": f"扫描发现：{finding['suggestion'][:50]}...",
                    "status": "草稿",
                    "pending": True,
                    "abnormal": finding["risk_level"] == "高风险",
                    "_scan_id": scan_id,
                    "_scan_request_id": request_key,
                    "_scan_snapshot_id": snapshot_id,
                    "_rule_id": finding["rule_id"],
                    "_resolution": finding["resolution"],
                }
                risk_rows.append(risk_record)
        return risk_ids
