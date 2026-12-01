"""风险记录领域服务：接收扫描结果、触发修正建议生成、支持按合同和风险等级查询。

风险记录保留 ``_scan_id`` / ``_scan_request_id`` / ``_scan_snapshot_id``，
法务按扫描报告对应的规则命中快照取回待处置条目，不会误领其他轮次的记录。
"""
from __future__ import annotations

from typing import Any

from app.services.base import BaseModuleService
from app.store import store


class RiskEntryService(BaseModuleService):
    MODULE = "risk_entry"
    ENTITY = "风险条目"
    OPERATION_TERM = "登记风险"
    LIST_FIELDS = ["风险类型", "涉及条款", "严重程度", "处置状态", "登记编号", "负责人", "生效版本", "备注说明"]
    REQUIRED_FIELDS = ["风险类型", "涉及条款", "严重程度"]
    STATUS_ORDER = ["草稿", "待确认", "已确认", "已撤回"]
    ACTION_RULES = {"登记风险": "已确认", "提交确认": "待确认", "撤回记录": "已撤回"}
    NEGATIVE_ACTIONS = ["撤回记录"]

    def query_by_contract(self, contract_name: str) -> list[dict[str, Any]]:

        """按合同名称查询关联的所有风险记录。"""
        rows = store.rows(self.MODULE)
        return [
            row for row in rows
            if contract_name in str(row.get("涉及条款", ""))
        ]

    def query_by_risk_level(self, risk_level: str) -> list[dict[str, Any]]:
        """按风险等级查询风险记录。"""
        rows = store.rows(self.MODULE)
        return [
            row for row in rows
            if row.get("严重程度") == risk_level
        ]

    def query_by_scan(self, scan_id: int) -> list[dict[str, Any]]:
        """取回某次扫描实际生成的风险记录。"""
        return [
            row for row in store.rows(self.MODULE)
            if row.get("_scan_id") == scan_id
        ]

    def query_by_snapshot(self, snapshot_id: str) -> list[dict[str, Any]]:
        """按扫描报告对应的规则命中快照取回风险记录。"""
        return [
            row for row in store.rows(self.MODULE)
            if row.get("_scan_snapshot_id") == snapshot_id
        ]

    def get_risk_statistics(self) -> dict[str, Any]:
        """返回风险统计汇总：按等级和处置状态分组。"""
        rows = store.rows(self.MODULE)
        by_level = {"高风险": 0, "中风险": 0, "低风险": 0}
        by_disposal: dict[str, int] = {}
        for row in rows:
            level = row.get("严重程度", "")
            if level in by_level:
                by_level[level] += 1
            disposal = row.get("处置状态", "未处置")
            by_disposal[disposal] = by_disposal.get(disposal, 0) + 1

        return {
            "total": len(rows),
            "by_level": by_level,
            "by_disposal": by_disposal,
            "pending": sum(1 for row in rows if row.get("pending")),
            "abnormal": sum(1 for row in rows if row.get("abnormal")),
        }

    def run_action(self, entry_id: int, action: str) -> tuple[dict[str, Any] | None, str]:
        """重写以支持在 edit 上下文外执行跨模块操作。"""
        with store.edit(self.MODULE):
            entry, msg = self._run_action(entry_id, action)
        # 在 edit 上下文外创建跨模块记录
        if entry and action == "登记风险":
            self._create_replacement_suggestion(entry)
        return entry, msg

    def _run_action(self, entry_id: int, action: str) -> tuple[dict[str, Any] | None, str]:
        entry = store.find(self.MODULE, entry_id)
        if entry is None:
            return super()._run_action(entry_id, action)
        if action == "登记风险":
            snapshot_id = entry.get("_scan_snapshot_id")
            scan_id = entry.get("_scan_id")
            if snapshot_id:
                report = store.find("clause_scanner", int(scan_id or 0))
                if report is None or report.get("_scan_snapshot", {}).get("snapshot_id") != snapshot_id:
                    return None, (
                        f"风险条目 {entry.get('登记编号', entry_id)} 不属于可处置的扫描轮次，"
                        "请按报告对应的规则命中快照重新领取"
                    )
        return super()._run_action(entry_id, action)

    def _create_replacement_suggestion(self, risk_entry: dict[str, Any]) -> None:
        """根据风险记录生成修正建议。"""
        resolution = risk_entry.get("_resolution", "")
        note = risk_entry.get("备注说明", "")

        with store.edit("replacement"):
            repl_rows = store.rows("replacement")
            max_id = max((int(row.get("id", 0)) for row in repl_rows), default=0) + 1

            repl_record = {
                "id": max_id,
                "原文摘录": str(risk_entry.get("涉及条款", "")),
                "风险说明": f"风险类型：{risk_entry.get('风险类型', '')}，严重程度：{risk_entry.get('严重程度', '')}",
                "修正方案": resolution or "请根据风险提示调整相关条款",
                "增补条款": "",
                "登记编号": f"REPL-{max_id:04d}",
                "负责人": risk_entry.get("负责人", "系统自动"),
                "生效版本": risk_entry.get("生效版本", ""),
                "备注说明": f"基于风险记录 {risk_entry.get('登记编号', '')} 自动生成\n{note}",
                "status": "草稿",
                "pending": True,
                "abnormal": risk_entry.get("严重程度") == "高风险",
                "_risk_id": risk_entry.get("id"),
                "_linked_risk": risk_entry.get("登记编号", ""),
                "_scan_snapshot_id": risk_entry.get("_scan_snapshot_id"),
            }
            repl_rows.append(repl_record)
