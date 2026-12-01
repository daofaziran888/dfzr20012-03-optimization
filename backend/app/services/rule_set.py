"""审查规则领域服务：管理审查规则配置，提供规则导入导出、启用禁用和扫描联动。

审查规则模块是规则启停的唯一权威：``toggle_rule`` 只改这里的「已确认」
状态，扫描通过 ``get_effective_rule_ids`` 消费这里的生效范围，引擎内置
规则本身的 ``enabled`` 字段只作为尚未导入时的默认值。
"""
from __future__ import annotations

from typing import Any

from app.services.base import BaseModuleService
from app.services.rule_engine import RULES, get_effective_rules, rule_engine_id
from app.store import store


class RuleSetService(BaseModuleService):
    MODULE = "rule_set"
    ENTITY = "规则"
    OPERATION_TERM = "启用规则"
    LIST_FIELDS = ["规则名称", "适用情形", "触发条件", "建议方案", "登记编号", "负责人", "生效版本", "备注说明"]
    REQUIRED_FIELDS = ["规则名称", "适用情形", "触发条件"]
    STATUS_ORDER = ["草稿", "待确认", "已确认", "已撤回"]
    ACTION_RULES = {"启用规则": "已确认", "确认启用": "已确认", "提交确认": "待确认", "撤回记录": "已撤回"}
    NEGATIVE_ACTIONS = ["撤回记录"]

    def import_builtin_rules(self) -> dict[str, Any]:
        """将内置规则引擎中的规则导入到审查规则模块。

        已按引擎规则 ID 导入过的规则不会重复追加，避免同一规则留下多条
        启停记录让生效范围难以判断。
        """
        with store.edit(self.MODULE):
            existing = store.rows(self.MODULE)
            imported_ids = {
                rule_engine_id(row) for row in existing if rule_engine_id(row)
            }
            max_id = max((int(row.get("id", 0)) for row in existing), default=0)
            imported_count = 0

            for rule in RULES:
                if rule["id"] in imported_ids:
                    continue
                max_id += 1
                existing.append({
                    "id": max_id,
                    "规则名称": rule["name"],
                    "适用情形": rule["category"],
                    "触发条件": "、".join(rule["keywords"]),
                    "建议方案": rule["suggestion"],
                    "登记编号": f"RULE-{max_id:04d}",
                    "负责人": "系统导入",
                    "生效版本": f"v{rule['id']}",
                    "备注说明": f"风险等级：{rule['risk_level']}，引擎规则ID：{rule['id']}",
                    "引擎规则ID": rule["id"],
                    "status": "已确认" if rule["enabled"] else "草稿",
                    "pending": not rule["enabled"],
                    "abnormal": False,
                })
                imported_count += 1

        return {"imported": imported_count, "total_rules": len(RULES)}

    def get_enabled_rule_names(self) -> list[str]:
        """返回所有已启用规则的名称列表，供扫描引擎参考。"""
        return self.get_effective_rule_names()

    def get_effective_rule_ids(self) -> list[str]:
        """返回审查规则模块当前生效的引擎规则 ID 列表。"""
        return [rule["id"] for rule in get_effective_rules()]

    def get_effective_rule_names(self) -> list[str]:
        """返回当前生效规则名称列表。"""
        return [rule["name"] for rule in get_effective_rules()]

    def toggle_rule(self, rule_id: int, enabled: bool) -> dict[str, Any] | None:
        """启用或禁用规则。

        只修改审查规则模块的生效状态；扫描侧在每次开始时读取生效范围，
        因此这里的变化只影响之后提交的扫描，不会改写进行中扫描已固定的
        规则快照。若同一引擎规则存在多条记录（历史导入与种子数据并存），
        一并切换，避免残留副本让规则仍然生效。
        """
        with store.edit(self.MODULE):
            entry = store.find(self.MODULE, rule_id)
            if entry is None:
                return None
            engine_id = rule_engine_id(entry)
            for row in store.rows(self.MODULE):
                if row is entry or (engine_id and rule_engine_id(row) == engine_id):
                    row["status"] = "已确认" if enabled else "草稿"
                    row["pending"] = not enabled
                    row["abnormal"] = False
            return entry

    def set_rule_enabled_by_engine_id(self, engine_id: str, enabled: bool) -> dict[str, Any] | None:
        """按引擎规则 ID 切换启停，便于按 R008 这类编号定位规则。"""
        toggled = None
        with store.edit(self.MODULE):
            for row in store.rows(self.MODULE):
                if rule_engine_id(row) == engine_id:
                    row["status"] = "已确认" if enabled else "草稿"
                    row["pending"] = not enabled
                    row["abnormal"] = False
                    toggled = toggled or row
            return toggled
