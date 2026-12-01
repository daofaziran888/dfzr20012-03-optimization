"""合同风险条款审查台 - 业务测试

覆盖：合同→扫描→风险识别→建议生成完整链路、规则匹配有效性、
审批→签章流转、版本比对.
"""
from __future__ import annotations

import os
import pytest

os.environ["WORKBENCH_DB"] = "runtime/test_workbench.sqlite3"

pytestmark = pytest.mark.usefixtures("clean_db")


# ============================================================
# 测试 1：合同→扫描→风险识别→建议生成 完整链路
# ============================================================
def test_full_review_pipeline():
    from app.services.contract import ContractService
    from app.services.clause_scanner import ClauseScannerService
    from app.services.risk_entry import RiskEntryService
    from app.services.rule_set import RuleSetService
    from app.store import store

    rule_svc = RuleSetService()
    rule_svc.import_builtin_rules()
    enabled = rule_svc.get_enabled_rule_names()
    assert len(enabled) > 10, f"应有>10条规则, 实际{len(enabled)}"

    contract_svc = ContractService()
    entry, missing = contract_svc.create_entry({
        "合同名称": "测试软件外包合同", "签约主体": "测试科技有限公司",
        "合同金额": 500000, "签署日期": "2026-10-01",
    })
    assert entry is not None, f"创建失败: {missing}"
    assert entry["status"] == "草稿"

    updated, msg = contract_svc.run_action(entry["id"], "登记合同")
    assert updated is not None, f"确认失败: {msg}"

    clause = """第1条 违约责任：违约金为合同总额50%赔偿包括直接间接预期利益损失.
第2条 知识产权：归属尚未明确约定.
第3条 保密义务：无限期保密.
第4条 合同解除：甲方可随时单方解除不承担违约责任."""

    scanner = ClauseScannerService()
    result = scanner.scan_contract("测试软件外包合同", clause)
    assert result is not None
    assert result["findings_count"] > 0, f"应发现风险, 实际: {result['findings_count']}"

    risk_svc = RiskEntryService()
    high_risks = risk_svc.query_by_risk_level("高风险")
    assert len(high_risks) >= 1, f"应有高风险记录, 实际: {len(high_risks)}"

    all_risks = risk_svc.query_by_contract("测试软件外包合同")
    assert len(all_risks) > 0, f"应有扫描产生的风险记录, 实际: {len(all_risks)}"

    if all_risks:
        first = all_risks[0]
        updated2, msg2 = risk_svc.run_action(first["id"], "登记风险")
        assert updated2 is not None, f"风险确认失败: {msg2}"
        repl_rows = store.rows("replacement")
        linked = [r for r in repl_rows if r.get("_risk_id") == first["id"]]
        assert len(linked) >= 1, "风险确认应自动生成修正建议"


# ============================================================
# 测试 2-4：关键词匹配
# ============================================================
def test_keyword_match_penalty():
    from app.services.rule_engine import scan_clause
    findings = scan_clause("违约金金额为合同总额的50%")
    penalty = [f for f in findings if "违约金" in f["rule_name"]]
    assert len(penalty) >= 1


def test_keyword_match_ip():
    from app.services.rule_engine import scan_clause
    findings = scan_clause("知识产权归属尚未明确约定")
    ip = [f for f in findings if "知识产权" in f["rule_name"]]
    assert len(ip) >= 1


def test_keyword_match_confidential():
    from app.services.rule_engine import scan_clause
    findings = scan_clause("双方承担无限期保密义务,保密信息包括一切信息")
    conf = [f for f in findings if "保密" in f["rule_name"]]
    assert len(conf) >= 1


# ============================================================
# 测试 5-6：正则模式匹配
# ============================================================
def test_pattern_match_penalty():
    from app.services.rule_engine import scan_clause
    findings = scan_clause("违约金超过合同总金额的百分之三十实际损失难以计算")
    penalty = [f for f in findings if f["rule_id"] == "R001"]
    assert len(penalty) >= 1


def test_pattern_match_unilateral():
    from app.services.rule_engine import scan_clause
    findings = scan_clause("甲方有权根据业务需求随时单方解除本合同")
    uni = [f for f in findings if "解约" in f["rule_name"] or "解除" in f["rule_name"]]
    assert len(uni) >= 1


# ============================================================
# 测试 7：风险等级计算
# ============================================================
def test_risk_level_calculation():
    from app.services.rule_engine import calculate_overall_risk

    findings = [
        {"risk_level": "高风险", "risk_category": "责任条款"},
        {"risk_level": "高风险", "risk_category": "知识产权"},
        {"risk_level": "高风险", "risk_category": "担保条款"},
        {"risk_level": "中风险", "risk_category": "保密条款"},
        {"risk_level": "中风险", "risk_category": "争议解决"},
    ]
    r = calculate_overall_risk(findings)
    assert r["overall_risk"] == "高风险"
    assert r["risk_score"] == 13
    assert r["high_count"] == 3

    f2 = [{"risk_level": "高风险", "risk_category": "责任条款"},
          {"risk_level": "中风险", "risk_category": "保密条款"}]
    assert calculate_overall_risk(f2)["overall_risk"] == "中风险"

    f3 = [{"risk_level": "低风险", "risk_category": "程序条款"}]
    assert calculate_overall_risk(f3)["overall_risk"] == "低风险"

    r4 = calculate_overall_risk([])
    assert r4["overall_risk"] == "无风险"
    assert r4["risk_score"] == 0


# ============================================================
# 测试 8：审批→签章流转
# ============================================================
def test_approval_triggers_stamp():
    from app.services.contract import ContractService
    from app.services.clause_scanner import ClauseScannerService
    from app.services.risk_entry import RiskEntryService
    from app.services.replacement import ReplacementService
    from app.services.approval import ApprovalService
    from app.services.rule_set import RuleSetService
    from app.store import store

    RuleSetService().import_builtin_rules()
    ContractService().create_entry({
        "合同名称": "审批签章测试合同", "签约主体": "测试公司", "合同金额": 300000,
    })

    scanner = ClauseScannerService()
    scanner.scan_contract("审批签章测试合同",
                          "违约金过高超过总额百分之五十.甲方可随时单方解除合同.")

    risk_svc = RiskEntryService()
    risks = risk_svc.query_by_contract("审批签章测试合同")
    assert len(risks) > 0, f"扫描应产生风险记录, 实际: {len(risks)}"

    risk_svc.run_action(risks[0]["id"], "登记风险")

    repl_rows = store.rows("replacement")
    linked_repl = [r for r in repl_rows if r.get("_risk_id") == risks[0]["id"]]
    assert len(linked_repl) > 0, "应有修正建议"

    repl_svc = ReplacementService()
    repl_svc.run_action(linked_repl[0]["id"], "采纳建议")

    approval_rows = store.rows("approval")
    linked_apvr = [a for a in approval_rows if a.get("_replacement_id") == linked_repl[0]["id"]]
    assert len(linked_apvr) >= 1, "应有审批节点"

    ApprovalService().run_action(linked_apvr[0]["id"], "审批通过")

    stamp_rows = store.rows("stamp")
    linked_stamp = [s for s in stamp_rows if s.get("_approval_id") == linked_apvr[0]["id"]]
    assert len(linked_stamp) >= 1, "应有签章记录"
    assert linked_stamp[0]["签章类型"] == "合同专用章"


# ============================================================
# 测试 9：版本比对
# ============================================================
def test_version_compare():
    from app.services.compare import CompareService
    result = CompareService().compare_contracts(1, 3)
    assert result is not None
    assert "error" not in result
    assert result["diff_count"] > 0
    assert len(result["diffs"]) > 0
    assert result["base_contract"]["id"] == 1
    assert result["compare_contract"]["id"] == 3
    for d in result["diffs"]:
        assert d["base_value"] != d["compare_value"]


# ============================================================
# 测试 10：比对历史
# ============================================================
def test_compare_history():
    from app.services.compare import CompareService
    CompareService().compare_contracts(1, 2)
    history = CompareService().get_compare_history(1)
    assert len(history) >= 1
    assert "合同#1" in str(history[0].get("基准版本", ""))


# ============================================================
# 测试 11：模板→合同创建
# ============================================================
def test_template_to_contract():
    from app.services.template import TemplateService
    tmpl_svc = TemplateService()
    active = tmpl_svc.get_active_templates()
    assert len(active) >= 1, f"应有启用的模板, 实际: {len(active)}"

    contract = tmpl_svc.create_contract_from_template(
        active[0]["id"], "模板测试合同", "模板测试公司", 200000)
    assert contract is not None
    assert contract["status"] == "已确认"


# ============================================================
# 测试 12：规则导入
# ============================================================
def test_rule_import():
    from app.services.rule_set import RuleSetService
    from app.store import store

    rule_svc = RuleSetService()
    with store.edit("rule_set"):
        rows = store.rows("rule_set")
        rows.clear()

    result = rule_svc.import_builtin_rules()
    assert result["imported"] >= 18, f"应导入>=18条, 实际: {result['imported']}"
    assert len(store.rows("rule_set")) >= 18, f"数据库应有>=18条, 实际: {len(store.rows('rule_set'))}"
    enabled = rule_svc.get_enabled_rule_names()
    assert len(enabled) >= 15, f"应有>=15条启用规则, 实际: {len(enabled)}"


# ============================================================
# 测试 13：风险统计
# ============================================================
def test_risk_statistics():
    from app.services.risk_entry import RiskEntryService
    stats = RiskEntryService().get_risk_statistics()
    assert stats["total"] >= 5
    assert stats["by_level"]["高风险"] >= 3
    assert stats["by_level"]["中风险"] >= 1


# ============================================================
# 测试 14：扫描自动创建风险记录
# ============================================================
def test_scan_auto_creates_risk_entries():
    from app.services.clause_scanner import ClauseScannerService
    from app.services.rule_set import RuleSetService
    from app.services.risk_entry import RiskEntryService

    RuleSetService().import_builtin_rules()
    scanner = ClauseScannerService()
    scanner.scan_contract("自动测试合同",
                          "违约金超过百分之五十.知识产权归属未定.甲方可随时单方解除合同.")
    risks = RiskEntryService().query_by_contract("自动测试合同")
    assert len(risks) >= 1, f"扫描应创建风险记录, 实际: {len(risks)}"


# ============================================================
# 测试 15：无风险条款
# ============================================================
def test_no_risk_clause():
    from app.services.rule_engine import scan_clause, calculate_overall_risk
    findings = scan_clause("本合同由甲乙双方自愿签订合同期限为一年.")
    r = calculate_overall_risk(findings)
    assert r["overall_risk"] in ("无风险", "低风险")


# ============================================================
# 测试 16：高风险合同评估
# ============================================================
def test_high_risk_contract_assessment():
    from app.services.rule_engine import scan_clause, calculate_overall_risk
    clause = """第1条:违约金为合同总额50%赔偿全部直接和间接损失.
第2条:知识产权归属尚未明确约定.
第3条:保密义务无限期且范围不限.
第4条:甲方有权随意单方解除合同且不承担责任.
第5条:未要求提供任何形式担保."""
    findings = scan_clause(clause)
    r = calculate_overall_risk(findings)
    assert r["overall_risk"] == "高风险", f"应为高风险, 实际: {r['overall_risk']}"
    assert r["high_count"] >= 3
    assert r["risk_score"] >= 9

# ============================================================
# 测试 17：一次扫描只做一次推断，报告与风险记录同源
# ============================================================
def test_scan_report_and_risks_share_one_inference():
    from app.services.clause_scanner import ClauseScannerService
    from app.services.rule_engine import calculate_overall_risk
    from app.services.rule_set import RuleSetService
    from app.store import store

    RuleSetService().import_builtin_rules()
    clause = ("第5条 交付与解除：乙方应于2026年12月31日前交付，交付标准未约定。"
              "甲方有权根据自身业务需要随时单方解除本合同，无需说明理由。")

    result = ClauseScannerService().scan_contract("同源推断合同", clause)
    stored = store.find("clause_scanner", result["scan_id"])
    findings = stored["_scan_findings"]
    summary = calculate_overall_risk(findings)

    assert result["findings_count"] == len(findings) == 2
    assert stored["风险等级"] == summary["overall_risk"] == result["risk_summary"]["overall_risk"]
    assert stored["扫描结果"] == f"共发现{len(findings)}项风险"
    assert {f["rule_id"] for f in findings} == {"R007", "R008"}

    # 风险记录与报告来自同一批命中，条数和规则同时对齐。
    risks = [row for row in store.rows("risk_entry") if row.get("_scan_id") == result["scan_id"]]
    assert len(risks) == result["findings_count"]
    assert sorted(r["_rule_id"] for r in risks) == sorted(f["rule_id"] for f in findings)
    assert all(r["_scan_snapshot_id"] == result["rule_snapshot"]["snapshot_id"] for r in risks)


# ============================================================
# 测试 18：扫描进行中停用规则，报告刷新与回执保持一致
# ============================================================
def test_rule_toggle_mid_scan_keeps_report_and_receipt_consistent():
    from app.services.clause_scanner import ClauseScannerService
    from app.services.rule_engine import build_rule_snapshot, get_effective_rules, scan_clause
    from app.services.rule_set import RuleSetService
    from app.store import store

    import app.services.clause_scanner as scanner_module

    RuleSetService().import_builtin_rules()
    clause = ("第5条 交付与解除：乙方应于2026年12月31日前交付，交付标准未约定。"
              "甲方有权根据自身业务需要随时单方解除本合同，无需说明理由。")

    original_scan = scanner_module.scan_clause
    calls = {"n": 0}

    def toggling_scan(text, rules=None):
        calls["n"] += 1
        # 第一次推断已经拿到规则快照后，管理员在报告生成期间停用 R008。
        if calls["n"] == 1:
            RuleSetService().set_rule_enabled_by_engine_id("R008", False)
        return original_scan(text, rules)

    scanner_module.scan_clause = toggling_scan
    try:
        result = ClauseScannerService().scan_contract("停用测试合同", clause)
    finally:
        scanner_module.scan_clause = original_scan

    stored = store.find("clause_scanner", result["scan_id"])
    assert "R008" in result["rule_snapshot"]["rule_ids"]
    assert "R008" in stored["_scan_snapshot"]["rule_ids"]
    assert stored["风险等级"] == result["risk_summary"]["overall_risk"]
    assert stored["扫描结果"] == result["扫描结果"] == "共发现2项风险"
    assert [f["rule_id"] for f in stored["_scan_findings"]] == ["R007", "R008"]

    # 规则已停用，后续新扫描能看到生效范围的变化。
    names = RuleSetService().get_enabled_rule_names()
    assert "单方解约权不平" not in names
    after_snapshot = build_rule_snapshot(get_effective_rules())
    assert "R008" not in after_snapshot["rule_ids"]


# ============================================================
# 测试 19：已完成的扫描重试原请求取回原回执，不再新增待办
# ============================================================
def test_scan_replay_returns_original_receipt_without_new_risks():
    from app.services.clause_scanner import ClauseScannerService
    from app.services.risk_entry import RiskEntryService
    from app.services.rule_set import RuleSetService
    from app.store import store

    RuleSetService().import_builtin_rules()
    clause = "交付标准未约定。甲方有权随时单方解除本合同。"
    scanner = ClauseScannerService()

    first = scanner.scan_contract("重试合同", clause)
    risk_count = len(store.rows("risk_entry"))

    replay = scanner.scan_contract("重试合同", clause)
    assert replay["replayed"] is True
    assert replay["scan_id"] == first["scan_id"]
    assert replay["request_id"] == first["request_id"]
    assert replay["findings_count"] == first["findings_count"]
    assert replay["risk_entry_ids"] == first["risk_entry_ids"]
    assert replay["rule_snapshot"] == first["rule_snapshot"]
    assert len(store.rows("risk_entry")) == risk_count, "重试不应新增风险待办"

    # 显式请求编号同样幂等。
    again = scanner.scan_contract("重试合同", clause, request_id=first["request_id"])
    assert again["replayed"] is True
    assert len(store.rows("risk_entry")) == risk_count


# ============================================================
# 测试 20：按扫描快照处置，不误领其他轮次的条目
# ============================================================
def test_dispose_risks_by_report_snapshot():
    from app.services.clause_scanner import ClauseScannerService
    from app.services.risk_entry import RiskEntryService
    from app.services.rule_set import RuleSetService
    from app.store import store

    RuleSetService().import_builtin_rules()
    scanner = ClauseScannerService()
    clause = "交付标准未约定。甲方有权随时单方解除本合同。"

    first = scanner.scan_contract("快照处置合同", clause)
    # 规则变更后以新请求编号重扫同一合同，产生新一轮命中。
    RuleSetService().set_rule_enabled_by_engine_id("R008", False)
    second = scanner.scan_contract("快照处置合同", clause, request_id="round-2")

    assert first["rule_snapshot"]["snapshot_id"] != second["rule_snapshot"]["snapshot_id"]
    first_risks = RiskEntryService().query_by_snapshot(first["rule_snapshot"]["snapshot_id"])
    second_risks = RiskEntryService().query_by_snapshot(second["rule_snapshot"]["snapshot_id"])
    assert len(first_risks) == 2
    assert second["findings_count"] == 1

    # 第一轮的两条风险都能按原快照办理。
    for risk in first_risks:
        disposed, message = RiskEntryService().run_action(risk["id"], "登记风险")
        assert disposed is not None, message
    assert len(second_risks) == 1
    second_before = store.find("risk_entry", second_risks[0]["id"])["status"]
    assert second_before == "草稿"
