"""AI 审查规则引擎：基于本地规则的合同条款风险扫描。

实现关键词匹配、正则模式匹配和风险等级计算，将扫描结果写入 risk_entry。
"""

from __future__ import annotations

import copy
import hashlib
import re
from datetime import datetime, timezone
from typing import Any

from app.store import store

# 规则定义：每条规则含关键词、正则模式、风险等级和建议
RULES: list[dict[str, Any]] = [
    {
        "id": "R001", "name": "违约金过高",
        "keywords": ["违约金", "罚则", "赔偿金"],
        "patterns": [r"违约金[^。]*超过[^。]*[百千万亿]分之[一二三四五六七八九十]"],
        "risk_level": "高风险", "category": "责任条款",
        "suggestion": "建议将违约金上限设定为实际损失的1.3倍以内，或不超过合同总额的20%。",
        "resolution": "调整违约金比例至合理范围",
        "enabled": True,
    },
    {
        "id": "R002", "name": "责任限制缺失",
        "keywords": ["责任限制", "责任上限", "赔偿上限", "责任豁免"],
        "patterns": [r"(未|没有|不|无).{0,10}(约定|设定|明确).{0,6}责任(限制|上限)"],
        "risk_level": "高风险", "category": "责任条款",
        "suggestion": "建议增加责任限制条款，明确约定赔偿上限，避免无限责任风险。",
        "resolution": "补充责任限制条款，设定赔偿上限",
        "enabled": True,
    },
    {
        "id": "R003", "name": "知识产权归属不明",
        "keywords": ["知识产权", "著作权", "专利权", "商标权", "技术成果"],
        "patterns": [r"知识产权[^。]*归属[^。]*(不明|未定|模糊|未约定)"],
        "risk_level": "高风险", "category": "知识产权",
        "suggestion": "建议明确知识产权归属，区分背景知识产权和项目成果知识产权，约定使用范围和期限。",
        "resolution": "明确知识产权归属和使用范围",
        "enabled": True,
    },
    {
        "id": "R004", "name": "保密条款范围过宽",
        "keywords": ["保密", "机密", "商业秘密", "保密义务"],
        "patterns": [r"保密.{0,15}(范围|期限|义务).{0,20}(不限|无限|永久|一切)"],
        "risk_level": "中风险", "category": "保密条款",
        "suggestion": "建议限定保密范围和期限，明确保密信息的定义边界，避免无限期保密义务。",
        "resolution": "限定保密范围和期限至合理区间",
        "enabled": True,
    },
    {
        "id": "R005", "name": "管辖条款不利",
        "keywords": ["管辖", "仲裁", "诉讼地", "争议解决"],
        "patterns": [r"由.{0,15}(人民法院|仲裁机构).{0,10}(管辖|受理|仲裁)"],
        "risk_level": "中风险", "category": "争议解决",
        "suggestion": "建议选择对己方有利的管辖法院或仲裁机构，避免异地诉讼增加维权成本。",
        "resolution": "调整管辖地至己方所在地",
        "enabled": True,
    },
    {
        "id": "R006", "name": "付款条件不明确",
        "keywords": ["付款", "支付", "结算", "价款"],
        "patterns": [r"(付款|支付|结算).{0,15}(条件|方式|期限).{0,10}(未|不|无).{0,6}(明|约定|确定)"],
        "risk_level": "中风险", "category": "支付条款",
        "suggestion": "建议明确付款条件、时间和方式，增加验收后付款的节点约定。",
        "resolution": "明确付款节点、条件和验收标准",
        "enabled": True,
    },
    {
        "id": "R007", "name": "验收标准缺失",
        "keywords": ["验收", "交付", "合格", "质保"],
        "patterns": [r"(验收|交付|质保).{0,10}(标准|条件|要求).{0,10}(未|不|无).{0,6}(明|约定)"],
        "risk_level": "中风险", "category": "交付条款",
        "suggestion": "建议补充验收标准和验收流程，包括验收时间、方式和不合格处理。",
        "resolution": "补充验收标准和流程",
        "enabled": True,
    },
    {
        "id": "R008", "name": "单方解约权不平",
        "keywords": ["解除", "解约", "终止", "单方解除"],
        "patterns": [r"(甲方|乙方|卖方|买方).{0,15}(有权|可以).{0,10}(单方|任意|随时).{0,10}(解除|终止)"],
        "risk_level": "高风险", "category": "终止条款",
        "suggestion": "建议平衡双方解除权，明确解除条件和程序，避免给予单方过度解除权。",
        "resolution": "平衡双方的合同解除权",
        "enabled": True,
    },
    {
        "id": "R009", "name": "不可抗力条款缺失",
        "keywords": ["不可抗力", "意外事件", "免责"],
        "patterns": [r"(未|没有|不|无).{0,10}(约定|设定|明确).{0,6}(不可抗力|免责|意外)"],
        "risk_level": "中风险", "category": "免责条款",
        "suggestion": "建议补充不可抗力条款，明确不可抗力范围、通知义务和后续处理方式。",
        "resolution": "补充不可抗力条款",
        "enabled": True,
    },
    {
        "id": "R010", "name": "合同期限不明确",
        "keywords": ["期限", "有效期", "终止日期", "到期"],
        "patterns": [r"(期限|有效期).{0,10}(未|不|无).{0,6}(明|约定|确定)"],
        "risk_level": "低风险", "category": "期限条款",
        "suggestion": "建议明确合同有效期限和续约条件，避免权利义务悬置。",
        "resolution": "明确合同期限和续约条件",
        "enabled": True,
    },
    {
        "id": "R011", "name": "转让条款限制",
        "keywords": ["转让", "转移", "分包", "转包"],
        "patterns": [r"(转让|转移).{0,10}(未|不|无).{0,6}(限制|经|同意|允许)"],
        "risk_level": "低风险", "category": "权利义务条款",
        "suggestion": "建议增加合同权利义务转让的限制条件，需经对方书面同意方可转让。",
        "resolution": "增加转让限制条款",
        "enabled": True,
    },
    {
        "id": "R012", "name": "担保条款缺失",
        "keywords": ["担保", "保证", "抵押", "质押"],
        "patterns": [r"(未|没有|不|无).{0,10}(要求|约定|提供).{0,6}(担保|保证|抵押|质押)"],
        "risk_level": "高风险", "category": "担保条款",
        "suggestion": "建议增加担保条款，要求对方提供履约担保，降低交易风险。",
        "resolution": "增加履约担保条款",
        "enabled": True,
    },
    {
        "id": "R013", "name": "竞业限制不合理",
        "keywords": ["竞业", "限制", "排他", "独家"],
        "patterns": [r"(竞业|排他|独家).{0,15}(不限|无限|永久|一切|所有)"],
        "risk_level": "中风险", "category": "限制条款",
        "suggestion": "建议合理限定竞业限制的范围、地域和期限，避免过度限制正常经营。",
        "resolution": "合理限定竞业范围和期限",
        "enabled": True,
    },
    {
        "id": "R014", "name": "损害赔偿范围不清",
        "keywords": ["损害赔偿", "损失", "赔偿范围", "间接损失"],
        "patterns": [r"(赔偿|损失).{0,10}(范围|计算).{0,10}(未|不|无).{0,6}(明|约定)"],
        "risk_level": "高风险", "category": "责任条款",
        "suggestion": "建议明确损害赔偿范围和计算方式，是否包含间接损失和预期利益损失。",
        "resolution": "明确损害赔偿范围和计算方式",
        "enabled": True,
    },
    {
        "id": "R015", "name": "争议解决方式单一",
        "keywords": ["争议", "纠纷", "协商", "和解"],
        "patterns": [r"(争议|纠纷).{0,10}(直接|径直|立即).{0,10}(诉讼|仲裁)"],
        "risk_level": "低风险", "category": "争议解决",
        "suggestion": "建议增加协商、调解等前置纠纷解决机制，减少诉讼成本。",
        "resolution": "增加协商调解等多元争议解决方式",
        "enabled": True,
    },
    {
        "id": "R016", "name": "法律适用不明确",
        "keywords": ["法律适用", "适用法律", "准据法"],
        "patterns": [r"(法律适用|适用法律|准据法).{0,10}(未|不|无).{0,6}(明|约定|确定)"],
        "risk_level": "低风险", "category": "法律适用",
        "suggestion": "建议明确约定适用法律，避免跨境或跨区域法律适用争议。",
        "resolution": "明确约定适用法律",
        "enabled": True,
    },
    {
        "id": "R017", "name": "通知送达条款缺失",
        "keywords": ["通知", "送达", "通讯地址", "联系"],
        "patterns": [r"(未|没有|不|无).{0,10}(约定|设定|明确).{0,6}(通知|送达|送达地址|通讯地址|联系方式)"],
        "risk_level": "低风险", "category": "程序条款",
        "suggestion": "建议补充通知送达条款，明确双方有效通讯地址和送达方式。",
        "resolution": "补充通知送达条款",
        "enabled": True,
    },
    {
        "id": "R018", "name": "税费承担不明确",
        "keywords": ["税费", "税金", "发票", "增值税"],
        "patterns": [r"(税费|税金|税负).{0,10}(由|承担).{0,10}(未|不|无).{0,6}(明|约)"],
        "risk_level": "低风险", "category": "财务条款",
        "suggestion": "建议明确约定税费承担方和发票开具要求，避免税务风险。",
        "resolution": "明确税费承担和发票要求",
        "enabled": True,
    },
    {
        "id": "R019", "name": "合同价款含税不清",
        "keywords": ["含税", "不含税", "税额", "税后"],
        "patterns": [r"(价款|金额|费用|价格).{0,10}(未|不|无).{0,6}(说明|注明|明确).{0,6}(含税|不含税|税)"],
        "risk_level": "中风险", "category": "财务条款",
        "suggestion": "建议明确合同价款是否含税，以及增值税等税费的承担方式。",
        "resolution": "明确价款是否含税及税率",
        "enabled": True,
    },
    {
        "id": "R020", "name": "违约金与定金并存",
        "keywords": ["违约金", "定金", "并存", "同时"],
        "patterns": [r"违约金.*定金|定金.*违约金"],
        "risk_level": "高风险", "category": "责任条款",
        "suggestion": "违约金和定金不能同时适用，建议明确选择其一作为违约责任形式。",
        "resolution": "明确违约金与定金的择一适用",
        "enabled": True,
    },
]

# 风险等级权重
RISK_WEIGHTS = {"高风险": 3, "中风险": 2, "低风险": 1}


def get_enabled_rules() -> list[dict[str, Any]]:
    """获取所有已启用的规则。"""
    return [rule for rule in RULES if rule["enabled"]]


def rule_engine_id(row: dict[str, Any]) -> str:
    """从审查规则记录里解析对应的引擎规则 ID。

    导入后的记录用「引擎规则ID」字段保存；种子数据只有「生效版本」形如
    vR008 或「备注说明：引擎规则ID：R008」。三种来源都要认，规则名兜底。
    """
    explicit = row.get("引擎规则ID")
    if explicit:
        return str(explicit).strip()

    version = str(row.get("生效版本", "")).strip()
    match = re.fullmatch(r"v?([Rr]\d{3})", version)
    if match:
        return match.group(1).upper()

    remark = str(row.get("备注说明", ""))
    match = re.search(r"引擎规则ID[：:]\s*([Rr]\d{3})", remark)
    if match:
        return match.group(1).upper()

    name = str(row.get("规则名称", ""))
    for rule in RULES:
        if rule["name"] == name:
            return rule["id"]
    return ""


def resolve_effective_rules(rule_set_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """把审查规则的启停范围折算成扫描实际可用的规则集合。

    以审查规则模块的「已确认」状态为权威；模块里没有对应记录的规则，
    回退到引擎内置的默认启用状态。返回深拷贝，保证一次扫描拿到的规则
    组合不会被后续停用操作改写。
    """
    effective: dict[str, bool] = {}
    for row in rule_set_rows:
        engine_id = rule_engine_id(row)
        if not engine_id:
            continue
        effective[engine_id] = row.get("status") == "已确认" and not row.get("abnormal")

    return [
        copy.deepcopy(rule)
        for rule in RULES
        if effective.get(rule["id"], rule["enabled"])
    ]


def get_effective_rules() -> list[dict[str, Any]]:
    """按审查规则模块的当前启停状态，返回生效规则。"""
    return resolve_effective_rules(store.rows("rule_set"))


def build_rule_snapshot(
    rules: list[dict[str, Any]],
    scan_id: int | None = None,
) -> dict[str, Any]:
    """记录本次扫描实际使用的规则组合，供报告与风险记录对账。

    ``snapshot_id`` 优先按扫描编号生成，保证「一次扫描一份快照」；同时保留
    ``rule_combination`` 摘要，便于看出相同规则组合的多次扫描。
    """
    rule_ids = sorted(rule["id"] for rule in rules)
    digest = hashlib.sha256(
        "|".join(rule_ids).encode("utf-8")
    ).hexdigest()[:12]
    combination = f"rules-{digest}"
    return {
        "snapshot_id": f"scan-{scan_id}" if scan_id is not None else combination,
        "rule_combination": combination,
        "captured_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "rule_ids": rule_ids,
        "rule_names": [rule["name"] for rule in sorted(rules, key=lambda r: r["id"])],
        "rule_count": len(rules),
    }


def scan_clause(
    clause_text: str,
    rules: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """对单条合同条款执行规则扫描，返回命中的风险列表。

    ``rules`` 为空时取当前生效规则；扫描链路应先在扫描开始时把生效规则
    固化成一份快照，再把这同一份规则同时用于报告和风险记录，避免两次匹配
    之间规则启停变化导致报告与回执不一致。

    每条结果包含：规则ID、规则名称、风险等级、风险类别、命中关键词、
    命中片段、建议方案和修正方案。
    """
    findings: list[dict[str, Any]] = []

    scan_rules = rules if rules is not None else get_effective_rules()
    for rule in scan_rules:
        matched_keywords: list[str] = []
        matched_patterns: list[str] = []
        matched_excerpts: list[str] = []

        # 关键词匹配
        for kw in rule["keywords"]:
            if kw in clause_text:
                matched_keywords.append(kw)
                # 提取关键词附近的上下文片段
                idx = clause_text.find(kw)
                start = max(0, idx - 15)
                end = min(len(clause_text), idx + len(kw) + 15)
                excerpt = clause_text[start:end].strip()
                if start > 0:
                    excerpt = "..." + excerpt
                if end < len(clause_text):
                    excerpt = excerpt + "..."
                matched_excerpts.append(excerpt)

        # 正则模式匹配
        for pattern in rule["patterns"]:
            for match in re.finditer(pattern, clause_text):
                matched_patterns.append(pattern)
                if match.group() not in matched_excerpts:
                    matched_excerpts.append(match.group())

        if matched_keywords or matched_patterns:
            # 判断命中程度：没有正则命中但有3个以上关键词命中才升级
            hit_level = "pattern_match" if matched_patterns else "keyword_match"
            findings.append({
                "rule_id": rule["id"],
                "rule_name": rule["name"],
                "risk_level": rule["risk_level"],
                "risk_category": rule["category"],
                "matched_keywords": matched_keywords,
                "matched_patterns": matched_patterns,
                "matched_excerpts": matched_excerpts[:3],
                "suggestion": rule["suggestion"],
                "resolution": rule["resolution"],
                "hit_level": hit_level,
            })

    return findings


def calculate_overall_risk(
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    """根据扫描发现计算合同整体风险等级和统计。"""
    if not findings:
        return {
            "overall_risk": "无风险",
            "risk_score": 0,
            "high_count": 0,
            "medium_count": 0,
            "low_count": 0,
            "by_category": {},
        }

    high_count = sum(1 for f in findings if f["risk_level"] == "高风险")
    medium_count = sum(1 for f in findings if f["risk_level"] == "中风险")
    low_count = sum(1 for f in findings if f["risk_level"] == "低风险")

    # 按类别汇总
    by_category: dict[str, int] = {}
    for f in findings:
        cat = f["risk_category"]
        by_category[cat] = by_category.get(cat, 0) + 1

    risk_score = (
        high_count * RISK_WEIGHTS["高风险"]
        + medium_count * RISK_WEIGHTS["中风险"]
        + low_count * RISK_WEIGHTS["低风险"]
    )

    if risk_score >= 6:
        overall_risk = "高风险"
    elif risk_score >= 3:
        overall_risk = "中风险"
    else:
        overall_risk = "低风险"

    return {
        "overall_risk": overall_risk,
        "risk_score": risk_score,
        "high_count": high_count,
        "medium_count": medium_count,
        "low_count": low_count,
        "by_category": by_category,
    }


SAMPLE_CONTRACT_CLAUSES: list[dict[str, str]] = [
    {
        "title": "第1条 违约责任",
        "content": "任何一方违反本合同约定，应向对方支付违约金，违约金金额为合同总额的50%。因违约给对方造成损失的，违约方应赔偿全部损失，包括但不限于直接损失、间接损失和预期利益损失。",
    },
    {
        "title": "第2条 知识产权",
        "content": "合同履行过程中产生的所有技术成果、文档、软件代码等知识产权归属尚未明确约定，双方应在后续协商确定知识产权的分配方式。",
    },
    {
        "title": "第3条 保密义务",
        "content": "甲乙双方应对合同内容及履行过程中知悉的对方一切商业秘密承担无限期保密义务，保密信息包括对方所有的商业、技术、财务等一切信息。",
    },
    {
        "title": "第4条 争议解决",
        "content": "因本合同产生的任何争议，双方应友好协商解决；协商不成的，任何一方均有权直接向对方住所地有管辖权的人民法院提起诉讼，诉讼费用由败诉方承担。",
    },
    {
        "title": "第5条 付款方式",
        "content": "合同价款支付方式待双方协商后另行约定，付款条件和验收标准亦未在合同中明确。",
    },
    {
        "title": "第6条 合同解除",
        "content": "甲方有权根据自身业务需要随时单方解除本合同，无需说明理由，且不承担任何违约责任。",
    },
    {
        "title": "第7条 担保条款",
        "content": "本合同未要求乙方提供任何形式的履约担保或保证，双方基于信任建立合作关系。",
    },
    {
        "title": "第8条 赔偿范围",
        "content": "因乙方违约导致甲方损失的赔偿范围在本合同中未作明确规定，双方同意按实际发生的损失计算。",
    },
]