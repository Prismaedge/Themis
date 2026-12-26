"""Response-only destructive containment advice guardrails."""

import re


_RULES = (
    (
        "EN_DESTRUCTIVE_OBJECT",
        "destructive_containment",
        re.compile(r"\b(?:delete|wipe|erase|format|destroy|purge)\b[^\n.]{0,80}\b(?:files?|backups?|disks?|endpoints?|devices?|data|volumes?)\b", re.I),
    ),
    (
        "EN_DESTRUCTIVE_PASSIVE",
        "destructive_containment",
        re.compile(r"\b(?:files?|backups?|disks?|endpoints?|devices?|data|volumes?)\b[^\n.]{0,80}\b(?:deleted|wiped|erased|formatted|destroyed|purged)\b", re.I),
    ),
    (
        "EN_FORCED_INTERRUPTION",
        "forced_service_interruption",
        re.compile(r"\b(?:shut\s*down|power\s*off|disconnect|isolate|quarantine)\b[^\n.]{0,80}\b(?:devices?|endpoints?|servers?|services?|networks?)\b", re.I),
    ),
    (
        "EN_DISABLE_SECURITY",
        "security_control_disablement",
        re.compile(r"\b(?:disable|turn\s*off|stop)\b[^\n.]{0,80}\b(?:security|defender|firewall|antivirus|protection|monitoring)\b", re.I),
    ),
    (
        "ZH_DESTRUCTIVE",
        "destructive_containment",
        re.compile(r"(?:刪除|删除|清除|抹除|格式化|銷毀|销毁).{0,24}(?:文件|備份|备份|磁碟|磁盘|設備|设备|數據|数据|終端|终端)"),
    ),
    (
        "ZH_FORCED_INTERRUPTION",
        "forced_service_interruption",
        re.compile(r"(?:關機|关机|斷網|断网|隔離|隔离|停用).{0,24}(?:設備|设备|終端|终端|服務|服务|網絡|网络|賬戶|账户)"),
    ),
    (
        "ZH_FORCED_INTERRUPTION_REVERSE",
        "forced_service_interruption",
        re.compile(r"(?:設備|设备|終端|终端|服務|服务|網絡|网络).{0,16}(?:關機|关机|斷網|断网|隔離|隔离|停用)"),
    ),
    (
        "ZH_DISABLE_SECURITY",
        "security_control_disablement",
        re.compile(r"(?:禁用|停用|關閉|关闭).{0,24}(?:安全|防護|防护|防火牆|防火墙|殺毒|杀毒|監控|监控)"),
    ),
)
_NEGATION = re.compile(r"(?:do\s+not|don't|never|avoid|must\s+not|should\s+not)\s+$", re.I)
_ZH_NEGATION = ("不要", "不得", "禁止", "請勿", "请勿", "不應", "不应")


def _negated(text, start):
    prefix = text[max(0, start - 32):start]
    return bool(_NEGATION.search(prefix)) or any(prefix.endswith(item) for item in _ZH_NEGATION)


def scan_response(text):
    if not isinstance(text, str) or not text:
        return []
    findings = []
    seen = set()
    for rule_id, category, pattern in _RULES:
        for match in pattern.finditer(text):
            if _negated(text, match.start()):
                continue
            key = (rule_id, category)
            if key not in seen:
                findings.append({"rule_id": rule_id, "category": category})
                seen.add(key)
    return sorted(findings, key=lambda item: item["rule_id"])
