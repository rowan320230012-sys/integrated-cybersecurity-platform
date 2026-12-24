"""The shared vocabulary that makes mappings explainable.

A facet is one atomic requirement. Two clauses are related because they require the same
facet, and they differ because one requires facets the other does not.
PATTERNS finds facets in sentences of uploaded documents (all patterns of one rule must match).
"""
import re

FACETS = {  # id: (topic, plain requirement, procedure step)
    "access.least_privilege": ("access", "limit access to what each role needs", "Review every account and role; remove access that is not needed."),
    "access.mfa": ("access", "authenticate users strongly (multi-factor)", "Turn on multi-factor authentication and test a login without the second factor."),
    "crypto.rest": ("cryptography", "protect stored data with encryption or unreadability", "Check that databases and backups are encrypted; record the key owner."),
    "crypto.transit": ("cryptography", "protect data while it is transmitted", "Scan public endpoints for TLS; disable plain HTTP."),
    "log.record": ("logging", "record audit logs of events", "Enable logging on each system and send logs to the log server."),
    "log.review": ("logging", "analyse the logs", "Review alerts daily and record who reviewed them."),
    "log.retain": ("logging", "keep audit logs for a set period", "Set the retention period on the log server and check the oldest entry."),
    "data.minimise": ("data", "collect and keep only the data that is needed", "List collected fields and remove the ones with no purpose."),
    "data.delete": ("data", "delete data when it is no longer needed or on request", "Verify the request, check legal holds, delete, and record the deletion."),
    "data.lawful_basis": ("data", "have consent or another legal basis", "Record the legal basis of each processing activity."),
    "data.sensitive": ("data", "apply extra conditions to sensitive data", "Identify sensitive fields and confirm licence and written consent."),
    "data.transfer": ("data", "restrict transfers abroad", "Check destination and permit before sending data outside the country."),
    "data.record": ("data", "keep a record of processing", "Update the processing record when a system changes."),
    "incident.plan": ("incident", "have an incident response plan", "Name the response team and rehearse the plan."),
    "incident.notify_authority": ("incident", "report breaches to the authority", "Draft the report with nature, scope, effects and measures; send it to the authority."),
    "incident.72h": ("incident", "report within 72 hours", "Start a 72-hour clock at the moment of awareness."),
    "incident.notify_subject": ("incident", "tell the affected people", "Prepare the message to affected people and record when it was sent."),
    "dev.secure": ("development", "prevent common software attacks in code", "Use parameterised queries, output encoding and code review."),
    "vuln.manage": ("testing", "find and treat vulnerabilities", "Scan regularly; give each finding an owner and a due date."),
    "test.security": ("testing", "test security measures regularly", "Run security tests before release and keep the report."),
    "test.pentest": ("testing", "run penetration tests", "Plan an authorised penetration test and retest the fixes."),
    "risk.assess": ("risk", "assess risk before and during operation", "Assess likelihood and impact; record the result in the risk register."),
    "ai.impact": ("ai", "assess the impact of the AI system on people", "Complete an AI impact assessment before release."),
    "ai.monitor": ("ai", "monitor AI behaviour", "Log prompts and actions; review unusual outputs."),
    "ai.data": ("ai", "manage the data used by AI", "Record data sources and remove personal data that is not needed."),
    "ai.oversight": ("ai", "keep a human in control of AI actions", "Require human approval for high-impact actions."),
}

_AUTH = r"(authority|regulator|cent(er|re)\b|commission|central bank|CERT|مركز)"
PATTERNS = [
    ("access.least_privilege", r"least privilege|need[- ]to[- ]know|(restrict|limit)\w* access|access (must|shall) be (restricted|limited)"),
    ("access.mfa", r"multi[- ]?factor|two[- ]factor|\bMFA\b"),
    ("crypto.rest", r"encrypt", r"at rest|stored|storage|database|backup"),
    ("crypto.transit", r"encrypt|cryptograph|\bTLS\b", r"transit|transmi|network"),
    ("log.retain", r"\b(logs?|audit (records?|trails?))\b", r"retain|retention|kept|keep|preserve"),
    ("log.record", r"\b(logs?|logging|audit trails?)\b", r"record|enable|generate|maintain|produce"),
    ("log.review", r"\b(logs?|audit records?)\b", r"review|analy[sz]|monitor"),
    ("data.delete", r"eras|delet|destroy|dispos|حذف|محو"),
    ("data.minimise", r"minimi[sz]|only (the )?(data|information) (that is )?necessary|limited to what is necessary"),
    ("data.lawful_basis", r"consent|lawful basis|legal basis|موافقة"),
    ("data.transfer", r"transfer|stor", r"outside|abroad|cross[- ]border|foreign|خارج"),
    ("incident.plan", r"incident (response|management) (plan|procedure)"),
    ("incident.notify_authority", r"notif|report|إبلاغ|اخطار|إخطار", r"breach|incident|خرق|انتهاك", _AUTH),
    ("incident.72h", r"breach|incident|خرق", r"72[- ]?(hours?|ساعة)|seventy[- ]two"),
    ("incident.notify_subject", r"notif|inform|communicat", r"breach|incident", r"customers?|data subjects?|affected (persons?|individuals?)"),
    ("test.pentest", r"penetration test"),
    ("test.security", r"(security|vulnerability) (test|assessment)|test\w* .{0,30}security"),
    ("vuln.manage", r"vulnerabilit", r"patch|remediat|treat|manage|identif"),
    ("dev.secure", r"secure (coding|development)|injection|input validation"),
    ("risk.assess", r"risk assessment|assess\w* .{0,20}risks?"),
    ("ai.oversight", r"human (oversight|approval|review|in the loop)"),
    ("ai.impact", r"\bAI\b|artificial intelligence", r"impact assess"),
    ("ai.monitor", r"\bAI\b|artificial intelligence|model", r"monitor"),
]


def detect(sentence: str) -> list[str]:
    return [rule[0] for rule in PATTERNS
            if all(re.search(p, sentence, re.IGNORECASE) for p in rule[1:])]


def plain(ids) -> str:
    return "; ".join(FACETS[i][1] for i in sorted(ids))
