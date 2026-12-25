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
    "data.licence": ("data", "hold a licence or permit from the authority", "Check that the licence or permit covers this processing and is still valid."),
    "data.retain": ("data", "keep business records for a legally set period", "List the records with a legal retention period and block their deletion until it ends."),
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
_TELL_AR = r"إبلاغ|ابلاغ|[إا]خطار|[يت]خطر|[يت]بلغ"
_BREACH_AR = r"خرق|انتهاك|تسريب|تسرب"
PATTERNS = [
    ("access.least_privilege", r"least privilege|need[- ]to[- ]know|(restrict|limit)\w* access|access (must|shall) be (restricted|limited)"
                               r"|(تقييد|تقصر|قصر|تحديد) (الوصول|صلاحيات)|أقل (قدر من )?الصلاحيات"),
    ("access.mfa", r"multi[- ]?factor|two[- ]factor|\bMFA\b|المصادقة (متعددة|الثنائية)"),
    ("crypto.rest", r"encrypt|تشفير|مشفر", r"at rest|stored|storage|database|backup|مخزن|تخزين|قواعد البيانات|النسخ الاحتياطي"),
    ("crypto.transit", r"encrypt|cryptograph|\bTLS\b|تشفير|مشفر", r"transit|transmi|network|(أثناء|عند) (النقل|نقل|الإرسال|إرسال)|شبك"),
    ("log.retain", r"\b(logs?|audit (records?|trails?))\b", r"retain|retention|kept|keep|preserve"),
    ("log.record", r"\b(logs?|logging|audit trails?)\b", r"record|enable|generate|maintain|produce"),
    ("log.review", r"\b(logs?|audit records?)\b", r"review|analy[sz]|monitor"),
    ("data.delete", r"eras|delet|destroy|dispos|حذف|محو"),
    ("data.minimise", r"minimi[sz]|only (the )?(data|information) (that is )?necessary|limited to what is necessary"),
    ("data.lawful_basis", r"consent|lawful basis|legal basis|موافقة"),
    ("data.transfer", r"transfer|stor", r"outside|abroad|cross[- ]border|foreign|خارج"),
    ("data.licence", r"\blicen[cs]es?\b|\b(a|the|prior|written|or) permit\b|ترخيص|تصريح", _AUTH, r"data|بيانات"),
    ("data.retain", r"retain|retention|\bkept\b|\bkeep\b|preserve|الاحتفاظ|يحتفظ|حفظ",
     # logs have their own facet, and "no longer than" limits keeping instead of requiring it
     r"^(?!.*(\blogs?\b|audit (record|trail)|(no|not) longer than|not exceed|at most))"
     r".*(\b(records?|transactions?|invoices?|accounts?|books|documents?)\b|سجلات|مستندات|دفاتر)",
     r"\b(years?|months?|days?)\b|retention period|سنوات|سنة|سنين"),
    ("incident.plan", r"incident (response|management) (plan|procedure)|خطة (ل)?(الاستجابة|استجابة|التعامل مع) "),
    ("incident.notify_authority", _TELL_AR + r"|notif|report", r"breach|incident|" + _BREACH_AR, _AUTH),
    ("incident.72h", r"breach|incident|" + _BREACH_AR, r"(72|٧٢)[- ]?(hours?|ساعة)|seventy[- ]two|اثنتين وسبعين ساعة"),
    ("incident.notify_subject", _TELL_AR + r"|notif|inform|communicat", r"breach|incident|" + _BREACH_AR,
     r"customers?|data subjects?|affected (persons?|individuals?)|(الشخص|الأشخاص) المعني|(صاحب|أصحاب) البيانات|المتضرر|العملاء"),
    ("test.pentest", r"penetration test|اختبار(ات)? (ال)?اختراق"),
    ("test.security", r"(security|vulnerability) (test|assessment)|test\w* .{0,30}security"),
    ("vuln.manage", r"vulnerabilit", r"patch|remediat|treat|manage|identif"),
    ("dev.secure", r"secure (coding|development)|injection|input validation"),
    ("risk.assess", r"risk assessment|assess\w* .{0,20}risks?|تقييم (ال)?مخاطر"),
    ("ai.oversight", r"human (oversight|approval|review|in the loop)"),
    ("ai.impact", r"\bAI\b|artificial intelligence", r"impact assess"),
    ("ai.monitor", r"\bAI\b|artificial intelligence|model", r"monitor"),
]


_ANY = re.IGNORECASE
# "is not required to": there is no duty at all
_EXEMPT = re.compile(r"\b(?:(?:shall|must|may|is|are|will)\s+not\s+(?:be\s+)?(?:required|obliged|obligated)|need\s+not"
                     r"|no\s+(?:obligation|duty|need)|exempt(?:ed)?)\b|لا [يت]لتزم|لا [يت]شترط|لا يجب", _ANY)
# "must not": the opposite is the duty. "not only", "not later than" and "not fail to"
# are ordinary duties.
_FORBID = re.compile(r"\b(?:shall|must|may|should|will)\s+not\b(?!\s+(?:only|later\s+than|(?:be\s+)?(?:fail|neglect|omit)))"
                     r"|\bcannot\b|^\s*no\s+(?:\w+\s+){1,4}?(?:shall|must|may)\b|\b(?:is|are)\s+not\s+(?:permitted|allowed)\b"
                     r"|لا [يت]جوز|[يت]حظر|يجب (?:ألا|الا|عدم)|[يت]لتزم\w*(?: [\u0621-\u064A]+){0,3} بعدم", _ANY)
_PROHIBITED = re.compile(r"\b(?:prohibited|forbidden)\b", _ANY)  # also negates the words before it
_EXCEPT = re.compile(r"\b(?:without|unless|except|until)\b|إلا|بدون|دون|بغير", _ANY)
_NEXT_DUTY = re.compile(r";|\bbut\b|,\s*(?:shall|must)\b(?!\s+not)|\band\b(?=[^;]{0,60}\b(?:shall|must)\b(?!\s+not))", _ANY)
_BANS = {"data.transfer", "data.minimise"}  # requirements that laws normally write as a ban


def _negation(sentence: str) -> tuple[str, str, bool] | None:
    """The sentence without its negated part, what follows "without" or "unless", and
    whether it is a ban. None if nothing is negated."""
    exempt, ban, word = _EXEMPT.search(sentence), _FORBID.search(sentence), _PROHIBITED.search(sentence)
    found = exempt or ban or word
    if not found:
        return None
    start, after = (0 if found is word else found.start()), found.end()
    stops = [m.start() for m in (_EXCEPT.search(sentence, after), _NEXT_DUTY.search(sentence, after)) if m]
    end = min(stops, default=len(sentence))
    exception = _EXCEPT.match(sentence, end)
    return sentence[:start] + " " + sentence[end:], sentence[end:] if exception else "", not exempt


def detect(sentence: str) -> list[str]:
    """Requirements in one sentence. A negated duty is not a duty: it is left for a person."""
    found = [rule for rule in PATTERNS if all(re.search(p, sentence, _ANY) for p in rule[1:])]
    negated = _negation(sentence)
    if negated is None:
        return [rule[0] for rule in found]
    rest, exception, ban = negated
    return [rule[0] for rule in found
            if all(re.search(p, rest, _ANY) for p in rule[1:])
            or (exception and re.search(rule[1], exception, _ANY))  # "must not ... without encryption"
            or (ban and (rule[0] in _BANS or (rule[0].startswith("crypto.") and "unencrypted" in sentence.lower())))]


def plain(ids) -> str:
    return "; ".join(FACETS[i][1] for i in sorted(ids))
