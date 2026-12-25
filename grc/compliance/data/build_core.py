"""Builds core_clauses.json. Edit the clauses here, then run: python grc/compliance/data/build_core.py

Each statement is (text, [facets]). A facet is one atomic requirement (see facets.py).
Only NIST text is quoted. Everything else is OUR OWN short summary, not the official wording.
"""
import json
from pathlib import Path

GDPR_URL = "https://gdpr-info.eu/"
PDPL_URL = "https://youssrysaleh.com/en/egypts-personal-data-protection-law-pdpl-english-translation/"
NIST_URL = "https://github.com/usnistgov/oscal-content"

OFFICIAL = "official text (NIST OSCAL, rev 5.2.0; [organization-defined] values omitted)"
PDPL = "our summary; article number checked against an unofficial translation (Arabic text prevails)"
GDPR = "our summary; checked against the unofficial reproduction at gdpr-info.eu, not against EUR-Lex"
LIC = "our summary; NOT yet checked against a licensed copy"

clauses = []


def add(framework, ref, title, scope, check, url, *statements):
    clauses.append({"id": f"{framework}:{ref}", "framework": framework, "ref": ref, "title": title,
                    "scope": scope, "verification": check, "source_url": url,
                    "statements": [{"text": t, "facets": f} for t, f in statements]})


P, C, A, I = "personal data", "card data", "AI system", "information systems"

add("GDPR", "Art. 5(1)(c),(e)", "Minimisation and storage limitation", P, GDPR, GDPR_URL,
    ("Personal data must be limited to what is necessary for the purpose.", ["data.minimise"]),
    ("Personal data must not be kept in identifiable form longer than the purpose needs.", ["data.delete"]))
add("GDPR", "Art. 6", "Lawful basis", P, GDPR, GDPR_URL,
    ("Processing is lawful only with consent or another listed legal basis.", ["data.lawful_basis"]))
add("GDPR", "Art. 9", "Special categories", P, GDPR, GDPR_URL,
    ("Special categories such as health and biometric data may not be processed unless a listed exception applies.", ["data.sensitive"]))
add("GDPR", "Art. 17", "Right to erasure", P, GDPR, GDPR_URL,
    ("The controller must erase personal data without undue delay when a listed ground applies.", ["data.delete"]),
    ("Erasure does not apply where keeping the data is needed to comply with a legal obligation.", []))
add("GDPR", "Art. 30", "Records of processing", P, GDPR, GDPR_URL,
    ("The controller must keep a record of its processing activities.", ["data.record"]))
add("GDPR", "Art. 32", "Security of processing", P, GDPR, GDPR_URL,
    ("Appropriate measures must include, as appropriate, encryption of personal data (applied here to stored data).", ["crypto.rest"]),
    ("Appropriate measures must keep processing confidential (applied here to data in transmission).", ["crypto.transit"]),
    ("Access to personal data must be limited to persons acting on instructions.", ["access.least_privilege"]),
    ("There must be a process for regularly testing and evaluating the security measures.", ["test.security"]))
add("GDPR", "Art. 33", "Breach notification to authority", P, GDPR, GDPR_URL,
    ("A personal data breach must be notified to the supervisory authority where feasible within 72 hours of awareness, unless it is unlikely to create a risk to people.",
     ["incident.notify_authority", "incident.72h"]))
add("GDPR", "Art. 34", "Breach communication to people", P, GDPR, GDPR_URL,
    ("A breach likely to create a high risk must be communicated to the affected people without undue delay.", ["incident.notify_subject"]))
add("GDPR", "Art. 35", "Data protection impact assessment", P, GDPR, GDPR_URL,
    ("High-risk processing needs an impact assessment before it starts.", ["risk.assess"]))
add("GDPR", "Art. 44", "Transfers outside the EU", P, GDPR, GDPR_URL,
    ("Personal data may be transferred abroad only under the conditions of the transfer chapter.", ["data.transfer"]))

add("EGYPT-PDPL", "Art. 2", "Rights of data subjects and consent", P, PDPL, PDPL_URL,
    ("Personal data may be processed only with the subject's express consent or where the law allows it.", ["data.lawful_basis"]),
    ("The subject may have their data corrected or erased.", ["data.delete"]))
add("EGYPT-PDPL", "Art. 4", "Controller obligations", P, PDPL, PDPL_URL,
    ("The controller must apply technical and organisational safeguards against breach and tampering.", ["access.least_privilege"]),
    ("The controller must erase data when its purpose ends, or de-identify it if it is kept for a lawful reason.", ["data.delete"]),
    ("The controller must keep a data record.", ["data.record"]))
add("EGYPT-PDPL", "Art. 7", "Breach notification", P, PDPL, PDPL_URL,
    ("A breach must be reported to the Personal Data Protection Center within 72 hours of awareness, and immediately if national security is involved.",
     ["incident.notify_authority", "incident.72h"]),
    ("Affected data subjects must be notified within three working days of the report to the Center.", ["incident.notify_subject"]))
add("EGYPT-PDPL", "Art. 12", "Sensitive data", P, PDPL, PDPL_URL,
    ("Sensitive data, including financial data, may be processed only under a licence from the Center and with express written consent unless the law allows otherwise.",
     ["data.sensitive", "data.licence"]))
add("EGYPT-PDPL", "Art. 14", "Cross-border transfer", P, PDPL, PDPL_URL,
    ("Personal data may not be transferred abroad without equivalent protection there and a licence or permit from the Center.", ["data.transfer", "data.licence"]))

add("PCI-DSS", "Req. 3.2.1", "Keep account data to a minimum", C, LIC, "",
    ("Stored account data must be kept to a minimum through retention and disposal rules.", ["data.minimise"]),
    ("Account data must be securely deleted when it is no longer needed.", ["data.delete"]))
add("PCI-DSS", "Req. 3.5.1", "Protect stored card numbers", C, LIC, "",
    ("The primary account number must be unreadable wherever it is stored.", ["crypto.rest"]))
add("PCI-DSS", "Req. 4.2.1", "Protect card numbers in transit", C, LIC, "",
    ("Strong cryptography must protect card numbers sent over open, public networks.", ["crypto.transit"]))
add("PCI-DSS", "Req. 6.2.4", "Prevent common software attacks", C, LIC, "",
    ("Software engineering methods must prevent or reduce common attacks such as injection.", ["dev.secure"]))
add("PCI-DSS", "Req. 7.2.1", "Access control model", C, LIC, "",
    ("Access must follow a defined model that grants only the least privilege needed.", ["access.least_privilege"]))
add("PCI-DSS", "Req. 8.4.2", "Multi-factor authentication", C, LIC, "",
    ("Multi-factor authentication is required for access into the cardholder data environment.", ["access.mfa"]))
add("PCI-DSS", "Req. 10.2.1", "Audit logs", C, LIC, "",
    ("Audit logs must be enabled for system components and cardholder data.", ["log.record"]))
add("PCI-DSS", "Req. 10.5.1", "Audit log retention", C, LIC, "",
    ("Audit log history must be retained for at least 12 months, with the latest three months immediately available.", ["log.retain"]))
add("PCI-DSS", "Req. 11.4.1", "Penetration testing", C, LIC, "",
    ("A penetration testing method must be defined and followed.", ["test.pentest"]))
add("PCI-DSS", "Req. 12.10.1", "Incident response plan", C, LIC, "",
    ("An incident response plan must exist and be ready to use.", ["incident.plan"]))

add("ISO27001", "A.5.15", "Access control", I, LIC, "",
    ("Rules to control access must be established on business and security requirements.", ["access.least_privilege"]))
add("ISO27001", "A.5.24", "Incident management planning", I, LIC, "",
    ("Incident management must be planned with defined processes and roles.", ["incident.plan"]))
add("ISO27001", "A.8.5", "Secure authentication", I, LIC, "",
    ("Secure authentication must be implemented according to access restrictions.", ["access.mfa"]))
add("ISO27001", "A.8.8", "Technical vulnerabilities", I, LIC, "",
    ("Technical vulnerabilities must be identified, evaluated and treated.", ["vuln.manage"]))
add("ISO27001", "A.8.10", "Information deletion", I, LIC, "",
    ("Information must be deleted when it is no longer required.", ["data.delete"]))
add("ISO27001", "A.8.15", "Logging", I, LIC, "",
    ("Logs of activities and events must be produced, protected and analysed.", ["log.record", "log.review"]))
add("ISO27001", "A.8.24", "Use of cryptography", I, LIC, "",
    ("Rules for cryptography must be defined for stored information.", ["crypto.rest"]),
    ("Rules for cryptography must be defined for transmitted information.", ["crypto.transit"]))
add("ISO27001", "A.8.28", "Secure coding", I, LIC, "",
    ("Secure coding principles must be applied to software development.", ["dev.secure"]))
add("ISO27001", "A.8.29", "Security testing", I, LIC, "",
    ("Security testing must be defined and carried out in development and acceptance.", ["test.security"]))

add("ISO42001", "A.5.2", "AI impact assessment", A, LIC, "",
    ("A process must assess the possible impacts of an AI system on people and society.", ["ai.impact"]))
add("ISO42001", "A.6.2.6", "AI operation and monitoring", A, LIC, "",
    ("Operation of an AI system must include monitoring of its behaviour.", ["ai.monitor"]))
add("ISO42001", "A.6.2.8", "AI event logs", A, LIC, "",
    ("Event logging must be enabled at defined phases of the AI system life cycle.", ["log.record"]))
add("ISO42001", "A.7.2", "Data for AI development", A, LIC, "",
    ("Data management processes must be defined for data used to develop AI systems.", ["ai.data"]))
add("ISO42001", "A.9.2", "Responsible use of AI", A, LIC, "",
    ("Processes for the responsible use of AI systems, including human oversight, must be defined.", ["ai.oversight"]))


def nist(ref, title, text, *facets, framework="NIST-800-53"):
    add(framework, ref, title, I, OFFICIAL, NIST_URL, (text, list(facets)))


nist("AC-6", "Least Privilege", "Employ the principle of least privilege, allowing only authorized accesses for users (or processes acting on behalf of users) that are necessary to accomplish assigned organizational tasks.", "access.least_privilege")
nist("SC-8", "Transmission Confidentiality and Integrity", "Protect the [organization-defined] of transmitted information.", "crypto.transit")
nist("SC-28", "Protection of Information at Rest", "Protect the [organization-defined] of the following information at rest: [organization-defined].", "crypto.rest")
nist("AU-11", "Audit Record Retention", "Retain audit records for [organization-defined] to provide support for after-the-fact investigations of incidents and to meet regulatory and organizational information retention requirements.", "log.retain")
nist("CA-8", "Penetration Testing", "Conduct penetration testing [organization-defined] on [organization-defined].", "test.pentest")
nist("IR-8", "Incident Response Plan", "Develop an incident response plan that: Provides the organization with a roadmap for implementing its incident response capability", "incident.plan")
nist("SI-12", "Information Management and Retention", "Manage and retain information within the system and information output from the system in accordance with applicable laws, executive orders, directives, regulations, policies, standards, guidelines and operational requirements.")
add("NIST-800-30", "Sec. 3", "Risk assessment process", I, "our summary; NOT yet checked against the publication",
    "https://csrc.nist.gov/pubs/sp/800/30/r1/final",
    ("Risk assessment is done in steps: prepare, conduct, communicate results and maintain the assessment.", ["risk.assess"]))

out = Path(__file__).with_name("core_clauses.json")
out.write_text(json.dumps(clauses, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
print(len(clauses), "clauses written")
