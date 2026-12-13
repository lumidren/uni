"""The pre-loaded regulatory knowledge base (M08-01).

Each clause is stored as STRUCTURE, not just text:

    objectives  what the clause is trying to achieve, from one shared vocabulary
    scope       what it applies to (all information, personal data, cardholder data, AI systems ...)
    obligation  the kind of duty (protect, retain, erase, notify, assess, govern, test, limit, localise)
    params      anything measurable: a deadline in hours, a retention period in months, a test frequency

That structure is what lets the mapping engine EXPLAIN a mapping ("both require
breach notification to the authority; one says 72 hours, the other 24") instead
of pointing at a similarity score, and lets the conflict detector see that
"retain for five years" and "erase on request" collide.

Clause texts are short summaries written for this coursework. They are not
the official wording; always check the published standard or law before
relying on them.
"""
from __future__ import annotations

# ------------------------------------------------------------ control objectives
# key -> (name, plain description, keywords used to classify clauses of UNSEEN regulations)
OBJECTIVES = {
    "ACCESS.AUTHORIZATION": ("Authorisation and least privilege", "People and systems can reach only what their role needs.",
                             ["least privilege", "need to know", "access rights", "authorisation", "authorization", "role-based", "access control", "privileged"]),
    "ACCESS.AUTHENTICATION": ("Strong authentication", "Identity is proven with more than a password where risk is high.",
                              ["multi-factor", "multifactor", "mfa", "two-factor", "authentication", "password", "credential"]),
    "ACCESS.SESSION_MANAGEMENT": ("Session management", "Sessions are created, protected and ended safely.",
                                  ["session", "timeout", "idle", "cookie", "re-authentication", "logout"]),
    "APPSEC.INPUT_VALIDATION": ("Input validation and injection prevention", "Untrusted input cannot change the meaning of a query or command.",
                                ["injection", "input validation", "secure coding", "parameterised", "sanitis", "sanitiz"]),
    "APPSEC.OUTPUT_ENCODING": ("Output encoding", "Data written to a page or another system is encoded for that context.",
                               ["output encoding", "cross-site scripting", "xss", "output filtering", "escaping"]),
    "APPSEC.SECURE_CONFIGURATION": ("Secure configuration", "Systems run hardened settings with no debug or default features exposed.",
                                    ["configuration", "hardening", "default", "debug", "baseline", "unnecessary services"]),
    "APPSEC.BUSINESS_LOGIC": ("Secure design and business logic", "Security requirements and abuse cases are designed in, not added later.",
                              ["by design", "design", "security requirements", "architecture", "threat model", "business logic"]),
    "APPSEC.TESTING": ("Security testing and vulnerability management", "Weaknesses are found by testing and fixed within set times.",
                       ["penetration test", "vulnerability", "scan", "security testing", "red team", "remediat", "patch"]),
    "CRYPTO.DATA_PROTECTION": ("Encryption of data", "Sensitive data is unreadable at rest and in transit without the key.",
                               ["encrypt", "cryptograph", "unreadable", "in transit", "at rest", "pseudonymis", "tokenis"]),
    "CRYPTO.KEY_MANAGEMENT": ("Key management", "Keys are generated, stored, rotated and retired under control.",
                              ["key management", "cryptographic key", "key rotation", "key custod", "hsm", "secret"]),
    "NETWORK.EGRESS_CONTROL": ("Network segmentation and boundary control", "Traffic between zones, and outbound, is limited to what is needed.",
                               ["firewall", "segment", "boundary", "network security", "outbound", "egress", "dmz"]),
    "LOGGING.MONITORING": ("Logging and monitoring", "Security events are recorded, reviewed and acted on.",
                           ["logging", "audit log", "monitor", "detect", "alert", "review of logs", "siem", "event log"]),
    "LOGGING.RETENTION": ("Log retention", "Logs are kept long enough to investigate, for a stated period.",
                          ["retain audit", "log retention", "retain log", "audit trail history", "keep logs", "logs shall be retained"]),
    "IR.RESPONSE": ("Incident response", "There is a tested plan, with named roles, for handling incidents.",
                    ["incident response", "incident management", "incident handling", "csirt", "respond to incident"]),
    "IR.BREACH_NOTIFICATION": ("Breach notification", "Authorities and affected people are told about a breach within a deadline.",
                               ["notify", "notification", "breach", "supervisory authority", "report the incident", "within 72 hours", "inform the"]),
    "DATA.RETENTION_LIMIT": ("Storage limitation and data minimisation", "Personal or sensitive data is kept no longer, and no more, than needed.",
                             ["no longer than", "storage limitation", "minimi", "retention period", "kept to a minimum", "necessary for the purpose"]),
    "DATA.ERASURE": ("Erasure on request", "A person can have their data deleted when the conditions are met.",
                     ["erasure", "erase", "deletion request", "right to be forgotten", "delete personal data", "deleted upon request"]),
    "DATA.RECORDS_RETENTION": ("Statutory record keeping", "Certain records must be kept for a minimum period set by law.",
                               ["records shall be kept", "retain records", "keep records", "minimum period", "preserve records", "not less than"]),
    "DATA.TRANSFER": ("Cross-border data transfer", "Data leaves the country or region only under defined safeguards.",
                      ["cross-border", "transfer", "third country", "outside the", "abroad", "international transfer"]),
    "DATA.LOCALISATION": ("Data localisation", "Certain data must stay inside the country.",
                          ["localis", "localiz", "within egypt", "inside the country", "hosted in", "data residency", "onshore"]),
    "DATA.DPO": ("Data protection officer and licensing", "A named officer and the required registrations or licences exist.",
                 ["data protection officer", "dpo", "licence", "license", "permit", "register with"]),
    "BCP.CONTINUITY": ("Business continuity and recovery", "Critical services can be restored within agreed times, with tested backups.",
                       ["continuity", "backup", "recovery", "disaster", "resilien", "restore", "rto", "rpo", "contingency", "exit strategy"]),
    "RISK.ASSESSMENT": ("Risk assessment", "Risks are identified, analysed and evaluated with a repeatable method.",
                        ["risk assessment", "risk analysis", "risk management", "impact assessment", "evaluate risk"]),
    "SUPPLIER.MANAGEMENT": ("Supplier and outsourcing management", "Third parties are bound by contract to equivalent security and are monitored.",
                            ["supplier", "third party", "third-party", "outsourc", "service provider", "processor", "vendor", "cloud provider"]),
    "AI.GOVERNANCE": ("AI governance", "There is an AI policy, with roles and accountability for AI systems.",
                      ["ai policy", "artificial intelligence policy", "ai governance", "ai roles", "accountab"]),
    "AI.RISK_IMPACT": ("AI risk and impact assessment", "Risks and impacts of each AI system on people are assessed before and during use.",
                       ["ai risk", "ai system impact", "impact assessment", "algorithmic", "ai impact"]),
    "AI.PROMPT_INJECTION_DEFENCE": ("AI system security and robustness", "AI systems are verified, validated and protected against manipulation.",
                                    ["prompt injection", "adversarial", "robustness", "verification and validation", "model security", "manipulation"]),
    "AI.HUMAN_OVERSIGHT": ("Human oversight of AI", "People can understand, override and are responsible for automated decisions.",
                           ["human oversight", "human-in-the-loop", "automated decision", "human review", "override", "responsible use"]),
    "AI.DATA_GOVERNANCE": ("Data governance for AI", "Data used to build and run AI is of known origin and quality, and minimised.",
                           ["training data", "data quality", "data provenance", "data for ai", "data preparation"]),
}

SCOPES = {
    "all_information": "all information and systems of the organisation",
    "personal_data": "personal data of individuals",
    "cardholder_data": "payment card (cardholder) data and the systems that touch it",
    "financial_records": "customer and transaction records of a financial institution",
    "ai_systems": "AI systems the organisation develops or uses",
    "outsourced_services": "outsourced and cloud services",
    "security_logs": "security and audit logs",
}
# A wide scope CONTAINS a narrow one (meeting the wide clause covers the narrow data set too).
SCOPE_CONTAINS = {"all_information": {"personal_data", "cardholder_data", "financial_records", "ai_systems", "outsourced_services", "security_logs"}}

FRAMEWORKS = {
    "ISO27001": {"name": "ISO/IEC 27001:2022", "kind": "International standard", "area": "Information security management"},
    "ISO42001": {"name": "ISO/IEC 42001:2023", "kind": "International standard", "area": "AI management system"},
    "PCI-DSS": {"name": "PCI DSS v4.0", "kind": "Industry standard", "area": "Payment card data security"},
    "GDPR": {"name": "EU GDPR (Regulation 2016/679)", "kind": "Law", "area": "Personal data protection (EU)"},
    "NIST-800-53": {"name": "NIST SP 800-53 Rev. 5", "kind": "Control catalogue", "area": "Security and privacy controls"},
    "NIST-800-30": {"name": "NIST SP 800-30 Rev. 1", "kind": "Guide", "area": "Risk assessment method"},
    "EG-PDPL": {"name": "Egypt Personal Data Protection Law No. 151 of 2020", "kind": "Law", "area": "Personal data protection (Egypt)"},
    "EG-AML": {"name": "Egypt Anti-Money Laundering Law No. 80 of 2002", "kind": "Law", "area": "Financial record keeping"},
}


def C(framework, ref, title, text, objectives, scope="all_information", obligation="protect", **params):
    return {"clause_id": f"{framework}:{ref}", "framework": framework, "ref": ref, "title": title, "text": text,
            "objectives": objectives, "scope": scope, "obligation": obligation, "params": params,
            "source": "preloaded", "page": None}


CLAUSES = [
    # ------------------------------------------------------------ ISO/IEC 27001:2022
    C("ISO27001", "6.1.2", "Information security risk assessment", "Define and apply a risk assessment process that produces consistent, comparable results, with risk criteria and risk owners.", ["RISK.ASSESSMENT"], obligation="assess"),
    C("ISO27001", "A.5.15", "Access control", "Establish rules to control physical and logical access to information based on business and security requirements.", ["ACCESS.AUTHORIZATION"]),
    C("ISO27001", "A.8.2", "Privileged access rights", "Restrict and manage the allocation and use of privileged access rights.", ["ACCESS.AUTHORIZATION"]),
    C("ISO27001", "A.8.5", "Secure authentication", "Implement secure authentication technologies and procedures based on access restrictions and the access control policy.", ["ACCESS.AUTHENTICATION", "ACCESS.SESSION_MANAGEMENT"]),
    C("ISO27001", "A.8.9", "Configuration management", "Establish, document, implement, monitor and review configurations, including security configurations, of hardware, software, services and networks.", ["APPSEC.SECURE_CONFIGURATION"]),
    C("ISO27001", "A.8.8", "Management of technical vulnerabilities", "Obtain information about technical vulnerabilities, evaluate exposure and take appropriate measures.", ["APPSEC.TESTING"], obligation="test"),
    C("ISO27001", "A.8.20", "Networks security", "Secure, manage and control networks and network devices to protect information in systems and applications.", ["NETWORK.EGRESS_CONTROL"]),
    C("ISO27001", "A.8.22", "Segregation of networks", "Segregate groups of information services, users and information systems in the organisation's networks.", ["NETWORK.EGRESS_CONTROL"]),
    C("ISO27001", "A.8.24", "Use of cryptography", "Define and implement rules for the effective use of cryptography, including cryptographic key management.", ["CRYPTO.DATA_PROTECTION", "CRYPTO.KEY_MANAGEMENT"]),
    C("ISO27001", "A.8.26", "Application security requirements", "Identify, specify and approve information security requirements when developing or acquiring applications.", ["APPSEC.BUSINESS_LOGIC", "ACCESS.SESSION_MANAGEMENT"]),
    C("ISO27001", "A.8.28", "Secure coding", "Apply secure coding principles to software development.", ["APPSEC.INPUT_VALIDATION", "APPSEC.OUTPUT_ENCODING"]),
    C("ISO27001", "A.8.29", "Security testing in development and acceptance", "Define and implement security testing processes in the development life cycle.", ["APPSEC.TESTING"], obligation="test"),
    C("ISO27001", "A.8.15", "Logging", "Produce, store, protect and analyse logs that record activities, exceptions, faults and other relevant events.", ["LOGGING.MONITORING", "LOGGING.RETENTION"], scope="security_logs", obligation="retain"),
    C("ISO27001", "A.8.16", "Monitoring activities", "Monitor networks, systems and applications for anomalous behaviour and evaluate potential incidents.", ["LOGGING.MONITORING"]),
    C("ISO27001", "A.5.24", "Incident management planning and preparation", "Plan and prepare for managing incidents by defining processes, roles and responsibilities.", ["IR.RESPONSE"]),
    C("ISO27001", "A.5.26", "Response to information security incidents", "Respond to incidents in accordance with the documented procedures.", ["IR.RESPONSE"]),
    C("ISO27001", "A.5.30", "ICT readiness for business continuity", "Plan, implement, maintain and test ICT readiness based on business continuity objectives.", ["BCP.CONTINUITY"]),
    C("ISO27001", "A.8.13", "Information backup", "Maintain and regularly test backup copies of information, software and systems under an agreed backup policy.", ["BCP.CONTINUITY"]),
    C("ISO27001", "A.8.10", "Information deletion", "Delete information stored in systems, devices or other media when it is no longer required.", ["DATA.RETENTION_LIMIT", "DATA.ERASURE"], obligation="erase"),
    C("ISO27001", "A.5.33", "Protection of records", "Protect records from loss, destruction, falsification, unauthorised access and unauthorised release, in line with legal requirements.", ["DATA.RECORDS_RETENTION"], obligation="retain"),
    C("ISO27001", "A.5.34", "Privacy and protection of PII", "Identify and meet requirements for the preservation of privacy and protection of personally identifiable information under applicable laws.", ["DATA.RETENTION_LIMIT"], scope="personal_data", obligation="limit"),
    C("ISO27001", "A.5.19", "Information security in supplier relationships", "Define and implement processes to manage the security risks of using suppliers' products or services.", ["SUPPLIER.MANAGEMENT"], scope="outsourced_services"),
    # ------------------------------------------------------------ ISO/IEC 42001:2023
    C("ISO42001", "5.2", "AI policy", "Top management shall establish an AI policy that fits the organisation's purpose and commits to meeting applicable requirements.", ["AI.GOVERNANCE"], scope="ai_systems", obligation="govern"),
    C("ISO42001", "A.3.2", "AI roles and responsibilities", "Define and allocate roles and responsibilities for AI according to the needs of the organisation.", ["AI.GOVERNANCE"], scope="ai_systems", obligation="govern"),
    C("ISO42001", "6.1.2", "AI risk assessment", "Define and apply an AI risk assessment process that identifies, analyses and evaluates AI risks consistently.", ["AI.RISK_IMPACT", "RISK.ASSESSMENT"], scope="ai_systems", obligation="assess"),
    C("ISO42001", "A.5.2", "AI system impact assessment process", "Establish a process to assess the potential consequences of an AI system for individuals, groups and society throughout its life cycle.", ["AI.RISK_IMPACT"], scope="ai_systems", obligation="assess"),
    C("ISO42001", "A.6.2.4", "AI system verification and validation", "Define and document verification and validation measures for the AI system and criteria for their use.", ["AI.PROMPT_INJECTION_DEFENCE", "APPSEC.TESTING"], scope="ai_systems", obligation="test"),
    C("ISO42001", "A.6.2.6", "AI system operation and monitoring", "Define the elements needed for ongoing operation of the AI system, including monitoring, repairs, updates and support.", ["LOGGING.MONITORING", "AI.PROMPT_INJECTION_DEFENCE"], scope="ai_systems"),
    C("ISO42001", "A.6.2.8", "AI system recording of event logs", "Determine at which phases of the AI system life cycle event logs are kept, at least while the system is in use.", ["LOGGING.MONITORING", "LOGGING.RETENTION"], scope="ai_systems", obligation="retain"),
    C("ISO42001", "A.7.4", "Quality of data for AI systems", "Define requirements for data quality and ensure data used to develop and operate the AI system meets them.", ["AI.DATA_GOVERNANCE"], scope="ai_systems"),
    C("ISO42001", "A.7.5", "Data provenance", "Define and document a process for recording the provenance of data used in AI systems across their life cycle.", ["AI.DATA_GOVERNANCE"], scope="ai_systems"),
    C("ISO42001", "A.9.2", "Processes for responsible use of AI systems", "Define and document processes for the responsible use of AI systems, including required human oversight.", ["AI.HUMAN_OVERSIGHT"], scope="ai_systems", obligation="govern"),
    C("ISO42001", "A.9.4", "Intended use of the AI system", "Ensure the AI system is used according to its intended uses and accompanying documentation.", ["AI.HUMAN_OVERSIGHT", "AI.GOVERNANCE"], scope="ai_systems", obligation="govern"),
    C("ISO42001", "A.8.4", "Communication of incidents", "Determine and document a plan for communicating incidents to users of the AI system.", ["IR.BREACH_NOTIFICATION", "IR.RESPONSE"], scope="ai_systems", obligation="notify"),
    C("ISO42001", "A.10.3", "Suppliers", "Establish a process so that the use of services, products or materials from suppliers aligns with the organisation's approach to responsible AI.", ["SUPPLIER.MANAGEMENT"], scope="ai_systems"),
    # ------------------------------------------------------------ PCI DSS v4.0
    C("PCI-DSS", "1.3.2", "Restrict outbound traffic from the cardholder data environment", "Outbound traffic from the cardholder data environment is restricted to only what is necessary, and all other traffic is specifically denied.", ["NETWORK.EGRESS_CONTROL"], scope="cardholder_data"),
    C("PCI-DSS", "2.2.1", "Secure configuration standards", "Configuration standards are developed, implemented and maintained for all system components, addressing known vulnerabilities.", ["APPSEC.SECURE_CONFIGURATION"], scope="cardholder_data"),
    C("PCI-DSS", "3.2.1", "Keep stored account data to a minimum", "Account data storage is kept to a minimum through retention and disposal policies, with data that exceeds the retention period securely deleted.", ["DATA.RETENTION_LIMIT"], scope="cardholder_data", obligation="limit", review_days=90),
    C("PCI-DSS", "3.5.1", "Render the PAN unreadable", "The primary account number is rendered unreadable anywhere it is stored, using strong cryptography, truncation, tokens or one-way hashes.", ["CRYPTO.DATA_PROTECTION"], scope="cardholder_data"),
    C("PCI-DSS", "3.6.1", "Protect cryptographic keys", "Procedures are defined and implemented to protect cryptographic keys used to protect stored account data against disclosure and misuse.", ["CRYPTO.KEY_MANAGEMENT"], scope="cardholder_data"),
    C("PCI-DSS", "4.2.1", "Strong cryptography in transit", "Strong cryptography and security protocols safeguard the PAN during transmission over open, public networks.", ["CRYPTO.DATA_PROTECTION"], scope="cardholder_data"),
    C("PCI-DSS", "6.2.4", "Prevent common software attacks", "Software engineering techniques prevent or mitigate common attacks, including injection, attacks on business logic, access control and cross-site scripting.", ["APPSEC.INPUT_VALIDATION", "APPSEC.OUTPUT_ENCODING", "APPSEC.BUSINESS_LOGIC", "ACCESS.AUTHORIZATION"], scope="cardholder_data"),
    C("PCI-DSS", "6.4.1", "Protect public-facing web applications", "Public-facing web applications are protected against attacks, by application security reviews at least once every 12 months or by an automated solution that detects and prevents web attacks.", ["APPSEC.TESTING", "NETWORK.EGRESS_CONTROL"], scope="cardholder_data", obligation="test", frequency_months=12),
    C("PCI-DSS", "11.4.1", "Penetration testing", "A penetration testing methodology is defined and external and internal penetration tests are performed at least once every 12 months and after significant change.", ["APPSEC.TESTING"], scope="cardholder_data", obligation="test", frequency_months=12),
    C("PCI-DSS", "7.2.1", "Access by need to know", "An access control model is defined that grants access based on business need, job classification and least privilege.", ["ACCESS.AUTHORIZATION"], scope="cardholder_data"),
    C("PCI-DSS", "8.4.2", "Multi-factor authentication", "Multi-factor authentication is implemented for all access into the cardholder data environment.", ["ACCESS.AUTHENTICATION"], scope="cardholder_data"),
    C("PCI-DSS", "8.2.8", "Idle session timeout", "If a user session has been idle for more than 15 minutes, the user must re-authenticate.", ["ACCESS.SESSION_MANAGEMENT"], scope="cardholder_data", idle_timeout_minutes=15),
    C("PCI-DSS", "10.2.1", "Audit logs are enabled", "Audit logs are enabled and active for all system components and cardholder data.", ["LOGGING.MONITORING"], scope="cardholder_data"),
    C("PCI-DSS", "10.5.1", "Retain audit log history", "Audit log history is retained for at least 12 months, with at least the most recent three months immediately available for analysis.", ["LOGGING.RETENTION"], scope="security_logs", obligation="retain", retention_min_months=12),
    C("PCI-DSS", "12.10.1", "Incident response plan", "An incident response plan exists and is ready to be activated in the event of a suspected or confirmed security incident.", ["IR.RESPONSE"], scope="cardholder_data"),
    C("PCI-DSS", "12.3.1", "Targeted risk analysis", "Each requirement that allows flexibility is supported by a documented targeted risk analysis.", ["RISK.ASSESSMENT"], scope="cardholder_data", obligation="assess"),
    C("PCI-DSS", "12.8.2", "Written agreements with service providers", "Written agreements with third-party service providers include their acknowledgement of responsibility for the security of account data.", ["SUPPLIER.MANAGEMENT"], scope="cardholder_data"),
    # ------------------------------------------------------------ GDPR
    C("GDPR", "Art. 5(1)(e)", "Storage limitation", "Personal data is kept in a form that permits identification of data subjects for no longer than is necessary for the purposes of processing.", ["DATA.RETENTION_LIMIT"], scope="personal_data", obligation="limit"),
    C("GDPR", "Art. 17", "Right to erasure", "The data subject has the right to obtain erasure of personal data without undue delay, except where processing is necessary to comply with a legal obligation or for legal claims.", ["DATA.ERASURE"], scope="personal_data", obligation="erase", has_legal_obligation_exemption=True),
    C("GDPR", "Art. 22", "Automated individual decision-making", "A person has the right not to be subject to a decision based solely on automated processing that significantly affects them, and to obtain human intervention.", ["AI.HUMAN_OVERSIGHT"], scope="personal_data", obligation="govern"),
    C("GDPR", "Art. 25", "Data protection by design and by default", "Implement technical and organisational measures designed to apply data protection principles, and process by default only the data necessary.", ["APPSEC.BUSINESS_LOGIC", "DATA.RETENTION_LIMIT"], scope="personal_data"),
    C("GDPR", "Art. 28", "Processor", "Processing by a processor is governed by a contract that binds it to the controller's instructions and to appropriate security.", ["SUPPLIER.MANAGEMENT"], scope="personal_data"),
    C("GDPR", "Art. 32", "Security of processing", "Implement measures appropriate to the risk, including pseudonymisation and encryption, ongoing confidentiality, integrity, availability and resilience, timely restoration, and regular testing.", ["CRYPTO.DATA_PROTECTION", "APPSEC.TESTING", "BCP.CONTINUITY", "ACCESS.AUTHORIZATION"], scope="personal_data"),
    C("GDPR", "Art. 33", "Notification of a personal data breach to the supervisory authority", "The controller notifies the supervisory authority without undue delay and, where feasible, not later than 72 hours after becoming aware of a personal data breach.", ["IR.BREACH_NOTIFICATION"], scope="personal_data", obligation="notify", deadline_hours=72, notify_to="supervisory authority"),
    C("GDPR", "Art. 34", "Communication of a personal data breach to the data subject", "When a breach is likely to result in a high risk to individuals, the controller communicates it to the data subject without undue delay.", ["IR.BREACH_NOTIFICATION"], scope="personal_data", obligation="notify", notify_to="data subjects"),
    C("GDPR", "Art. 35", "Data protection impact assessment", "Where processing is likely to result in a high risk, the controller carries out an assessment of the impact on the protection of personal data before processing.", ["RISK.ASSESSMENT", "AI.RISK_IMPACT"], scope="personal_data", obligation="assess"),
    C("GDPR", "Art. 37", "Designation of the data protection officer", "A data protection officer is designated where core activities involve large-scale regular monitoring or sensitive data.", ["DATA.DPO"], scope="personal_data", obligation="govern"),
    C("GDPR", "Art. 44", "General principle for transfers", "Personal data is transferred to a third country only if the conditions of the Regulation, such as adequacy or appropriate safeguards, are met.", ["DATA.TRANSFER"], scope="personal_data", obligation="transfer", transfer="allowed with safeguards"),
    # ------------------------------------------------------------ NIST SP 800-53 Rev. 5
    C("NIST-800-53", "AC-6", "Least privilege", "Employ the principle of least privilege, allowing only authorised accesses necessary to accomplish assigned tasks.", ["ACCESS.AUTHORIZATION"]),
    C("NIST-800-53", "AC-3", "Access enforcement", "Enforce approved authorisations for logical access to information and system resources.", ["ACCESS.AUTHORIZATION"]),
    C("NIST-800-53", "IA-2", "Identification and authentication", "Uniquely identify and authenticate organisational users, with multi-factor authentication for privileged and non-privileged accounts.", ["ACCESS.AUTHENTICATION"]),
    C("NIST-800-53", "AC-12", "Session termination", "Automatically terminate a user session after defined conditions or trigger events.", ["ACCESS.SESSION_MANAGEMENT"]),
    C("NIST-800-53", "SC-23", "Session authenticity", "Protect the authenticity of communications sessions, including invalidating session identifiers at logout and generating unique identifiers.", ["ACCESS.SESSION_MANAGEMENT"]),
    C("NIST-800-53", "SI-10", "Information input validation", "Check the validity of information inputs to the system.", ["APPSEC.INPUT_VALIDATION"]),
    C("NIST-800-53", "SI-15", "Information output filtering", "Validate information output from software programs to ensure it is consistent with the expected content.", ["APPSEC.OUTPUT_ENCODING"]),
    C("NIST-800-53", "CM-6", "Configuration settings", "Establish, document and implement configuration settings that reflect the most restrictive mode consistent with operational requirements.", ["APPSEC.SECURE_CONFIGURATION"]),
    C("NIST-800-53", "SA-8", "Security and privacy engineering principles", "Apply security and privacy engineering principles in the specification, design, development and modification of the system.", ["APPSEC.BUSINESS_LOGIC"]),
    C("NIST-800-53", "CA-8", "Penetration testing", "Conduct penetration testing at a defined frequency on defined systems or components.", ["APPSEC.TESTING"], obligation="test"),
    C("NIST-800-53", "RA-5", "Vulnerability monitoring and scanning", "Monitor and scan for vulnerabilities and remediate them within organisation-defined response times.", ["APPSEC.TESTING"], obligation="test"),
    C("NIST-800-53", "SC-28", "Protection of information at rest", "Protect the confidentiality and integrity of information at rest.", ["CRYPTO.DATA_PROTECTION"]),
    C("NIST-800-53", "SC-8", "Transmission confidentiality and integrity", "Protect the confidentiality and integrity of transmitted information.", ["CRYPTO.DATA_PROTECTION"]),
    C("NIST-800-53", "SC-12", "Cryptographic key establishment and management", "Establish and manage cryptographic keys when cryptography is employed within the system.", ["CRYPTO.KEY_MANAGEMENT"]),
    C("NIST-800-53", "SC-7", "Boundary protection", "Monitor and control communications at external and key internal managed interfaces, and connect to external networks only through managed interfaces.", ["NETWORK.EGRESS_CONTROL"]),
    C("NIST-800-53", "AU-2", "Event logging", "Identify the types of events the system is capable of logging in support of the audit function.", ["LOGGING.MONITORING"]),
    C("NIST-800-53", "SI-4", "System monitoring", "Monitor the system to detect attacks, indicators of potential attacks and unauthorised connections.", ["LOGGING.MONITORING"]),
    C("NIST-800-53", "AU-11", "Audit record retention", "Retain audit records for an organisation-defined period to support after-the-fact investigations and meet regulatory requirements.", ["LOGGING.RETENTION"], scope="security_logs", obligation="retain"),
    C("NIST-800-53", "IR-4", "Incident handling", "Implement an incident handling capability covering preparation, detection and analysis, containment, eradication and recovery.", ["IR.RESPONSE"]),
    C("NIST-800-53", "IR-6", "Incident reporting", "Require personnel to report suspected incidents within an organisation-defined time and report incident information to defined authorities.", ["IR.BREACH_NOTIFICATION"], obligation="notify"),
    C("NIST-800-53", "CP-2", "Contingency plan", "Develop a contingency plan that identifies essential functions, recovery objectives, restoration priorities and metrics.", ["BCP.CONTINUITY"]),
    C("NIST-800-53", "CP-9", "System backup", "Conduct backups of user-level and system-level information at a frequency consistent with recovery time and recovery point objectives.", ["BCP.CONTINUITY"]),
    C("NIST-800-53", "RA-3", "Risk assessment", "Conduct a risk assessment, including the likelihood and magnitude of harm, and update it at a defined frequency.", ["RISK.ASSESSMENT"], obligation="assess"),
    C("NIST-800-53", "SR-3", "Supply chain controls and processes", "Establish processes to identify and address weaknesses in the supply chain elements and processes.", ["SUPPLIER.MANAGEMENT"], scope="outsourced_services"),
    C("NIST-800-53", "SI-12", "Information management and retention", "Manage and retain information within the system and information output according to applicable laws and operational requirements.", ["DATA.RETENTION_LIMIT", "DATA.RECORDS_RETENTION"], obligation="retain"),
    # ------------------------------------------------------------ NIST SP 800-30 Rev. 1
    C("NIST-800-30", "Step 1", "Prepare for the assessment", "Identify the purpose, scope, assumptions, constraints, information sources and the risk model to be used.", ["RISK.ASSESSMENT"], obligation="assess"),
    C("NIST-800-30", "Step 2", "Conduct the assessment", "Identify threat sources and events, vulnerabilities and predisposing conditions; determine likelihood and impact; determine risk.", ["RISK.ASSESSMENT"], obligation="assess"),
    C("NIST-800-30", "Step 3", "Communicate results", "Communicate assessment results to decision makers and share risk-related information.", ["RISK.ASSESSMENT"], obligation="assess"),
    C("NIST-800-30", "Step 4", "Maintain the assessment", "Monitor risk factors on an ongoing basis and update the assessment when they change.", ["RISK.ASSESSMENT"], obligation="assess"),
    # ------------------------------------------------------------ Egypt PDPL (Law 151 of 2020)
    C("EG-PDPL", "Art. 2", "Rights of the data subject", "Personal data may be processed only with the data subject's explicit consent or as the law permits; the data subject may know, access, correct, erase or restrict processing of their data.", ["DATA.ERASURE"], scope="personal_data", obligation="erase"),
    C("EG-PDPL", "Art. 3", "Conditions for collecting and keeping personal data", "Personal data is collected for legitimate, specific and declared purposes, is accurate and secured, and is not kept longer than needed for its purpose.", ["DATA.RETENTION_LIMIT"], scope="personal_data", obligation="limit"),
    C("EG-PDPL", "Art. 4", "Obligations of the controller", "The controller takes the technical and organisational measures needed to protect personal data and keep it confidential, and keeps a record of processing.", ["CRYPTO.DATA_PROTECTION", "ACCESS.AUTHORIZATION"], scope="personal_data"),
    C("EG-PDPL", "Art. 5", "Obligations of the processor", "The processor processes personal data only under the controller's written instructions and protects and secures the processing.", ["SUPPLIER.MANAGEMENT"], scope="personal_data"),
    C("EG-PDPL", "Art. 7", "Notification of a personal data breach", "The controller and the processor notify the Personal Data Protection Centre within 72 hours of learning of a breach, and notify the data subject within three working days after notifying the Centre.", ["IR.BREACH_NOTIFICATION"], scope="personal_data", obligation="notify", deadline_hours=72, notify_to="Personal Data Protection Centre", subject_deadline_working_days=3),
    C("EG-PDPL", "Art. 8", "Data protection officer", "The legal representative of the controller or processor appoints a data protection officer who is registered with the Centre.", ["DATA.DPO"], scope="personal_data", obligation="govern"),
    C("EG-PDPL", "Art. 12", "Sensitive personal data", "Sensitive personal data, including financial data, may be collected, transferred, stored or processed only with a licence from the Centre and explicit written consent.", ["DATA.DPO", "CRYPTO.DATA_PROTECTION"], scope="personal_data", obligation="govern"),
    C("EG-PDPL", "Art. 14", "Cross-border transfer of personal data", "Personal data may be transferred to, or stored in, a foreign country only with a licence from the Centre and a level of protection not lower than that of this law.", ["DATA.TRANSFER"], scope="personal_data", obligation="transfer", transfer="licence required"),
    # ------------------------------------------------------------ Egypt AML Law 80 of 2002
    C("EG-AML", "Art. 9", "Record keeping by financial institutions", "Financial institutions keep records and documents of customers and of local and international transactions for not less than five years from the end of the dealing or the closing of the account.", ["DATA.RECORDS_RETENTION"], scope="financial_records", obligation="retain", retention_min_months=60),
]


def objective_name(key: str) -> str:
    return OBJECTIVES[key][0] if key in OBJECTIVES else key
