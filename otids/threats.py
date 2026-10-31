"""Link between corpus attack types and the threat map; docs/07-cartographie-des-menaces.md is the source of truth."""

# Corpus type -> OT threat, ATT&CK for ICS v20 techniques, scenario and risk of docs/07 (sections 6, 7 and 9).
CORPUS_THREATS = {
    "scanning": ("Reconnaissance", ["T0846", "T0840"], "S1", "R01"),
    "dos": ("Déni de service", ["T0814"], "S2", "R02"),
    "ddos": ("Déni de service distribué", ["T0814"], "S2", "R02"),
    "password": ("Identifiants devinés pour l'accès distant", ["T0859"], "S6", "R06"),
    "injection": ("Exploitation d'une application web", ["T0819"], "S9", "R09"),
    "xss": ("Exploitation d'une application web", ["T0819"], "S9", "R09"),
    "mitm": ("Interception", ["T0830"], "S5", "R05"),
    "backdoor": ("Porte dérobée, canal de commande", ["T0869", "T0885"], "S9", "R09"),
    "ransomware": ("Rançongiciel", ["T0881", "T0828"], "S4", "R04"),
}

# Risk register of docs/07 (section 7), in priority order: title and initial level.
RISKS = {
    "R03": ("Commande Modbus non autorisée", "9 élevé"),
    "R04": ("Rançongiciel propagé depuis l'IT", "9 élevé"),
    "R06": ("Abus de l'accès distant", "9 élevé"),
    "R02": ("Déni de service sur la supervision", "6 moyen"),
    "R05": ("Interception supervision ↔ automate", "6 moyen"),
    "R09": ("Application web de la DMZ exploitée", "6 moyen"),
    "R10": ("Support amovible infecté", "6 moyen"),
    "R07": ("Neutralisation du SIS", "4 moyen"),
    "R08": ("Vol de données d'exploitation", "4 moyen"),
    "R01": ("Reconnaissance depuis un poste transitoire", "3 faible"),
}

INDUSTRIAL_PORTS = {502: "Modbus/TCP", 20000: "DNP3", 4840: "OPC UA", 44818: "EtherNet/IP", 102: "S7comm"}

# Below this many test flows, a detection rate is reported but not taken as evidence.
MIN_SUPPORT = 30
