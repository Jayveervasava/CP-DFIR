"""Optional Sigma detection layer for Windows event logs.

CP-DFIR's own rules cover Windows, Linux and AWS with a small, explicit rule set. This module adds the community Sigma rules
(https://github.com/SigmaHQ/sigma) as a second detection layer for Windows records. Every Sigma hit becomes a flag on the
normalized event that the record produced (or on a new `sigma_detection` event when CP-DFIR's normalizer does not model that
record), so Sigma findings join the same entity graph, incidents, custody ledger and Merkle proofs as CP-DFIR's own rules.

The layer is off unless a rules folder is given (case setting `sigma_rules_dir`, or the DFIR_SIGMA_RULES environment variable).
Rules are parsed with pySigma; the condition tree pySigma builds is evaluated here directly on the event fields, so no SIEM
backend is needed.

Matching follows the Sigma specification: string values are case-insensitive and may contain * and ? wildcards (modifiers such
as contains, startswith, endswith, windash, base64offset are already expanded by pySigma); `re` values are Python regular
expressions searched in the field; numbers compare as numbers or as their text. Rules using features this evaluator does not
implement (field references to aggregations, placeholders, correlation rules) are skipped and counted, never half-evaluated.
"""
import glob
import hashlib
import ipaddress
import os
import re

LEVELS = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# logsource category -> (channel, event ids). Sysmon is the reference source for most categories (as in the Sigma project).
CATEGORY = {
    "process_creation": [("Microsoft-Windows-Sysmon/Operational", {1}), ("Security", {4688})],
    "network_connection": [("Microsoft-Windows-Sysmon/Operational", {3})],
    "sysmon_status": [("Microsoft-Windows-Sysmon/Operational", {4, 16})],
    "process_termination": [("Microsoft-Windows-Sysmon/Operational", {5})],
    "driver_load": [("Microsoft-Windows-Sysmon/Operational", {6})],
    "image_load": [("Microsoft-Windows-Sysmon/Operational", {7})],
    "create_remote_thread": [("Microsoft-Windows-Sysmon/Operational", {8})],
    "raw_access_thread": [("Microsoft-Windows-Sysmon/Operational", {9})],
    "process_access": [("Microsoft-Windows-Sysmon/Operational", {10})],
    "file_event": [("Microsoft-Windows-Sysmon/Operational", {11})],
    "registry_add": [("Microsoft-Windows-Sysmon/Operational", {12})],
    "registry_delete": [("Microsoft-Windows-Sysmon/Operational", {12})],
    "registry_set": [("Microsoft-Windows-Sysmon/Operational", {13})],
    "registry_rename": [("Microsoft-Windows-Sysmon/Operational", {14})],
    "registry_event": [("Microsoft-Windows-Sysmon/Operational", {12, 13, 14})],
    "create_stream_hash": [("Microsoft-Windows-Sysmon/Operational", {15})],
    "pipe_created": [("Microsoft-Windows-Sysmon/Operational", {17, 18})],
    "wmi_event": [("Microsoft-Windows-Sysmon/Operational", {19, 20, 21})],
    "dns_query": [("Microsoft-Windows-Sysmon/Operational", {22})],
    "file_delete": [("Microsoft-Windows-Sysmon/Operational", {23, 26})],
    "file_change": [("Microsoft-Windows-Sysmon/Operational", {2})],
    "clipboard_capture": [("Microsoft-Windows-Sysmon/Operational", {24})],
    "process_tampering": [("Microsoft-Windows-Sysmon/Operational", {25})],
    "file_block_executable": [("Microsoft-Windows-Sysmon/Operational", {27})],
    "file_block_shredding": [("Microsoft-Windows-Sysmon/Operational", {28})],
    "file_executable_detected": [("Microsoft-Windows-Sysmon/Operational", {29})],
    "ps_module": [("Microsoft-Windows-PowerShell/Operational", {4103})],
    "ps_script": [("Microsoft-Windows-PowerShell/Operational", {4104})],
    "ps_classic_start": [("Windows PowerShell", {400})],
    "ps_classic_provider_start": [("Windows PowerShell", {600})],
    "ps_classic_script": [("Windows PowerShell", {800})],
}
SERVICE = {
    "security": "Security", "system": "System", "application": "Application",
    "sysmon": "Microsoft-Windows-Sysmon/Operational",
    "powershell": "Microsoft-Windows-PowerShell/Operational", "powershell-classic": "Windows PowerShell",
    "windefend": "Microsoft-Windows-Windows Defender/Operational",
    "taskscheduler": "Microsoft-Windows-TaskScheduler/Operational",
    "wmi": "Microsoft-Windows-WMI-Activity/Operational",
    "dns-server": "DNS Server", "bits-client": "Microsoft-Windows-Bits-Client/Operational",
    "codeintegrity-operational": "Microsoft-Windows-CodeIntegrity/Operational",
    "firewall-as": "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
    "terminalservices-localsessionmanager": "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
    "ntlm": "Microsoft-Windows-NTLM/Operational", "applocker": None, "msexchange-management": "MSExchange Management",
    "driver-framework": "Microsoft-Windows-DriverFrameworks-UserMode/Operational",
    "security-mitigations": None, "diagnosis-scripted": "Microsoft-Windows-Diagnosis-Scripted/Operational",
    "openssh": "OpenSSH/Operational", "smbclient-security": "Microsoft-Windows-SmbClient/Security",
    "smbclient-connectivity": "Microsoft-Windows-SmbClient/Connectivity",
    "ldap": "Microsoft-Windows-LDAP-Client/Debug", "appxdeployment-server": "Microsoft-Windows-AppXDeploymentServer/Operational",
    "printservice-admin": "Microsoft-Windows-PrintService/Admin", "printservice-operational": "Microsoft-Windows-PrintService/Operational",
    "shell-core": "Microsoft-Windows-Shell-Core/Operational", "vhdmp": "Microsoft-Windows-VHDMP/Operational",
    "lsa-server": "Microsoft-Windows-LSA/Operational", "capi2": "Microsoft-Windows-CAPI2/Operational",
    "certificateservicesclient-lifecycle-system": "Microsoft-Windows-CertificateServicesClient-Lifecycle-System/Operational",
    "dhcp": "Microsoft-Windows-DHCP-Server/Operational", "hyper-v-worker": "Microsoft-Windows-Hyper-V-Worker",
    "kernel-shimengine": "Microsoft-Windows-Kernel-ShimEngine/Operational",
    "microsoft-servicebus-client": "Microsoft-ServiceBus-Client",
    "appmodel-runtime": "Microsoft-Windows-AppModel-Runtime/Admin",
    "appxpackaging-om": "Microsoft-Windows-AppxPackaging/Operational",
    "iis-configuration": "Microsoft-IIS-Configuration/Operational", "dns-client": "Microsoft-Windows-DNS Client Events/Operational",
}
# Security 4688 uses other field names than Sysmon event 1; process_creation rules are written for the Sysmon names.
FIELD_ALIASES_4688 = {"Image": "NewProcessName", "ParentImage": "ParentProcessName", "User": "SubjectUserName",
                      "LogonId": "SubjectLogonId", "ProcessId": "NewProcessId", "ParentProcessId": "ProcessId",
                      "IntegrityLevel": "MandatoryLabel"}


class Unsupported(Exception):
    pass


def _sigma_string_regex(s):
    from sigma.types import SpecialChars
    out = []
    for part in s.s:
        if isinstance(part, str):
            out.append(re.escape(part))
        elif part == SpecialChars.WILDCARD_MULTI:
            out.append(".*")
        elif part == SpecialChars.WILDCARD_SINGLE:
            out.append(".")
        else:
            raise Unsupported("placeholder")
    return re.compile("^" + "".join(out) + "$", re.I | re.S)


def _compile_value(field, v):
    """Returns predicate(fields) for one field/value comparison."""
    from sigma import types as T
    name = type(v).__name__
    get = (lambda f: _field(f, field)) if field is not None else None

    def any_value(pred):
        if field is None:                                       # keyword search: any field value
            return lambda f: any(pred(str(x)) for x in f.values() if x is not None)
        return lambda f: (lambda x: x is not None and pred(str(x)))(get(f))

    if isinstance(v, T.SigmaExpansion):                         # e.g. windash: any of the expanded values
        parts = [_compile_value(field, x) for x in v.values]
        return lambda f: any(p(f) for p in parts)
    if isinstance(v, T.SigmaString):
        if not v.contains_special():
            low = v.to_plain().lower()
            return any_value(lambda x: x.lower() == low)
        rx = _sigma_string_regex(v)
        return any_value(lambda x: rx.match(x) is not None)
    if isinstance(v, T.SigmaRegularExpression):
        flags = 0
        try:
            for fl in (v.flags or ()):
                flags |= {"IGNORECASE": re.I, "MULTILINE": re.M, "DOTALL": re.S}.get(getattr(fl, "name", str(fl)), 0)
        except Exception:
            pass
        pat = v.regexp.to_plain() if hasattr(v.regexp, "to_plain") else str(v.regexp)
        rx = re.compile(pat, flags)
        return any_value(lambda x: rx.search(x) is not None)
    if isinstance(v, T.SigmaNumber):
        n = v.number

        def num_eq(x):
            x = x.strip()
            try:
                return int(x, 0) == n if isinstance(n, int) else float(x) == n
            except ValueError:
                return x == str(n)
        return any_value(num_eq)
    if isinstance(v, T.SigmaBool):
        b = "true" if v.boolean else "false"
        return any_value(lambda x: x.lower() == b)
    if isinstance(v, T.SigmaNull):
        if field is None:
            raise Unsupported("null keyword")
        return lambda f: get(f) in (None, "")
    if isinstance(v, T.SigmaExists):
        want = v.exists
        return lambda f: (get(f) is not None) == want
    if isinstance(v, T.SigmaCompareExpression):
        num = v.number.number
        op = v.op.name

        def cmp(x):
            try:
                y = float(x.strip())
            except ValueError:
                return False
            return {"LT": y < num, "LTE": y <= num, "GT": y > num, "GTE": y >= num}[op]
        return any_value(cmp)
    if isinstance(v, T.SigmaCIDRExpression):
        nets = [ipaddress.ip_network(str(n), strict=False) for n in (v.network if isinstance(v.network, (list, tuple)) else [v.network])]

        def in_net(x):
            try:
                a = ipaddress.ip_address(x.strip())
            except ValueError:
                return False
            return any(a.version == n.version and a in n for n in nets)
        return any_value(in_net)
    if isinstance(v, T.SigmaFieldReference):
        other = v.field
        return lambda f: get(f) is not None and _field(f, other) is not None and str(get(f)).lower() == str(_field(f, other)).lower()
    raise Unsupported(name)


def _field(fields, name):
    v = fields.get(name)
    if v is None:
        v = fields.get("\x00lc", {}).get(name.lower())
    return v


def _compile(node):
    from sigma import conditions as C
    if isinstance(node, C.ConditionAND):
        parts = [_compile(a) for a in node.args]
        return lambda f: all(p(f) for p in parts)
    if isinstance(node, C.ConditionOR):
        parts = [_compile(a) for a in node.args]
        return lambda f: any(p(f) for p in parts)
    if isinstance(node, C.ConditionNOT):
        p = _compile(node.args[0])
        return lambda f: not p(f)
    if isinstance(node, C.ConditionFieldEqualsValueExpression):
        return _compile_value(node.field, node.value)
    if isinstance(node, C.ConditionValueExpression):
        return _compile_value(None, node.value)
    raise Unsupported(type(node).__name__)


def _techniques(tags):
    out = []
    for t in tags:
        s = str(t).lower()
        m = re.fullmatch(r"attack\.(t\d{4}(?:\.\d{3})?)", s)
        if m:
            out.append(m.group(1).upper())
    return sorted(set(out))


class SigmaRuleSet:
    """Compiled Sigma rules for Windows logs, indexed by (channel, event id) for speed."""

    def __init__(self, rules_dir, min_level="low"):
        from sigma.rule import SigmaRule
        self.rules_dir = os.path.abspath(rules_dir)
        self.min_level = LEVELS[min_level]
        self.loaded, self.skipped = [], {}
        self.by_channel = {}        # channel -> list of (eids or None, rule)
        files = sorted(glob.glob(os.path.join(self.rules_dir, "**", "*.yml"), recursive=True))
        digest = hashlib.sha256()
        for path in files:
            with open(path, "rb") as fh:
                raw = fh.read()
            digest.update(os.path.relpath(path, self.rules_dir).replace("\\", "/").encode() + b"\0" + raw)
            try:
                text = raw.decode("utf-8")
                if "\ncorrelation:" in text or text.startswith("correlation:"):
                    self._skip("correlation rule")
                    continue
                r = SigmaRule.from_yaml(text)
            except Exception as ex:
                self._skip(f"parse: {type(ex).__name__}")
                continue
            ls = r.logsource
            if (ls.product or "") != "windows":
                self._skip("not windows")
                continue
            lvl = LEVELS.get(str(r.level.name if hasattr(r.level, "name") else r.level).lower(), 2) if r.level else 2
            if lvl < self.min_level:
                self._skip("below level")
                continue
            status = str(getattr(r.status, "name", r.status) or "").lower()
            if status in ("deprecated", "unsupported"):
                self._skip(f"status {status}")
                continue
            targets = []
            if ls.category:
                if ls.category not in CATEGORY:
                    self._skip(f"category {ls.category}")
                    continue
                targets = CATEGORY[ls.category]
            elif ls.service:
                ch = SERVICE.get(ls.service)
                if not ch:
                    self._skip(f"service {ls.service}")
                    continue
                targets = [(ch, None)]
            else:
                self._skip("no logsource")
                continue
            try:
                preds = [_compile(c.parsed) for c in r.detection.parsed_condition]
            except Unsupported as ex:
                self._skip(f"unsupported {ex}")
                continue
            except Exception as ex:
                self._skip(f"compile: {type(ex).__name__}")
                continue
            rule = dict(id=str(r.id or os.path.basename(path)), title=r.title, level=[k for k, v in LEVELS.items() if v == lvl][0],
                        techniques=_techniques(r.tags), file=os.path.relpath(path, self.rules_dir).replace("\\", "/"),
                        match=(lambda f, ps=preds: any(p(f) for p in ps)))
            self.loaded.append(rule)
            for ch, eids in targets:
                self.by_channel.setdefault(ch, []).append((eids, rule))
        self.fingerprint = digest.hexdigest()

    def _skip(self, why):
        self.skipped[why] = self.skipped.get(why, 0) + 1

    def match(self, channel, eid, data, system):
        """data = EventData fields, system = {Channel, EventID, Provider_Name, Computer}. Returns matching rules."""
        cands = self.by_channel.get(channel)
        if not cands:
            return []
        fields = dict(data)
        fields.update(system)
        if channel == "Security" and eid == 4688:
            for sysmon_name, sec_name in FIELD_ALIASES_4688.items():
                if sysmon_name not in fields and sec_name in data:
                    fields[sysmon_name] = data[sec_name]
        fields["\x00lc"] = {k.lower(): v for k, v in fields.items() if isinstance(k, str)}
        hits = []
        for eids, rule in cands:
            if eids is not None and eid not in eids:
                continue
            try:
                if rule["match"](fields):
                    hits.append(rule)
            except Exception:
                continue
        return hits

    def summary(self):
        return dict(rules_dir=self.rules_dir, loaded=len(self.loaded), skipped=dict(sorted(self.skipped.items())),
                    fingerprint=self.fingerprint[:16], min_level=[k for k, v in LEVELS.items() if v == self.min_level][0])


_CACHE = {}


def load(rules_dir, min_level="low"):
    """Cached rule set for a folder (parsing ~2,400 rules takes a while)."""
    key = (os.path.abspath(rules_dir), min_level)
    if key not in _CACHE:
        _CACHE[key] = SigmaRuleSet(rules_dir, min_level)
    return _CACHE[key]


def rules_dir_from(cfg):
    d = (cfg or {}).get("sigma_rules_dir") or os.environ.get("DFIR_SIGMA_RULES")
    return d if d and os.path.isdir(d) else None
