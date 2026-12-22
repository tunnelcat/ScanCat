"""nmap scan modules.

Each scan mode is its own module (nmap-ping, nmap-fast, ...) sharing NmapBase,
so they can be enabled/disabled individually and run concurrently like recon
modules. All modes share one `nmap/` working dir under the subfolder; each
writes its own <mode>.{targets,excludes} inputs and, via -oA, its own
<mode>.{nmap,gnmap,xml} outputs there.

Scan-phase modes focus solely on port discovery (no -sV/-sC); service and
default-script detection is split into the vuln-phase nmap-tcp-known-sVC mode,
which re-scans only the ports earlier scans found open (read from scancat.db).

Targets come from the subfolder's *scan* scope: in-scope entries -> targets,
exclusions -> excludes (nmap-tcp-known-sVC is the exception - its targets are
the open-port IPs from scancat.db). IP ranges (a.b.c.d-a.b.c.d) are rewritten
into nmap's octet-range notation (10.1-2.3-4.5-6) rather than a pile of CIDRs,
which is exact and far more readable; IPv6 ranges fall back to CIDR summarization.

Raw scans (-sS/-sU/-O/...) need root: when a selected mode requires it and we
aren't root, scancat primes sudo before the run (see scancat.main) and each such
mode is launched as `sudo -n nmap ...`.

adapt() parses each mode's own <mode>.xml into ports + NSE scripts (and the
hosts/ips/resolutions the addresses imply, plus any -O/-A OS match), which the
store upserts like any other module output.
"""
import asyncio
import ipaddress
import json
import os
import re
import shlex
import subprocess
import xml.etree.ElementTree as ET

from .base import BaseModule, Command, dedup_records, normalize_host
from ..store import SubfolderStore

# Applied to every preset mode; the custom mode overrides them with its own.
# --min-rate floors the send rate so scans don't crawl on slow targets.
# --stats-every makes nmap print a periodic progress line (% done + ETC) to
# stdout, so the status/focus view can show live progress without the
# interactive keypress (which nmap only reads from /dev/tty, not our pipe).
GLOBAL_FLAGS = ["-vv", "--resolve-all", "--unique", "--min-rate", "5000",
                "--stats-every", "10s"]

# An nmap that doesn't know an option rejects it and exits before scanning
# anything, so a mode's flags are checked against the installed binary first
# (see usable_flags). Older builds are the usual reason - --resolve-all and
# --unique need 7.90+ - but custom flags with a typo land here too.
# The separator class must exclude '-', or it eats the option's own dashes.
_RE_UNRECOGNIZED = re.compile(
    r"(?i)(?:unrecognized|unrecognised|unknown|invalid|illegal) option\b[^\w-]*"
    r"(--?[A-Za-z0-9][\w-]*)")

# Each pass drops one flag and re-checks; the bound just stops a pathological
# nmap from looping. Modes only carry a handful of flags anyway.
_MAX_FLAG_DROPS = 5

_flag_cache = {}


def usable_flags(flags, prefix=()):
    """Return (kept, dropped): `flags` with any option this nmap doesn't
    recognize removed.

    Asks nmap itself, because `nmap -h` doesn't list every option it accepts.
    The whole flag set is checked in one go against `-iL /dev/null`: with no
    targets nmap still parses its arguments, then exits 0 having sent nothing.
    (A list scan would be wrong here - -sL refuses to combine with a scan type
    or a port spec, so it reports perfectly good flags like -p- and
    --defeat-rst-ratelimit as broken.)

    Only an "unrecognized option" message causes a drop. Any other failure -
    sudo refusing, -sS without root, a missing binary - tells us nothing about
    the flags, so they're left alone and the real run reports the problem.

    `prefix` is the launcher the command will use (["sudo", "-n"] for raw scan
    modes). Probing through it matters: sudo resolves the binary via its own
    secure_path, so `sudo nmap` can be an older build than the `nmap` first on
    your PATH. Cached per (prefix, flags)."""
    key = (tuple(prefix), tuple(flags))
    if key in _flag_cache:
        return _flag_cache[key]

    kept, dropped = list(flags), []
    for _ in range(_MAX_FLAG_DROPS):
        try:
            proc = subprocess.run(
                list(prefix) + ["nmap"] + kept + ["-iL", os.devnull],
                capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.SubprocessError):
            break                       # can't tell; let the real run speak
        if proc.returncode == 0:
            break
        m = _RE_UNRECOGNIZED.search((proc.stdout or "") + (proc.stderr or ""))
        if not m or m.group(1) not in kept:
            break                       # failed for some other reason
        bad = kept.index(m.group(1))
        # Take the flag's value with it, or nmap would read the orphan as a
        # target. Our argv only holds flags and their values (targets arrive
        # via -iL), so a following non-dash token always belongs to the flag.
        end = bad + 1
        if end < len(kept) and not kept[end].startswith("-"):
            end += 1
        dropped += kept[bad:end]
        del kept[bad:end]

    _flag_cache[key] = (kept, dropped)
    return _flag_cache[key]


# Lines worth surfacing live from nmap's -vv firehose (see NmapBase.emit).
_RE_PORT = re.compile(r"Discovered open port (\d+)/(\w+) on (\S+)")
# nmap's REASON column vocabulary (portreasons.cc). The column only appears
# with --reason, which -vv implies - so a mode that sets its own flags without
# -vv (nmap-custom) has no REASON at all. Matching the reason against this list
# instead of "any token" is what lets it be optional: without it, a version
# banner gets eaten as the reason and the real version is reported short
# ("OpenSSH 8.9p1" read as "8.9p1"). An unlisted reason just falls through to
# the version group, the same as before.
_REASONS = (
    "syn-ack", "syn", "split-handshake-syn", "conn-refused", "proto-refused",
    "reset", "no-response", "unknown-response", "localhost-response",
    "script-set", "user-set", "arp-response", "nd-response", "tcp-response",
    "udp-response", "sctp-init-ack", "sctp-abort", "echo-reply", "perm-denied",
    "no-route", "beyond-scope", "reject-route", "fragmentation-required",
    "source-quench", "time-exceeded", "param-problem", "admin-prohibited",
    "host-prohibited", "net-prohibited", "dest-unreach", "host-unreach",
    "net-unreach", "proto-unreach", "port-unreach",
)
# A port row from the per-host report table, e.g.
#   "22/tcp open ssh syn-ack ttl 64 OpenSSH 6.6.1p1 Ubuntu"  ->  port/proto/
# state/service/version. The reason token (+ optional "ttl N") is matched but
# dropped. Printed as each host completes, carrying the -sV/-sC detail.
_RE_PORTLINE = re.compile(
    r"^(\d+)/(tcp|udp|sctp)\s+(\S+)\s+(\S+)"
    r"(?:\s+(?:" + "|".join(_REASONS) + r")(?:\s+ttl\s+\d+)?)?"
    r"(?:\s+(.*\S))?\s*$")
_RE_REPORT = re.compile(r"Nmap scan report for (.+)")
_RE_HOST_UP = re.compile(r"Host is up(?:, received (\S+))?")

# nmap options that require raw sockets (root). Used to decide when to sudo.
ROOT_FLAGS = {
    "-sS", "-sU", "-sN", "-sF", "-sX", "-sA", "-sW", "-sM",
    "-sO", "-sY", "-sZ", "-O", "-A", "-PO", "-PE", "-PP", "-PM",
}


def needs_root(flags):
    return any(f in ROOT_FLAGS for f in flags)


def _parse_nmap_xml(path):
    """Parse an nmap XML file into its root element, tolerating the truncated
    file an interrupted scan leaves behind. nmap appends each host's
    <host>...</host> block whole as the host finishes but only writes the
    closing </nmaprun> when it completes; so on a parse error we salvage every
    host up to the last </host> and close the document ourselves. Returns None
    if the file is missing or too short to yield even one complete host."""
    if not path.exists():
        return None
    text = path.read_text(errors="replace")
    try:
        return ET.fromstring(text)
    except ET.ParseError:
        end = text.rfind("</host>")
        if end == -1:
            return None
        try:
            return ET.fromstring(text[:end + len("</host>")] + "</nmaprun>")
        except ET.ParseError:
            return None


def _int(s):
    try:
        return int(s)
    except (TypeError, ValueError):
        return None


def _script_data(elem):
    """Serialize an NSE <script>'s structured <table>/<elem> children to a JSON
    string (dict when every child is keyed, else a list), or None if the script
    only has flat text output."""
    def conv(node):
        kids = [c for c in node if c.tag in ("table", "elem")]
        if not kids:
            return (node.text or "").strip()
        if all(c.get("key") is not None for c in kids):
            return {c.get("key"): conv(c) for c in kids}
        return [conv(c) for c in kids]

    if not [c for c in elem if c.tag in ("table", "elem")]:
        return None
    try:
        return json.dumps(conv(elem))
    except (TypeError, ValueError):
        return None


def _octet_globs(lo, hi):
    """Rewrite an inclusive IPv4 integer range [lo, hi] as a minimal list of
    nmap octet-range expressions (e.g. '10.0.0.1-255', '10.1.2-255.0-255').

    Each expression is a cartesian product of octet specs; to stay a single
    contiguous block it fixes the octets above a 'boundary' octet, ranges the
    boundary octet, and leaves the octets below it full (0-255). We greedily
    take the largest aligned block at each step, so the union is exact."""
    out = []
    while lo <= hi:
        # Largest level L (trailing full octets) with lo aligned and at least
        # one whole block fitting under hi.
        level = 0
        for L in (1, 2, 3):
            block = 256 ** L
            if lo % block == 0 and lo + block - 1 <= hi:
                level = L
        block = 256 ** level
        boundary = 3 - level                 # index of the ranged octet
        a = (lo // block) % 256
        span = (hi - lo + 1) // block        # how many boundary steps fit
        b = min(255, a + span - 1)
        end = lo + (b - a + 1) * block - 1

        octets = [(lo >> (8 * (3 - i))) & 0xFF for i in range(4)]
        parts = []
        for i in range(4):
            if i < boundary:
                parts.append(str(octets[i]))
            elif i == boundary:
                parts.append(str(a) if a == b else f"{a}-{b}")
            else:
                parts.append("0-255")
        out.append(".".join(parts))
        lo = end + 1
    return out


def _expand_targets(rows):
    """Turn scope rows into nmap target lines. Domains/IPs/CIDRs pass through;
    IPv4 ranges become octet-range expressions, IPv6 ranges are summarized into
    CIDRs (nmap's octet trick is IPv4 only). Order-preserving dedup."""
    out = []
    for r in rows:
        if r["kind"] == "range":
            lo, hi = r["value"].split("-", 1)
            a, b = ipaddress.ip_address(lo), ipaddress.ip_address(hi)
            if a.version == 4:
                out.extend(_octet_globs(int(a), int(b)))
            else:
                out.extend(str(n) for n in
                           ipaddress.summarize_address_range(a, b))
        else:
            out.append(r["value"])
    seen, uniq = set(), []
    for t in out:
        if t not in seen:
            seen.add(t)
            uniq.append(t)
    return uniq


class NmapBase(BaseModule):
    binary = "nmap"
    module_class = "scan"
    out_datatypes = []       # scan output doesn't feed the recon dependency graph
    output_dir = "nmap"      # every mode writes into the shared nmap/ folder
    flags = []               # per-mode nmap flags
    use_global = True        # prepend GLOBAL_FLAGS (custom mode sets its own)
    show_host_up = False     # only the ping mode reports host-up in the TUI
    incremental = True       # upsert per host via ingest_stream, not at the end

    # --resolve-all noise is hidden; nmap's own error/warning lines are tagged.
    # Patterns are anchored to how nmap actually reports these, so they can't
    # match a port row's service banner (the buckets run before emit()).
    HIDE = [r"Hostname .* resolves to \d+ IPs"]
    ERROR = [r"QUITTING", r"(?i)^Failed\b", r"(?i)^Error\b", r"(?i)^dnet:",
             r"(?i)^nmap: ", r"(?i)\bpermission denied\b",
             r"(?i)\bnot permitted\b"]
    WARN = [r"(?i)^Warning\b"]

    def launcher(self):
        """Command prefix nmap runs behind. Raw scans (-sS/-sU/-O/...) need root:
        creds are primed before the run, so -n fails fast instead of hanging on
        a prompt inside the TUI."""
        if self.requires_root() and getattr(self.proj, "use_sudo", False):
            return ["sudo", "-n"]
        return []

    def nmap_flags(self):
        # Check the whole set, so a custom mode's typo is handled like an old
        # nmap missing --unique. Probe through the same launcher build() uses,
        # or we may test a different binary than the one that runs.
        flags = (GLOBAL_FLAGS if self.use_global else []) + list(self.flags)
        kept, dropped = usable_flags(flags, self.launcher())
        if dropped:
            self.notice(f"[!] this nmap doesn't recognize {' '.join(dropped)}; "
                        "running without it")
        return kept

    def requires_root(self):
        return needs_root(self.flags)

    def command_preview(self, proj):
        # Mirror of build()'s argv: the configured flags (unprobed - the real
        # run drops any this nmap doesn't know) with placeholders for the
        # scope-derived target/output paths. "sudo -n" shown when root's needed.
        flags = (GLOBAL_FLAGS if self.use_global else []) + list(self.flags)
        prefix = "sudo -n " if self.requires_root() else ""
        return f"{prefix}nmap {' '.join(flags)} -iL <targets> -oA <out>"

    def build(self, module_dir, domains):
        # Targets/exclusions come straight from the scan scope, not `domains`
        # (which is only the domain-kind entries).
        store = SubfolderStore(module_dir.parent / "scancat.db")
        rows = store.scope_active("scan")
        targets = _expand_targets([r for r in rows if r["include"]])
        if not targets:
            self.notice("[!] no in-scope targets in the scan scope")
            return []
        excludes = _expand_targets([r for r in rows if not r["include"]])

        # Per-mode input files so concurrent modes in the shared nmap/ dir don't
        # race on a single targets file.
        targets_file = module_dir / f"{self.name}.targets"
        targets_file.write_text("\n".join(targets) + "\n")

        argv = self.launcher() + ["nmap"] + self.nmap_flags()
        argv += ["-iL", str(targets_file)]
        if excludes:
            excludes_file = module_dir / f"{self.name}.excludes"
            excludes_file.write_text("\n".join(excludes) + "\n")
            argv += ["--excludefile", str(excludes_file)]
        argv += ["-oA", str(module_dir / self.name)]
        return [Command(argv)]

    def emit(self, line):
        """Surface the notable events from nmap's -vv firehose - open-port
        discoveries, per-host report rows (with -sV/-sC detail), and, for the
        ping mode only, host-up results. Noise and failures are handled by the
        HIDE/ERROR/WARN buckets before this runs; the full output still lands
        in <mode>.log regardless."""
        # Periodic progress from --stats-every ("Stats: ... elapsed ..." and
        # "<Scan> Timing: About X% done; ETC: ..."). Surfaced so the status
        # view can show how far along a scan is; tagged [*] like other info.
        if line.lstrip().startswith("Stats:") or "% done" in line:
            return f"[*] {line.strip()}"
        m = _RE_PORT.search(line)
        if m:
            port, proto, host = m.groups()
            return f"[+] {host}  open  {proto}/{port}"
        m = _RE_PORTLINE.match(line)
        if m:
            port, proto, state, service, version = m.groups()
            if "filtered" in state:          # skip open|filtered (UDP no-reply)
                return None
            host = getattr(self, "_last_host", "?")
            extra = f"  {version}" if version else ""
            return f"[+] {host}  {proto}/{port}  {service}{extra}"
        m = _RE_REPORT.search(line)
        if m:
            self._last_host = m.group(1).strip()
            return None
        m = _RE_HOST_UP.search(line)
        if m:
            if not self.show_host_up:
                return None
            host = getattr(self, "_last_host", "?")
            reason = m.group(1)
            return f"[+] {host} is up" + (f" ({reason})" if reason else "")
        return None

    @staticmethod
    def _host_records(host):
        """Intermediate records for a single <host> element (the schema
        store.upsert expects). Returns empty lists when the host has no usable
        address. Shared by adapt() (whole file) and the incremental ingest
        (one host at a time), so both stay in step."""
        rec = {"hosts": [], "ips": [], "dns": [], "ports": [], "scripts": []}
        addr = version = None
        for a in host.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                addr = a.get("addr")
                version = 4 if a.get("addrtype") == "ipv4" else 6
                break
        if not addr:
            return rec

        os_name = os_acc = os_cpe = None
        osmatch = host.find("os/osmatch")
        if osmatch is not None:
            os_name = osmatch.get("name")
            os_acc = _int(osmatch.get("accuracy"))
            cpes = [c.text for c in osmatch.findall("osclass/cpe") if c.text]
            os_cpe = json.dumps(cpes) if cpes else None
        rec["ips"].append({"address": addr, "version": version,
                           "os_name": os_name, "os_accuracy": os_acc,
                           "os_cpe": os_cpe})

        # Each hostname nmap resolved to this address is a host + resolution.
        for hn in host.findall("hostnames/hostname"):
            name = normalize_host(hn.get("name"))
            if name:
                rec["hosts"].append({"name": name})
                rec["dns"].append({"host": name, "value": addr,
                                   "type": "A" if version == 4 else "AAAA"})

        for port in host.findall("ports/port"):
            portid = _int(port.get("portid"))
            if portid is None:
                continue
            proto = port.get("protocol")
            st = port.find("state")
            svc = port.find("service")
            cpes = [c.text for c in svc.findall("cpe")] if svc is not None else []
            rec["ports"].append({
                "ip": addr, "proto": proto, "port": portid,
                "state": st.get("state") if st is not None else None,
                "reason": st.get("reason") if st is not None else None,
                "service": svc.get("name") if svc is not None else None,
                "product": svc.get("product") if svc is not None else None,
                "version": svc.get("version") if svc is not None else None,
                "extrainfo": svc.get("extrainfo") if svc is not None else None,
                "tunnel": svc.get("tunnel") if svc is not None else None,
                "cpe": json.dumps(cpes) if cpes else None,
                "conf": _int(svc.get("conf")) if svc is not None else None,
            })
            for s in port.findall("script"):
                rec["scripts"].append({"ip": addr, "proto": proto, "port": portid,
                                       "script_id": s.get("id"),
                                       "output": s.get("output"),
                                       "data": _script_data(s)})

        for s in host.findall("hostscript/script"):
            rec["scripts"].append({"ip": addr, "proto": None, "port": None,
                                   "script_id": s.get("id"),
                                   "output": s.get("output"),
                                   "data": _script_data(s)})
        return rec

    def adapt(self, module_dir):
        # Parse only this mode's own XML (the nmap/ dir holds every mode's),
        # salvaging partial output if the scan was interrupted. Used as the
        # final/recovery sweep; the live path is ingest_stream (per host).
        root = _parse_nmap_xml(module_dir / f"{self.name}.xml")
        if root is None:
            return {}
        agg = {"hosts": [], "ips": [], "dns": [], "ports": [], "scripts": []}
        for host in root.findall("host"):
            for k, rows in self._host_records(host).items():
                agg[k].extend(rows)
        return agg

    async def ingest_stream(self, module_dir, proc, store, lock, key, display,
                            mlog):
        """Upsert each host the moment nmap finishes writing its <host> block,
        rather than parsing the whole file at the end. nmap appends each block
        to <mode>.xml as the host completes (-oA); an incremental pull parser
        tails the growing file and commits every completed host on its own
        (store.upsert commits per call). So an interrupted scan - even a hard
        kill - keeps every host finished before it stopped.

        Sets self._ingest_complete when it has drained cleanly to the end, so
        run() knows it can skip the final full-file upsert."""
        xml_path = module_dir / f"{self.name}.xml"
        parser = ET.XMLPullParser(events=("start", "end"))
        root = None
        pos = 0
        total = 0
        broken = False

        async def drain():
            nonlocal pos, root, total, broken
            if broken or not xml_path.exists():
                return
            with open(xml_path, "rb") as fh:
                fh.seek(pos)
                data = fh.read()
                pos = fh.tell()
            if not data:
                return
            try:
                parser.feed(data)
            except ET.ParseError:
                # A malformed feed leaves the parser unusable; stop here and let
                # run()'s final adapt() (which salvages partial XML) recover.
                broken = True
                return
            for event, elem in parser.read_events():
                if event == "start":
                    if root is None:
                        root = elem      # <nmaprun>, so finished hosts can be
                    continue             #   detached to keep memory flat
                if elem.tag != "host":
                    continue
                records = self._host_records(elem)
                if any(records.values()):
                    records = dedup_records(records)
                    async with lock:
                        store.init()
                        total += store.upsert(records, tool=self.name)
                elem.clear()
                if root is not None:
                    try:
                        root.remove(elem)
                    except ValueError:
                        pass

        try:
            while True:
                await drain()
                if broken:
                    break            # hand off to run()'s full-parse fallback
                if proc.returncode is not None:
                    await drain()        # final flush after nmap exited
                    break
                await asyncio.sleep(1.0)
        finally:
            # Always report what we managed to persist, even if we're unwinding.
            if total:
                msg = f"[*] Upserted {total} records into scancat.db (live)"
                display.log(key, msg)
                mlog.write(msg)
        # Only reached on a clean exit (not on an exception or cancellation, and
        # not when the parser broke): tells run() it can skip the final parse.
        if not broken:
            self._ingest_complete = True


class NmapPingModule(NmapBase):
    name = "nmap-ping"
    flags = ["-sn"]
    show_host_up = True


class NmapFastModule(NmapBase):
    name = "nmap-fast"
    flags = ["-F", "--open", "-Pn", "-T4"]


class NmapTcp1000Module(NmapBase):
    name = "nmap-tcp-1000"
    flags = ["-sS", "--top-ports", "1000", "--open", "-Pn", "-T4"]


class NmapTcpAllModule(NmapBase):
    name = "nmap-tcp-all"
    flags = ["-sS", "-p-", "--open", "--defeat-rst-ratelimit", "-Pn", "-T4"]


class NmapUdp200Module(NmapBase):
    name = "nmap-udp-200"
    flags = ["-sU", "--top-ports", "200", "--open", "--defeat-rst-ratelimit",
             "-Pn", "-T4"]


class NmapUdpSelectModule(NmapBase):
    """UDP scan of a curated set of the commonly-interesting service ports
    (DNS, SNMP, NTP, IKE, mDNS, UPnP, NetBIOS, ...) - much faster than the
    top-200 sweep when you already know what you're hunting for."""
    name = "nmap-udp-select"
    flags = ["-sU",
             "-p", "U:25,53,67-69,111,123,135,137-139,161-162,177,445,500,"
                   "514,520,623,631,998,1194,1434,1701,1900,4500,5353",
             "--open", "--defeat-rst-ratelimit", "-Pn", "-T4"]


class NmapTcpKnownSvcModule(NmapBase):
    """Vuln-phase -sV/-sC enrichment over the TCP ports earlier scan-phase
    modes already found open (read from scancat.db). Splitting service/script
    detection out of the scan phase keeps port discovery fast; this touches only
    the handful of known-open ports. No raw scan type (so no root needed): nmap
    picks a connect scan unprivileged, a SYN scan when run as root."""
    name = "nmap-tcp-known-sVC"
    module_class = "vuln"
    flags = ["-sV", "-sC", "-Pn", "-T4"]

    def build(self, module_dir, domains):
        store = SubfolderStore(module_dir.parent / "scancat.db")
        ips, ports = store.open_tcp_targets()
        if not ips:
            self.notice("[!] no open TCP ports in scancat.db; "
                        "run a scan-phase nmap module first")
            return []

        targets_file = module_dir / f"{self.name}.targets"
        targets_file.write_text("\n".join(ips) + "\n")

        argv = self.launcher() + ["nmap"] + self.nmap_flags()
        argv += ["-p", ",".join(str(p) for p in ports)]
        argv += ["-iL", str(targets_file)]
        argv += ["-oA", str(module_dir / self.name)]
        return [Command(argv)]

    def command_preview(self, proj):
        flags = GLOBAL_FLAGS + list(self.flags)
        return (f"nmap {' '.join(flags)} -p <open-ports> "
                "-iL <open-port IPs from scancat.db> -oA <out>")


class NmapCustomModule(NmapBase):
    """User-supplied nmap flags (from proj.custom_scan_flags), overriding the
    global flags entirely. Skipped when no flags are set."""
    name = "nmap-custom"
    use_global = False

    def build(self, module_dir, domains):
        raw = (getattr(self.proj, "custom_scan_flags", "") or "").strip()
        try:
            self.flags = shlex.split(raw)
        except ValueError as exc:
            # e.g. an unbalanced quote in the flags the user typed
            self.notice(f"[-] can't parse the custom nmap flags: {exc}")
            return []
        if not self.flags:
            self.notice("[!] no custom nmap flags set")
            return []
        return super().build(module_dir, domains)

    def command_preview(self, proj):
        raw = (getattr(proj, "custom_scan_flags", "") or "").strip()
        if not raw:
            return "nmap <custom flags - set when selected> -iL <targets> -oA <out>"
        try:
            prefix = "sudo -n " if needs_root(shlex.split(raw)) else ""
        except ValueError:
            prefix = ""
        return f"{prefix}nmap {raw} -iL <targets> -oA <out>"
