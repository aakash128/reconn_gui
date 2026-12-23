#!/usr/bin/env python3
"""Port scanner GUI for Kali Linux: Nmap, RustScan, Naabu and Masscan.

Scan only systems you own or have written permission to test.
"""
import csv
import ipaddress
import json
import os
import queue
import shlex
import shutil
import re
import signal
import socket
import stat
import subprocess
import tempfile
import threading
import time
import tkinter as tk
import xml.etree.ElementTree as ET
from tkinter import filedialog, messagebox, ttk

PROFILES = {
    "Quick (top 100 ports)": "-T4 -F",
    "Standard (top 1000 + versions)": "-T4 -sV",
    "Default scripts + versions": "-T4 -sV -sC",
    "All TCP ports": "-T4 -p- -sV",
    "Full audit (root)": "-T4 -A",
    "SYN stealth (root)": "-sS -T3",
    "UDP top 50 (root)": "-sU --top-ports 50",
    "Host discovery only": "-sn",
}

TOOLS = {
    "Nmap": PROFILES,
    "RustScan": {
        "Top 1000 ports": "--top",
        "All ports": "-r 1-65535",
        "Slow and careful": "--top -b 500 -t 3000",
    },
    "Naabu": {
        "Top 100 ports": "-top-ports 100",
        "Top 1000 ports": "-top-ports 1000",
        "All ports": "-p -",
    },
    "Masscan (root)": {
        "Ports 1-1000": "-p1-1000 --rate 1000",
        "All TCP ports": "-p1-65535 --rate 1000",
        "Common web ports": "-p80,443,8000,8080,8443 --rate 500",
    },
}
BINARIES = {"Nmap": "nmap", "RustScan": "rustscan", "Naabu": "naabu",
            "Masscan (root)": "masscan"}
# Flags that would break the output the app reads, or run extra commands.
BLOCKED = {
    "Nmap": ("-o",),
    "RustScan": ("--", "-a", "--addresses"),
    "Naabu": ("-o", "-nmap-cli", "-host", "-list"),
    "Masscan (root)": ("-o", "--output"),
}

# ---------------------------------------------------------------- help and plug-ins

HELP = {
    "Nmap": """Finds hosts, open ports, service versions and operating systems.

Target: 192.168.1.10, 192.168.1.0/24 or a hostname.
Useful options:
  -sV        service versions        -sC   default scripts
  -p 22,80   chosen ports            -p-   all TCP ports
  -O         OS detection (sudo)     -Pn   skip the ping check
Example: -sV -sC -p 22,80,443""",
    "RustScan": """Finds open TCP ports quickly.

Useful options:
  --top        top 1000 ports        -r 1-65535   port range
  -b 500       fewer sockets at once (try this if ports go missing)
  -t 3000      wait longer, in milliseconds
Tick "Then run Nmap" to get service names and versions.""",
    "Naabu": """Finds open ports.

Useful options:
  -top-ports 100    common ports     -p 80,443    chosen ports
  -p -              all ports        -rate 500    packets per second
Tick "Then run Nmap" to get service names and versions.""",
    "Masscan (root)": """Scans large IP ranges. Needs sudo.

Useful options:
  -p1-1000       port range          --rate 1000   packets per second
Keep the rate low. High rates can overload networks and lose results.
Avoid 127.0.0.1. Use the machine's network IP.""",
}

ADDING = """Use Tools > Add tool. No coding needed.

Command: what you would type in a terminal. Do not add sudo, pipes or >.
  {target}    one target (the command runs once for each target)
  {targets}   all targets, joined with commas
  {options}   whatever is in the Options box
  {xml}       a temporary XML file (for Nmap-style XML output)

Example:  whatweb {options} {target}

Output type:
  text       show the output as it is (works with any tool)
  regex      fill the Ports table. The pattern needs (?P<port>...) and can
             have (?P<host>...) and (?P<proto>...).
             Example for "10.0.0.5:80":  (?P<host>[\\d.]+):(?P<port>\\d+)
  nmap_xml   read Nmap-format XML from the {xml} file

Each tool is saved as a .json file in the "tools" folder next to the app.
To change a built-in tool's presets after an update, save a .json file with
the same "name" and new "profiles".

Only add tools you trust. They run with the same rights as this app, so
with sudo they run as root."""

EXAMPLES = [
    {"name": "WhatWeb", "command": "whatweb {options} {target}", "parser": "text",
     "profiles": {"Normal": "--color=never", "More requests": "--color=never -a 3"},
     "help": "Identifies web technologies. Target: a URL or hostname.",
     "install": "sudo apt install whatweb"},
    {"name": "DNSRecon", "command": "dnsrecon {options} -d {target}", "parser": "text",
     "profiles": {"Standard records": "-t std"},
     "help": "Lists DNS records. Target: a domain name.",
     "install": "sudo apt install dnsrecon"},
]

TOOL_DIR = os.path.join(os.path.dirname(os.path.realpath(__file__)), "tools")
CUSTOM = {}


def validate_tool(spec):
    """Raise ValueError with a readable reason if a tool file is wrong."""
    if not isinstance(spec, dict):
        raise ValueError("file must hold one JSON object")
    name = spec.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ValueError("name is missing")
    profiles = spec.get("profiles", {"Default": ""})
    if not isinstance(profiles, dict) or not profiles or not all(
            isinstance(v, str) for v in profiles.values()):
        raise ValueError("profiles must look like {\"Label\": \"options\"}")
    for value in profiles.values():
        shlex.split(value)
    if name in HELP:  # override of a built-in: presets and help only
        return
    command = spec.get("command")
    if not isinstance(command, str) or not shlex.split(command):
        raise ValueError("command is missing")
    if "{" in shlex.split(command)[0]:
        raise ValueError("command must start with the program name")
    parser = spec.get("parser", "text")
    if parser not in ("text", "regex", "nmap_xml"):
        raise ValueError("parser must be text, regex or nmap_xml")
    if parser == "regex":
        try:
            pattern = re.compile(spec.get("pattern", ""))
        except (re.error, TypeError) as err:
            raise ValueError(f"bad pattern: {err}")
        if "port" not in pattern.groupindex:
            raise ValueError("pattern needs a (?P<port>...) group")
    if parser == "nmap_xml" and "{xml}" not in command:
        raise ValueError("command needs {xml}")


def safe_to_load(path):
    """As root, ignore files that other users could have edited."""
    if os.geteuid() != 0:
        return True
    info = os.stat(path)
    owners = {0, int(os.environ.get("SUDO_UID", 0))}
    return info.st_uid in owners and not info.st_mode & stat.S_IWOTH


def give_back(path):
    """Keep files made under sudo editable by the normal user."""
    if os.geteuid() == 0 and "SUDO_UID" in os.environ:
        os.chown(path, int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"]))


def save_tool(spec):
    validate_tool(spec)
    os.makedirs(TOOL_DIR, exist_ok=True)
    give_back(TOOL_DIR)
    slug = re.sub(r"[^a-z0-9]+", "_", spec["name"].lower()).strip("_") or "tool"
    path = os.path.join(TOOL_DIR, slug + ".json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(spec, f, indent=2)
    give_back(path)


SAVED_FILE = os.path.join(os.path.dirname(os.path.realpath(__file__)), "saved_ports.json")
RECON = {
    "Versions + default scripts": "-sV -sC",
    "Versions only": "-sV",
    "Deep (-A, best with sudo)": "-A",
    "Vulnerability scripts (intrusive)": "-sV --script vuln",
    "Web checks": "-sV --script http-title,http-headers,http-methods,http-enum",
}


def read_saved():
    """Return the saved port list. Raise ValueError if the file is damaged."""
    try:
        with open(SAVED_FILE, encoding="utf-8") as f:
            rows = json.load(f)
    except FileNotFoundError:
        return []
    for row in rows:
        ipaddress.ip_address(row["ip"])  # never pass anything else to nmap
        if not 0 < int(row["port"]) < 65536 or row["protocol"] not in ("tcp", "udp"):
            raise ValueError("bad port entry")
    return rows


def write_saved(rows):
    temp = SAVED_FILE + ".tmp"
    with open(temp, "w", encoding="utf-8") as f:
        json.dump(rows, f, indent=2)
    give_back(temp)
    os.replace(temp, SAVED_FILE)


def merge_saved(rows, hosts, tool, when):
    """Add open ports to the list. A repeat updates the old entry."""
    table = {(r["ip"], r["port"], r["protocol"]): r for r in rows}
    for host in hosts:
        try:
            ipaddress.ip_address(host["ip"])
        except ValueError:
            continue
        for p in host["ports"]:
            if p["state"] != "open" or p["protocol"] not in ("tcp", "udp"):
                continue
            key = (host["ip"], p["port"], p["protocol"])
            service = " ".join(x for x in (p["service"].get("name", ""),
                                           version_text(p["service"])) if x)
            table[key] = {"ip": key[0], "port": key[1], "protocol": key[2],
                          "service": service or table.get(key, {}).get("service", ""),
                          "tool": (table[key]["tool"] if key in table and
                                   tool == "Nmap (saved ports)" else tool),
                          "seen": when}
    return sorted(table.values(), key=lambda r: (r["ip"], r["protocol"], r["port"]))


RESULT_DIR = os.path.join(os.path.dirname(os.path.realpath(__file__)), "results")
ON, OFF, SOME = "[x]", "[  ]", "[-]"


def split_targets(text, tool):
    """Split the Target box into targets and convert IP ranges each tool can't read."""
    # A comma starts a new target only if a dot, colon or letter follows before
    # the next separator. This keeps Nmap's 10.0.0.1,5 form intact.
    text = re.sub(r",(?=[^\s,;]*[.:A-Za-z])|;|,\s", " ", text)
    targets = []
    for item in shlex.split(text.strip().rstrip(",")):
        first, dash, last = item.partition("-")
        try:
            start = ipaddress.IPv4Address(first)
            if not dash:
                targets.append(item)
                continue
            full = "." in last
            if not full:
                last = first.rsplit(".", 1)[0] + "." + last
            end = ipaddress.IPv4Address(last)
        except ValueError:
            # Not a plain range: hostname, CIDR, or an Nmap pattern.
            if tool != "Nmap" and "," in item:
                targets += [t for t in item.split(",") if t]
            else:
                targets.append(item)
            continue
        if end < start:
            raise ValueError(f"Range runs backwards: {item}")
        if tool == "Nmap" and not full:
            targets.append(item)
        else:
            targets += [str(n).removesuffix("/32")
                        for n in ipaddress.summarize_address_range(start, end)]
    if tool != "Nmap" and any(t.isdigit() for t in targets):
        raise ValueError("Lists like 10.0.0.1,5 work only with Nmap. "
                         "Write each full IP or use a range such as 10.0.0.1-5.")
    return list(dict.fromkeys(targets))


def host_report(host):
    lines = [f"Host: {host['ip']}  ({host['status']})", ""]
    for p in host["ports"]:
        lines.append(f"{p['port']}/{p['protocol']}  {p['state']}  "
                     f"{p['service'].get('name', '')}  {version_text(p['service'])}".rstrip())
    if host["os"]:
        lines += ["", "OS guesses"] + [f"{m['accuracy']}%  {m['name']}" for m in host["os"]]
    if host["hostscripts"]:
        lines += ["", format_scripts(host["hostscripts"])]
    for p in host["ports"]:
        if p["scripts"]:
            lines += ["", f"--- {p['port']}/{p['protocol']} ---", format_scripts(p["scripts"])]
    return "\n".join(lines) + "\n"


def save_results(result, raw):
    """Write one scan to its own folder: a report per IP plus combined files."""
    tool = result["scan"].get("Tool", "Nmap")
    slug = re.sub(r"[^A-Za-z0-9]+", "_", tool).strip("_")
    os.makedirs(RESULT_DIR, exist_ok=True)
    give_back(RESULT_DIR)
    base = os.path.join(RESULT_DIR, f"{time.strftime('%Y-%m-%d_%H-%M-%S')}_{slug}")
    folder, n = base, 1
    while os.path.exists(folder):
        n += 1
        folder = f"{base}_{n}"
    os.mkdir(folder)
    files = {"scan.json": json.dumps(result, indent=2), "raw_output.txt": raw}
    for host in result["hosts"]:
        name = re.sub(r"[^A-Za-z0-9.]+", "_", host["ip"])
        files[f"host_{name}.txt"] = host_report(host)
    for name, content in files.items():
        with open(os.path.join(folder, name), "w", encoding="utf-8") as f:
            f.write(content)
        give_back(os.path.join(folder, name))
    give_back(folder)
    return folder


BUILTIN_PRESETS = {name: dict(p) for name, p in TOOLS.items()}
BUILTIN_HELP = dict(HELP)


def load_tools():
    """(Re)load tool files. A broken file is reported and skipped."""
    problems = []
    for name in list(CUSTOM):
        TOOLS.pop(name, None)
        BINARIES.pop(name, None)
        BLOCKED.pop(name, None)
        HELP.pop(name, None)
    CUSTOM.clear()
    for name, presets in BUILTIN_PRESETS.items():
        TOOLS[name] = dict(presets)
        HELP[name] = BUILTIN_HELP[name]
    try:
        if not os.path.isdir(TOOL_DIR):
            for example in EXAMPLES:
                save_tool(example)
        files = sorted(f for f in os.listdir(TOOL_DIR) if f.endswith(".json"))
    except OSError as err:
        return [f"tools folder: {err}"]
    for filename in files:
        path = os.path.join(TOOL_DIR, filename)
        try:
            if not safe_to_load(path):
                raise ValueError("skipped under sudo: other users can edit it")
            with open(path, encoding="utf-8") as f:
                spec = json.load(f)
            validate_tool(spec)
            name = spec["name"]
            TOOLS[name] = spec.get("profiles") or TOOLS.get(name) or {"Default": ""}
            if spec.get("help"):
                HELP[name] = str(spec["help"])
            if name not in BUILTIN_PRESETS:
                CUSTOM[name] = spec
                BINARIES[name] = shlex.split(spec["command"])[0]
                BLOCKED[name] = ()
        except (OSError, ValueError) as err:
            problems.append(f"{filename}: {err}")
    return problems


def parse_regex(pattern, text, default_host):
    found = {}
    for match in re.finditer(pattern, text, re.MULTILINE):
        groups = match.groupdict()
        try:
            port = int(groups["port"])
        except (TypeError, ValueError):
            continue
        if 0 < port < 65536:
            host = groups.get("host") or default_host
            found.setdefault(host, set()).add(
                (port, (groups.get("proto") or "tcp").lower()))
    return found


# ---------------------------------------------------------------- parsing

def parse_discovery(tool, text):
    """Return {ip: {(port, protocol), ...}} from RustScan, Naabu or Masscan."""
    found = {}
    for line in text.splitlines():
        line = line.strip()
        try:
            if tool == "RustScan":
                ip, sep, ports = line.partition(" -> ")
                if not sep or not ports.startswith("["):
                    continue
                for port in ports.strip("[]").split(","):
                    found.setdefault(ip, set()).add((int(port), "tcp"))
            elif tool == "Naabu":
                if not line.startswith("{"):
                    continue
                item = json.loads(line)
                ip = item.get("ip") or item["host"]
                found.setdefault(ip, set()).add(
                    (int(item["port"]), item.get("protocol") or "tcp"))
            else:  # masscan -oL: open tcp 80 10.0.0.1 1700000000
                part = line.split()
                if len(part) >= 4 and part[0] == "open":
                    found.setdefault(part[3], set()).add((int(part[2]), part[1]))
        except (ValueError, KeyError, TypeError):
            continue
    return found


def basic_host(ip, ports, tool):
    """A host record built from discovery results alone."""
    return {
        "ip": ip, "status": "up", "reason": f"open port found by {tool}",
        "addresses": [{"addrtype": "ipv6" if ":" in ip else "ipv4", "addr": ip}],
        "hostnames": [], "extraports": [], "os": [], "trace": [],
        "hostscripts": [], "info": {},
        "ports": [{"port": n, "protocol": proto, "state": "open", "reason": tool,
                   "ttl": "", "service": {}, "cpe": [], "scripts": []}
                  for n, proto in sorted(ports)],
    }

def script_data(node):
    """Turn a <script> element into a dict, keeping its structured children."""
    def walk(el):
        out = []
        for child in el:
            key = child.get("key", "")
            if child.tag == "elem":
                out.append({"key": key, "value": child.text or ""})
            elif child.tag == "table":
                out.append({"key": key, "items": walk(child)})
        return out
    return {"id": node.get("id", ""), "output": node.get("output", ""),
            "data": walk(node)}


def parse_host(h):
    status = h.find("status")
    host = {
        "status": status.get("state", "") if status is not None else "",
        "reason": status.get("reason", "") if status is not None else "",
        "addresses": [dict(a.attrib) for a in h.findall("address")],
        "hostnames": [dict(n.attrib) for n in h.findall("hostnames/hostname")],
        "ports": [], "extraports": [], "os": [], "trace": [],
        "hostscripts": [script_data(s) for s in h.findall("hostscript/script")],
        "info": {},
    }
    ips = [a["addr"] for a in host["addresses"] if a.get("addrtype") != "mac"]
    host["ip"] = ips[0] if ips else "unknown"

    for p in h.findall("ports/port"):
        state = p.find("state")
        service = p.find("service")
        state_at = dict(state.attrib) if state is not None else {}
        svc = dict(service.attrib) if service is not None else {}
        host["ports"].append({
            "port": int(p.get("portid", 0)),
            "protocol": p.get("protocol", ""),
            "state": state_at.get("state", ""),
            "reason": state_at.get("reason", ""),
            "ttl": state_at.get("reason_ttl", ""),
            "service": svc,
            "cpe": [c.text for c in p.findall("service/cpe") if c.text],
            "scripts": [script_data(s) for s in p.findall("script")],
        })

    for e in h.findall("ports/extraports"):
        host["extraports"].append(f"{e.get('count')} ports {e.get('state')}")

    for m in h.findall("os/osmatch"):
        host["os"].append({
            "name": m.get("name", ""),
            "accuracy": m.get("accuracy", ""),
            "classes": [dict(c.attrib, cpe=[x.text for x in c.findall("cpe")])
                        for c in m.findall("osclass")],
        })

    for tag, label, attr in (("uptime", "Uptime (seconds)", "seconds"),
                             ("uptime", "Last boot", "lastboot"),
                             ("distance", "Network distance (hops)", "value"),
                             ("tcpsequence", "TCP sequence difficulty", "difficulty"),
                             ("ipidsequence", "IP ID sequence", "class"),
                             ("times", "Round trip time (microseconds)", "srtt")):
        el = h.find(tag)
        if el is not None and el.get(attr):
            host["info"][label] = el.get(attr)

    trace = h.find("trace")
    if trace is not None:
        host["trace"] = [dict(x.attrib) for x in trace.findall("hop")]
    return host


def parse_xml(path):
    root = ET.parse(path).getroot()
    if root.tag != "nmaprun":
        raise ValueError("This is not an nmap XML file.")
    finished = root.find("runstats/finished")
    counts = root.find("runstats/hosts")
    scan = {
        "Command": root.get("args", ""),
        "Nmap version": root.get("version", ""),
        "Started": root.get("startstr", ""),
    }
    for info in root.findall("scaninfo"):
        scan[f"Scan type ({info.get('protocol')})"] = (
            f"{info.get('type')}, {info.get('numservices')} ports")
    if finished is not None:
        scan["Finished"] = finished.get("timestr", "")
        scan["Elapsed (seconds)"] = finished.get("elapsed", "")
        scan["Summary"] = finished.get("summary", "")
        if finished.get("errormsg"):
            scan["Error"] = finished.get("errormsg")
    if counts is not None:
        scan["Hosts up / down"] = f"{counts.get('up')} / {counts.get('down')}"
    return {
        "scan": scan,
        "hosts": [parse_host(h) for h in root.findall("host")],
        "scripts": [script_data(s) for tag in ("prescript", "postscript")
                    for s in root.findall(f"{tag}/script")],
    }


def version_text(svc):
    return " ".join(svc.get(k, "") for k in ("product", "version", "extrainfo")).strip()


def format_scripts(scripts):
    lines = []

    def walk(items, depth):
        for item in items:
            pad = "  " * depth
            if "items" in item:
                lines.append(f"{pad}{item['key'] or '-'}:")
                walk(item["items"], depth + 1)
            else:
                prefix = f"{item['key']}: " if item["key"] else ""
                lines.append(f"{pad}{prefix}{item['value']}")

    for s in scripts:
        lines.append(f"[{s['id']}]")
        lines.append(s["output"].strip("\n"))
        if s["data"]:
            lines.append("  Structured fields:")
            walk(s["data"], 2)
        lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------- GUI

class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Scanner GUI" + (" (root)" if os.geteuid() == 0 else " (normal user)"))
        self.geometry("1200x760")
        self.minsize(900, 600)
        ttk.Style(self).theme_use("clam")
        ttk.Style(self).configure("Treeview", rowheight=24)

        self.result = None
        self.raw_xml = ""
        self.process = None
        self.running = False
        self.cancel = threading.Event()
        self.events = queue.Queue()
        self.shown_ports = {}

        problems = load_tools()
        self._build_menu()
        self._build_controls()
        self._build_views()
        if problems:
            self.after(300, lambda: self.report(problems))
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.after(100, self._poll)

    # ---- menus and help
    def _build_menu(self):
        bar = tk.Menu(self)
        tools = tk.Menu(bar, tearoff=False)
        tools.add_command(label="Add tool...", command=self.add_tool)
        tools.add_command(label="Reload tools", command=self.reload_tools)
        tools.add_command(label="Check installed tools", command=self.check_tools)
        bar.add_cascade(label="Tools", menu=tools)
        self.help_menu = tk.Menu(bar, tearoff=False)
        bar.add_cascade(label="Help", menu=self.help_menu)
        self.configure(menu=bar)
        self._fill_help_menu()

    def _fill_help_menu(self):
        self.help_menu.delete(0, "end")
        for name in TOOLS:
            self.help_menu.add_command(label=name, command=lambda n=name: self.show_help(n))
        self.help_menu.add_separator()
        self.help_menu.add_command(
            label="Adding your own tools",
            command=lambda: self.popup("Adding your own tools", ADDING))

    def popup(self, title, content):
        window = tk.Toplevel(self)
        window.title(title)
        window.geometry("760x520")
        text = self._text(window)
        self._set(text, content)
        return text

    def report(self, problems):
        self.popup("Tool files with problems", "These were skipped:\n\n" + "\n".join(problems))

    def show_help(self, name):
        binary = BINARIES[name]
        path = shutil.which(binary)
        spec = CUSTOM.get(name, {})
        content = HELP.get(name, "No help written for this tool.")
        content += f"\n\nProgram: {path or 'NOT INSTALLED'}"
        if not path:
            content += "\nInstall: " + str(spec.get("install") or f"sudo apt install {binary}")
        text = self.popup(f"Help: {name}", content)
        if not path:
            return
        self._append(text, "\n\n--- Help from your installed version ---\n")
        text.see("1.0")
        result = queue.Queue()

        def read():
            try:
                done = subprocess.run(
                    [binary, str(spec.get("help_flag", "-h"))], capture_output=True,
                    text=True, errors="replace", timeout=10, stdin=subprocess.DEVNULL)
                result.put(re.sub(r"\x1b\[[0-9;]*m", "", done.stdout + done.stderr))
            except (OSError, subprocess.TimeoutExpired) as err:
                result.put(f"Could not read it: {err}")

        def show():
            if not text.winfo_exists():
                return
            try:
                output = result.get_nowait()
            except queue.Empty:
                self.after(100, show)
                return
            self._append(text, output)
            text.see("1.0")

        threading.Thread(target=read, daemon=True).start()
        show()

    def check_tools(self):
        lines = []
        for name, binary in BINARIES.items():
            lines.append(f"{name:18} {shutil.which(binary) or 'NOT INSTALLED'}")
        self.popup("Installed tools", "\n".join(lines))

    def reload_tools(self, select=None):
        if self.running:
            messagebox.showinfo("Busy", "Stop the current scan first.")
            return
        current = select or self.tool.get()
        problems = load_tools()
        self.tool.configure(values=list(TOOLS))
        self.tool.set(current if current in TOOLS else "Nmap")
        self._apply_tool()
        self._fill_help_menu()
        if problems:
            self.report(problems)

    def add_tool(self):
        window = tk.Toplevel(self)
        window.title("Add tool")
        window.columnconfigure(1, weight=1)
        fields = {}
        rows = [("name", "Name", ""), ("command", "Command", "toolname {options} {target}"),
                ("options", "Default options", ""), ("parser", "Output type", "text"),
                ("pattern", "Pattern (regex only)", ""), ("help", "Help text", ""),
                ("install", "Install command", ""), ("help_flag", "Help flag", "-h")]
        for i, (key, label, default) in enumerate(rows):
            ttk.Label(window, text=label).grid(row=i, column=0, sticky="w", padx=8, pady=3)
            if key == "parser":
                widget = ttk.Combobox(window, values=["text", "regex", "nmap_xml"],
                                      state="readonly")
                widget.set(default)
            else:
                widget = ttk.Entry(window, width=60)
                widget.insert(0, default)
            widget.grid(row=i, column=1, sticky="ew", padx=8, pady=3)
            fields[key] = widget

        def save():
            values = {k: w.get().strip() for k, w in fields.items()}
            options = values.pop("options")
            spec = {k: v for k, v in values.items() if v}
            spec["profiles"] = {"Default": options}
            if spec.get("name") in TOOLS:
                messagebox.showerror("Name in use", "Pick a different name.", parent=window)
                return
            try:
                save_tool(spec)
            except (OSError, ValueError) as err:
                messagebox.showerror("Could not save", str(err), parent=window)
                return
            window.destroy()
            self.reload_tools(select=spec["name"])

        buttons = ttk.Frame(window, padding=8)
        buttons.grid(row=len(rows), column=0, columnspan=2, sticky="e")
        ttk.Button(buttons, text="How to fill this",
                   command=lambda: self.popup("Adding your own tools", ADDING)).pack(side="left")
        ttk.Button(buttons, text="Save", command=save).pack(side="left", padx=(8, 0))

    # ---- layout
    def _build_controls(self):
        top = ttk.Frame(self, padding=8)
        top.pack(fill="x")
        top.columnconfigure(1, weight=1)

        ttk.Label(top, text="Tool").grid(row=0, column=0, sticky="w")
        tools = ttk.Frame(top)
        tools.grid(row=0, column=1, columnspan=4, sticky="ew", padx=6, pady=(0, 6))
        self.tool = ttk.Combobox(tools, values=list(TOOLS), state="readonly", width=18)
        self.tool.current(0)
        self.tool.pack(side="left")
        self.tool.bind("<<ComboboxSelected>>", self._apply_tool)
        self.enrich = tk.BooleanVar(value=True)
        self.enrich_box = ttk.Checkbutton(
            tools, text="Then run Nmap on open ports (versions and scripts)",
            variable=self.enrich, state="disabled")
        self.enrich_box.pack(side="left", padx=12)
        self.save_files = tk.BooleanVar(value=True)
        ttk.Checkbutton(tools, text="Auto-save results",
                        variable=self.save_files).pack(side="left")
        ttk.Button(tools, text="Load target list",
                   command=self.load_targets).pack(side="right")

        ttk.Label(top, text="Target").grid(row=1, column=0, sticky="w")
        self.target = ttk.Entry(top)
        self.target.insert(0, "127.0.0.1")
        self.target.grid(row=1, column=1, sticky="ew", padx=6)
        self.target.bind("<Return>", lambda e: self.start_scan())

        self.profile = ttk.Combobox(top, state="readonly", width=32)
        self.profile.grid(row=1, column=2, padx=6)
        self.profile.bind("<<ComboboxSelected>>", self._apply_profile)

        self.scan_btn = ttk.Button(top, text="Scan", command=self.start_scan)
        self.scan_btn.grid(row=1, column=3)
        self.stop_btn = ttk.Button(top, text="Stop", command=self.stop_scan, state="disabled")
        self.stop_btn.grid(row=1, column=4, padx=(6, 0))

        ttk.Label(top, text="Options").grid(row=2, column=0, sticky="w", pady=(6, 0))
        self.options = ttk.Entry(top)
        self.options.grid(row=2, column=1, columnspan=2, sticky="ew", padx=6, pady=(6, 0))
        self._apply_tool()
        ttk.Button(top, text="Open XML", command=self.open_xml).grid(row=2, column=3, pady=(6, 0))
        export = ttk.Menubutton(top, text="Export")
        menu = tk.Menu(export, tearoff=False)
        menu.add_command(label="CSV (ports)", command=lambda: self.export("csv"))
        menu.add_command(label="JSON (everything)", command=lambda: self.export("json"))
        menu.add_command(label="XML (original)", command=lambda: self.export("xml"))
        export["menu"] = menu
        export.grid(row=2, column=4, padx=(6, 0), pady=(6, 0))

        self.status = tk.StringVar(value="Ready")
        bar = ttk.Frame(self, padding=(8, 2))
        bar.pack(side="bottom", fill="x")
        ttk.Label(bar, textvariable=self.status).pack(side="left")
        self.progress = ttk.Progressbar(bar, mode="indeterminate", length=160)
        self.progress.pack(side="right")

    def _build_views(self):
        panes = ttk.PanedWindow(self, orient="horizontal")
        panes.pack(fill="both", expand=True, padx=8, pady=4)

        left = ttk.Frame(panes)
        self.hosts = self._tree(left, ("Host", "State", "Open"), (150, 60, 50))
        self.hosts.bind("<<TreeviewSelect>>", lambda e: self.show_host())
        panes.add(left, weight=1)

        self.tabs = ttk.Notebook(panes)
        panes.add(self.tabs, weight=5)

        # Ports tab
        ports_tab = ttk.Frame(self.tabs, padding=4)
        self.tabs.add(ports_tab, text="Ports")
        row = ttk.Frame(ports_tab)
        row.pack(fill="x", pady=(0, 4))
        ttk.Label(row, text="Filter").pack(side="left")
        self.filter = tk.StringVar()
        self.filter.trace_add("write", lambda *a: self.fill_ports())
        ttk.Entry(row, textvariable=self.filter, width=30).pack(side="left", padx=6)
        self.open_only = tk.BooleanVar(value=False)
        ttk.Checkbutton(row, text="Open only", variable=self.open_only,
                        command=self.fill_ports).pack(side="left")

        split = ttk.PanedWindow(ports_tab, orient="vertical")
        split.pack(fill="both", expand=True)
        upper, lower = ttk.Frame(split), ttk.Frame(split)
        self.ports = self._tree(upper, ("Port", "Proto", "State", "Service", "Version", "Reason"),
                                (70, 60, 90, 120, 320, 90))
        self.ports.tag_configure("open", foreground="#006b2e")
        self.ports.tag_configure("closed", foreground="#a30000")
        self.ports.tag_configure("other", foreground="#8a5a00")
        self.ports.bind("<<TreeviewSelect>>", lambda e: self.show_port())
        self.port_detail = self._text(lower, height=12)
        split.add(upper, weight=3)
        split.add(lower, weight=2)

        self.views = {}
        for name in ("Host Details", "OS Detection", "Scripts", "Traceroute",
                     "Scan Info", "Live Output", "Raw Output"):
            frame = ttk.Frame(self.tabs, padding=4)
            self.tabs.add(frame, text=name)
            self.views[name] = self._text(frame)

        self._build_saved()

    def load_targets(self):
        path = filedialog.askopenfilename(filetypes=[("Text", "*.txt"), ("All files", "*")])
        if not path:
            return
        try:
            with open(path, encoding="utf-8") as f:
                lines = [line.split("#")[0].strip() for line in f]
        except (OSError, UnicodeDecodeError) as err:
            messagebox.showerror("Could not read list", str(err))
            return
        self.target.delete(0, "end")
        self.target.insert(0, " ".join(x for x in lines if x))

    def autosave(self, result, raw):
        if not self.save_files.get():
            return
        try:
            folder = save_results(result, raw)
        except OSError as err:
            self.status.set(f"Could not save results: {err}")
            return
        self.status.set(f"{result['scan'].get('Summary', 'Done')}  |  Saved to {folder}")

    def _build_saved(self):
        tab = ttk.Frame(self.tabs, padding=4)
        self.tabs.add(tab, text="Saved Ports")
        row = ttk.Frame(tab)
        row.pack(fill="x", pady=(0, 4))
        ttk.Label(row, text="Nmap recon").pack(side="left")
        self.recon = ttk.Combobox(row, values=list(RECON), state="readonly", width=34)
        self.recon.current(0)
        self.recon.pack(side="left", padx=6)
        ttk.Button(row, text="Scan ticked", command=self.scan_saved).pack(side="left")
        ttk.Button(row, text="Tick all",
                   command=lambda: self.tick_all(True)).pack(side="left", padx=(6, 0))
        ttk.Button(row, text="Untick all",
                   command=lambda: self.tick_all(False)).pack(side="left", padx=6)
        ttk.Button(row, text="Delete ticked", command=self.delete_saved).pack(side="left")
        ttk.Label(tab, text="Click a port to tick or untick it. Click an IP to do the same "
                            "for all its ports. The arrow opens or closes an IP.").pack(anchor="w")
        frame = ttk.Frame(tab)
        frame.pack(fill="both", expand=True)
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        self.saved = ttk.Treeview(frame, columns=("Service", "Found by", "Last seen"),
                                  selectmode="browse")
        self.saved.heading("#0", text="IP / Port")
        self.saved.column("#0", width=230, stretch=False)
        for col, width in (("Service", 320), ("Found by", 130), ("Last seen", 140)):
            self.saved.heading(col, text=col)
            self.saved.column(col, width=width)
        bar = ttk.Scrollbar(frame, command=self.saved.yview)
        self.saved.configure(yscrollcommand=bar.set)
        self.saved.grid(row=0, column=0, sticky="nsew")
        bar.grid(row=0, column=1, sticky="ns")
        self.saved.bind("<ButtonRelease-1>", self.click_saved)
        self.saved.bind("<space>", lambda e: self.toggle(self.saved.focus()))
        self.saved_rows = {}   # tree id -> row
        self.ticked = set()    # (ip, port, protocol)
        self.fill_saved()

    @staticmethod
    def key_of(row):
        return (row["ip"], int(row["port"]), row["protocol"])

    def click_saved(self, event):
        item = self.saved.identify_row(event.y)
        # Only IP rows have an open/close arrow. Port rows reserve the same
        # space without showing one, so a click there must still tick the port.
        if (item not in self.saved_rows
                and "indicator" in self.saved.identify_element(event.x, event.y)):
            return
        if self.saved.identify_region(event.x, event.y) in ("tree", "cell"):
            self.toggle(item)

    def toggle(self, item):
        if item in self.saved_rows:
            keys = {self.key_of(self.saved_rows[item])}
        elif item:
            keys = {self.key_of(self.saved_rows[c]) for c in self.saved.get_children(item)}
        else:
            return
        if keys <= self.ticked:
            self.ticked -= keys
        else:
            self.ticked |= keys
        self.paint()

    def tick_all(self, on):
        self.ticked = {self.key_of(r) for r in self.saved_rows.values()} if on else set()
        self.paint()

    def paint(self):
        for parent in self.saved.get_children():
            count = 0
            children = self.saved.get_children(parent)
            for child in children:
                row = self.saved_rows[child]
                on = self.key_of(row) in self.ticked
                count += on
                self.saved.item(child, text=f"{ON if on else OFF}  "
                                            f"{row['port']}/{row['protocol']}")
            mark = ON if count == len(children) else SOME if count else OFF
            self.saved.item(parent, text=f"{mark}  {parent[3:]}  ({count}/{len(children)})")

    def _load_saved(self):
        try:
            return read_saved()
        except (OSError, ValueError, KeyError, TypeError) as err:
            self.status.set(f"Cannot read {SAVED_FILE}: {err}")
            return None  # leave the damaged file alone

    def fill_saved(self):
        closed = {p for p in self.saved.get_children() if not self.saved.item(p, "open")}
        self.saved.delete(*self.saved.get_children())
        self.saved_rows = {}
        for i, r in enumerate(self._load_saved() or []):
            parent = "ip:" + r["ip"]
            if not self.saved.exists(parent):
                self.saved.insert("", "end", iid=parent, open=parent not in closed)
            self.saved_rows[str(i)] = r
            self.saved.insert(parent, "end", iid=str(i), values=(
                r.get("service", ""), r.get("tool", ""), r.get("seen", "")))
        self.ticked &= {self.key_of(r) for r in self.saved_rows.values()}
        self.paint()

    def ticked_rows(self):
        return [r for r in self.saved_rows.values() if self.key_of(r) in self.ticked]

    def remember(self, result):
        rows = self._load_saved()
        if rows is None:
            return
        tool = result["scan"].get("Tool", "Nmap")
        try:
            write_saved(merge_saved(rows, result["hosts"], tool,
                                    time.strftime("%Y-%m-%d %H:%M")))
        except OSError as err:
            self.status.set(f"Could not save ports: {err}")
        self.fill_saved()

    def delete_saved(self):
        chosen = self.ticked_rows()
        if not chosen or not messagebox.askyesno(
                "Delete", f"Delete {len(chosen)} saved port(s)?"):
            return
        gone = {self.key_of(r) for r in chosen}
        rows = self._load_saved()
        if rows is None:
            return
        try:
            write_saved([r for r in rows
                         if (r["ip"], r["port"], r["protocol"]) not in gone])
        except OSError as err:
            messagebox.showerror("Could not delete", str(err))
        self.fill_saved()

    def scan_saved(self):
        if self.running:
            messagebox.showinfo("Busy", "Stop the current scan first.")
            return
        chosen = self.ticked_rows()
        if not chosen:
            messagebox.showinfo("Nothing selected", "Tick one or more ports first.")
            return
        if not shutil.which("nmap"):
            messagebox.showerror("nmap missing", "Install it: sudo apt install nmap")
            return
        if os.geteuid() != 0 and any(r["protocol"] == "udp" for r in chosen):
            messagebox.showerror("Root needed", "Start with sudo to scan UDP ports.")
            return
        found = {}
        for r in chosen:
            found.setdefault(r["ip"], set()).add((int(r["port"]), r["protocol"]))
        self._begin("Nmap (saved ports)", self._saved_worker,
                    (found, shlex.split(RECON[self.recon.get()])))

    def _saved_worker(self, found, flags):
        try:
            self._finish_ports("Nmap (saved ports)", list(found), flags, True,
                               found, "", "", flags)
        except Exception as err:
            self.events.put(("fail", f"{type(err).__name__}: {err}"))
        finally:
            self.events.put(("end", None))

    def _tree(self, parent, columns, widths):
        parent.rowconfigure(0, weight=1)
        parent.columnconfigure(0, weight=1)
        tree = ttk.Treeview(parent, columns=columns, show="headings", selectmode="browse")
        for col, width in zip(columns, widths):
            tree.heading(col, text=col, command=lambda t=tree, c=col: self._sort(t, c))
            tree.column(col, width=width, anchor="w", stretch=col in ("Host", "Version"))
        bar = ttk.Scrollbar(parent, command=tree.yview)
        tree.configure(yscrollcommand=bar.set)
        tree.grid(row=0, column=0, sticky="nsew")
        bar.grid(row=0, column=1, sticky="ns")
        return tree

    def _text(self, parent, height=20):
        parent.rowconfigure(0, weight=1)
        parent.columnconfigure(0, weight=1)
        text = tk.Text(parent, wrap="word", font="TkFixedFont", height=height,
                       state="disabled", padx=8, pady=6)
        bar = ttk.Scrollbar(parent, command=text.yview)
        text.configure(yscrollcommand=bar.set)
        text.grid(row=0, column=0, sticky="nsew")
        bar.grid(row=0, column=1, sticky="ns")
        return text

    def _set(self, widget, content):
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("end", content)
        widget.configure(state="disabled")

    def _append(self, widget, content):
        widget.configure(state="normal")
        widget.insert("end", content)
        widget.see("end")
        widget.configure(state="disabled")

    def _sort(self, tree, col):
        def key(item):
            value = tree.set(item, col)
            return (0, int(value), "") if value.isdigit() else (1, 0, value.lower())
        items = sorted(tree.get_children(), key=key)
        if list(items) == list(tree.get_children()):
            items.reverse()
        for i, item in enumerate(items):
            tree.move(item, "", i)

    def _apply_tool(self, _event=None):
        profiles = TOOLS[self.tool.get()]
        self.profile.configure(values=list(profiles))
        count = len(profiles)
        self.profile.current(1 if self.tool.get() == "Nmap" and count > 1 else 0)
        spec = CUSTOM.get(self.tool.get())
        no_ports = self.tool.get() == "Nmap" or (spec and spec.get("parser", "text") != "regex")
        self.enrich_box.configure(state="disabled" if no_ports else "normal")
        self._apply_profile()

    def _apply_profile(self, _event=None):
        self.options.delete(0, "end")
        self.options.insert(0, TOOLS[self.tool.get()][self.profile.get()])

    # ---- scanning
    def start_scan(self):
        if self.running:
            return
        tool = self.tool.get()
        binary = BINARIES[tool]
        enrich = self.enrich.get() and str(self.enrich_box.cget("state")) != "disabled"
        for needed in [binary] + (["nmap"] if enrich else []):
            if not shutil.which(needed):
                hint = (CUSTOM.get(tool, {}).get("install") if needed == binary else None)
                messagebox.showerror(f"{needed} missing",
                                     f"Install it: {hint or 'sudo apt install ' + needed}")
                return
        if binary == "masscan" and os.geteuid() != 0:
            messagebox.showerror("Root needed", "Start the app with sudo to use Masscan.")
            return
        try:
            targets = split_targets(self.target.get(), tool)
            options = shlex.split(self.options.get())
        except ValueError as err:
            messagebox.showerror("Input error", str(err))
            return
        if not targets or any(t.startswith("-") for t in targets):
            messagebox.showerror("Input error", "Enter a target. Put flags in Options.")
            return
        bad = [o for o in options for flag in BLOCKED[tool]
               if o == flag or o.split("=")[0] == flag or
               (flag == "-o" and o.startswith("-o"))]
        if bad:
            messagebox.showerror("Input error", f"Remove this option: {bad[0]}")
            return

        self._begin(tool, self._worker, (tool, targets, options, enrich))

    def _begin(self, tool, worker, args):
        self.clear_results()
        self.cancel.clear()
        self.running = True
        self.tabs.select(self.tabs.tabs()[6])
        self.scan_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.status.set(f"Scanning with {tool}...")
        self.progress.start(12)
        threading.Thread(target=worker, args=args, daemon=True).start()

    # Everything from here to _poll runs in the background thread.
    # It talks to the GUI only through the queue.
    def _run(self, cmd):
        """Run one command (no shell, so no injection). Return (exit code, output)."""
        if self.cancel.is_set():
            return -1, ""
        self.events.put(("line", "\n$ " + shlex.join(cmd) + "\n"))
        self.process = subprocess.Popen(
            cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, errors="replace",
            start_new_session=True)
        if self.cancel.is_set():
            self._kill()
        lines = []
        for line in self.process.stdout:
            lines.append(line)
            self.events.put(("line", line))
        self.process.wait()
        return self.process.returncode, "".join(lines)

    def _nmap(self, options, targets):
        """Run nmap. Return (exit code, parsed result or None, raw XML)."""
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "scan.xml")
            code, _ = self._run(["nmap", *options, "-v", "--reason", "--stats-every",
                                 "3s", "-oX", path, *targets])
            if code != 0 or self.cancel.is_set():
                return code, None, ""
            result = parse_xml(path)
            with open(path, encoding="utf-8", errors="replace") as f:
                return code, result, f.read()

    def _worker(self, tool, targets, options, enrich):
        try:
            if tool == "Nmap":
                code, result, raw = self._nmap(options, targets)
                if result:
                    self.events.put(("result", (result, raw, raw)))
                else:
                    self.events.put(("fail", f"Nmap failed (exit {code})"))
            elif tool in CUSTOM:
                self._custom(CUSTOM[tool], targets, options, enrich)
            else:
                self._discover(tool, targets, options, enrich)
        except Exception as err:  # keep the GUI usable whatever goes wrong
            self.events.put(("fail", f"{type(err).__name__}: {err}"))
        finally:
            self.events.put(("end", None))

    def _discover(self, tool, targets, options, enrich):
        with tempfile.TemporaryDirectory() as folder:
            if tool == "RustScan":
                cmd = ["rustscan", "-a", ",".join(targets), "--greppable", *options]
                code, output = self._run(cmd)
            elif tool == "Naabu":
                cmd = ["naabu", "-host", ",".join(targets), "-silent", "-json", *options]
                code, output = self._run(cmd)
            else:
                # Masscan takes IP addresses and ranges only, so resolve names.
                ips = [t if t[0].isdigit() or ":" in t else socket.gethostbyname(t)
                       for t in targets]
                path = os.path.join(folder, "masscan.txt")
                code, output = self._run(["masscan", *ips, *options, "-oL", path])
                if os.path.exists(path):
                    with open(path) as f:
                        output = f.read()
        if self.cancel.is_set():
            return
        if code != 0:
            self.events.put(("fail", f"{tool} failed (exit {code})"))
            return

        found = parse_discovery(tool, output)
        warning = ""
        if not found and output.strip():
            warning = (". Output was not recognised as ports. If you expected some, "
                       "check Raw Output, the format may have changed")
        self._finish_ports(tool, targets, options, enrich, found, output, warning)

    def _custom(self, spec, targets, options, enrich):
        name, kind = spec["name"], spec.get("parser", "text")
        template = shlex.split(spec["command"])
        runs = targets if any("{target}" in t for t in template) else [None]
        outputs, found, parsed, failed = [], {}, [], []
        for target in runs:
            if self.cancel.is_set():
                return
            with tempfile.TemporaryDirectory() as folder:
                xml_path = os.path.join(folder, "out.xml")
                cmd = []
                for token in template:
                    if token == "{options}":
                        cmd += options
                        continue
                    # Replace in one pass so a target cannot expand other placeholders.
                    values = {"{target}": target or "", "{targets}": ",".join(targets),
                              "{xml}": xml_path}
                    cmd.append(re.sub(r"\{(target|targets|xml)\}",
                                      lambda m: values[m.group(0)], token))
                code, output = self._run(cmd)
                outputs.append(output)
                if code != 0:
                    failed.append(code)
                if kind == "regex":
                    clean = re.sub(r"\x1b\[[0-9;]*m", "", output)
                    for host, ports in parse_regex(
                            spec["pattern"], clean, target or targets[0]).items():
                        found.setdefault(host, set()).update(ports)
                elif kind == "nmap_xml" and os.path.exists(xml_path):
                    parsed.append(parse_xml(xml_path))
        if self.cancel.is_set():
            return
        raw = "\n".join(outputs)
        warning = f". Exit code {failed[0]}, check Live Output" if failed else ""
        if kind == "regex":
            if not found and raw.strip():
                warning += ". The pattern matched nothing, check Raw Output"
            self._finish_ports(name, targets, options, enrich, found, raw, warning)
            return
        hosts = [h for r in parsed for h in r["hosts"]]
        if kind == "nmap_xml" and not parsed:
            warning += ". No XML was produced, check the command"
        summary = f"{name} finished" + warning
        result = {"scan": {"Tool": name, "Targets": " ".join(targets),
                           "Options": shlex.join(options), "Summary": summary},
                  "hosts": hosts, "scripts": [s for r in parsed for s in r["scripts"]],
                  "output": raw}
        self.events.put(("result", (result, raw, "")))

    def _finish_ports(self, tool, targets, options, enrich, found, output, warning,
                      flags=("-sV", "-sC")):
        hosts, xml_docs, scripts = [], [], []
        failed = 0
        for ip, ports in found.items():
            host = basic_host(ip, ports, tool)
            if enrich and not self.cancel.is_set():
                tcp = [str(n) for n, proto in sorted(ports) if proto == "tcp"]
                udp = [str(n) for n, proto in sorted(ports) if proto == "udp"]
                # Nmap needs root for UDP, so normal users keep basic UDP rows.
                if udp and os.geteuid() != 0:
                    udp = []
                if tcp or udp:
                    extra = ["-Pn", *flags]
                    if ":" in ip:
                        extra.append("-6")
                    spec = []
                    if tcp:
                        spec.append("T:" + ",".join(tcp))
                    if udp:
                        spec.append("U:" + ",".join(udp))
                        extra.append("-sU")
                        if tcp:  # keep TCP scanning on alongside UDP
                            extra.append("-sS")
                    code, result, raw = self._nmap(
                        [*extra, "-p", ",".join(spec)], [ip])
                    if result and result["hosts"]:
                        detailed = result["hosts"][0]
                        seen = {(p["port"], p["protocol"]) for p in detailed["ports"]}
                        detailed["ports"] += [p for p in host["ports"]
                                              if (p["port"], p["protocol"]) not in seen]
                        host = detailed
                        scripts += result["scripts"]
                        xml_docs.append(raw)
                    elif not self.cancel.is_set():
                        failed += 1
            hosts.append(host)

        total = sum(len(p) for p in found.values())
        summary = f"{tool} found {total} open port(s) on {len(hosts)} host(s)"
        if tool == "Nmap (saved ports)":
            summary = f"Nmap checked {total} saved port(s) on {len(hosts)} host(s)"
        summary += warning
        if failed:
            summary += f". Nmap details failed for {failed} host(s), see Live Output"
        if self.cancel.is_set():
            summary += ". Stopped before all Nmap details finished"
        result = {"scan": {"Tool": tool, "Targets": " ".join(targets),
                           "Options": shlex.join(options), "Summary": summary},
                  "hosts": hosts, "scripts": scripts}
        raw = "\n".join([output, *xml_docs])
        self.events.put(("result", (result, raw, "")))

    def _poll(self):
        try:
            for _ in range(200):
                kind, data = self.events.get_nowait()
                if kind == "line":
                    self._append(self.views["Live Output"], data)
                    if "% done" in data:
                        self.status.set(data.strip())
                elif kind == "result":
                    self.show_result(*data)
                    self.remember(data[0])
                    self.autosave(data[0], data[1])
                elif kind == "fail":
                    self.status.set("Scan stopped" if self.cancel.is_set()
                                    else data + ". Read Live Output.")
                else:
                    self._end()
        except queue.Empty:
            pass
        self.after(100, self._poll)

    def _end(self):
        if self.cancel.is_set() and not self.result:
            self.status.set("Scan stopped")
        self.process = None
        self.running = False
        self.progress.stop()
        self.scan_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")

    def _kill(self):
        if self.process and self.process.poll() is None:
            try:
                os.killpg(self.process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass

    def stop_scan(self):
        self.cancel.set()
        self._kill()

    def close(self):
        self.stop_scan()
        self.destroy()

    # ---- display
    def clear_results(self):
        self.result, self.raw_xml = None, ""
        self.hosts.delete(*self.hosts.get_children())
        self.ports.delete(*self.ports.get_children())
        self._set(self.port_detail, "")
        for view in self.views.values():
            self._set(view, "")

    def load(self, path):
        try:
            result = parse_xml(path)
            with open(path, encoding="utf-8", errors="replace") as f:
                raw = f.read()
        except (OSError, ET.ParseError, ValueError) as err:
            messagebox.showerror("Could not read results", str(err))
            return
        self.show_result(result, raw, raw)

    def show_result(self, result, raw, xml):
        live = self.views["Live Output"].get("1.0", "end-1c")
        self.clear_results()
        self._set(self.views["Live Output"], live)
        self.result, self.raw_xml = result, xml

        info = "\n".join(f"{k:20} {v}" for k, v in result["scan"].items())
        if result["scripts"]:
            info += "\n\nScan-wide scripts\n\n" + format_scripts(result["scripts"])
        self._set(self.views["Scan Info"], info)
        self._set(self.views["Raw Output"], raw)

        for i, host in enumerate(result["hosts"]):
            opened = sum(p["state"] == "open" for p in host["ports"])
            self.hosts.insert("", "end", iid=str(i), values=(host["ip"], host["status"], opened))
        self.status.set(result["scan"].get("Summary") or "Results loaded")
        if result["hosts"]:
            self.hosts.selection_set("0")
            self.tabs.select(0)
        else:
            # Text-only tools have no hosts, so show their output.
            self.tabs.select(self.tabs.tabs()[7 if "output" in result else 5])

    def current_host(self):
        selected = self.hosts.selection()
        if not self.result or not selected:
            return None
        return self.result["hosts"][int(selected[0])]

    def show_host(self):
        host = self.current_host()
        if not host:
            return
        lines = [f"Status: {host['status']} ({host['reason']})", "", "Addresses"]
        for a in host["addresses"]:
            vendor = f"  vendor: {a['vendor']}" if a.get("vendor") else ""
            lines.append(f"  {a.get('addrtype', ''):6} {a.get('addr', '')}{vendor}")
        lines += ["", "Hostnames"]
        lines += [f"  {n.get('name')} ({n.get('type')})" for n in host["hostnames"]] or ["  none"]
        lines += ["", "Ports not listed individually"]
        lines += [f"  {e}" for e in host["extraports"]] or ["  none"]
        lines += ["", "Other details"]
        lines += [f"  {k}: {v}" for k, v in host["info"].items()] or ["  none"]
        self._set(self.views["Host Details"], "\n".join(lines))

        os_lines = []
        for m in host["os"]:
            os_lines.append(f"{m['accuracy']}%  {m['name']}")
            for c in m["classes"]:
                os_lines.append("      " + " | ".join(
                    c.get(k, "") for k in ("type", "vendor", "osfamily", "osgen") if c.get(k)))
                os_lines += [f"      {x}" for x in c["cpe"]]
        self._set(self.views["OS Detection"], "\n".join(os_lines) or
                  "No OS data. Run with sudo and add -O or -A.")

        scripts = ""
        if host["hostscripts"]:
            scripts += "HOST SCRIPTS\n\n" + format_scripts(host["hostscripts"])
        for p in host["ports"]:
            if p["scripts"]:
                scripts += f"PORT {p['port']}/{p['protocol']}\n\n" + format_scripts(p["scripts"])
        self._set(self.views["Scripts"], scripts or "No script output. Add -sC or --script.")

        hops = [f"{h.get('ttl', ''):>3}  {h.get('ipaddr', ''):40} {h.get('rtt', ''):>8} ms  "
                f"{h.get('host', '')}" for h in host["trace"]]
        self._set(self.views["Traceroute"], "\n".join(hops) or
                  "No traceroute data. Run with sudo and add --traceroute or -A.")
        self.fill_ports()

    def fill_ports(self):
        self.ports.delete(*self.ports.get_children())
        self._set(self.port_detail, "")
        self.shown_ports = {}
        host = self.current_host()
        if not host:
            return
        needle = self.filter.get().lower()
        for i, p in enumerate(host["ports"]):
            values = (p["port"], p["protocol"], p["state"], p["service"].get("name", ""),
                      version_text(p["service"]), p["reason"])
            if self.open_only.get() and p["state"] != "open":
                continue
            if needle and needle not in " ".join(map(str, values)).lower():
                continue
            tag = p["state"] if p["state"] in ("open", "closed") else "other"
            self.ports.insert("", "end", iid=str(i), values=values, tags=(tag,))
            self.shown_ports[str(i)] = p
        if self.shown_ports:
            self.ports.selection_set(next(iter(self.shown_ports)))
        else:
            self._set(self.port_detail, "No ports to show.")

    def show_port(self):
        selected = self.ports.selection()
        if not selected:
            return
        p = self.shown_ports[selected[0]]
        lines = [f"Port {p['port']}/{p['protocol']}",
                 f"State: {p['state']}   Reason: {p['reason']}   TTL: {p['ttl']}", ""]
        lines += [f"{k:12} {v}" for k, v in p["service"].items()]
        lines += [f"{'cpe':12} {c}" for c in p["cpe"]]
        if p["scripts"]:
            lines += ["", format_scripts(p["scripts"])]
        self._set(self.port_detail, "\n".join(lines))

    # ---- files
    def open_xml(self):
        if self.running:
            messagebox.showinfo("Busy", "Stop the current scan first.")
            return
        path = filedialog.askopenfilename(filetypes=[("Nmap XML", "*.xml"), ("All files", "*")])
        if path:
            self._set(self.views["Live Output"], "")
            self.load(path)

    def export(self, kind):
        if not self.result:
            messagebox.showinfo("Nothing to export", "Run a scan or open an XML file first.")
            return
        if kind == "xml" and not self.raw_xml:
            messagebox.showinfo("No XML", "XML export needs an Nmap scan. Use CSV or JSON.")
            return
        path = filedialog.asksaveasfilename(defaultextension=f".{kind}",
                                            initialfile=f"scan.{kind}")
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8") as f:
                if kind == "xml":
                    f.write(self.raw_xml)
                elif kind == "json":
                    json.dump(self.result, f, indent=2)
                else:
                    writer = csv.writer(f)
                    writer.writerow(["host", "port", "protocol", "state", "service", "version"])
                    for host in self.result["hosts"]:
                        for p in host["ports"]:
                            row = [host["ip"], p["port"], p["protocol"], p["state"],
                                   p["service"].get("name", ""), version_text(p["service"])]
                            # Stop spreadsheet apps running remote banner text as a formula.
                            writer.writerow(["'" + v if isinstance(v, str) and
                                             v.startswith(("=", "+", "-", "@")) else v
                                             for v in row])
        except OSError as err:
            messagebox.showerror("Export failed", str(err))
            return
        self.status.set(f"Saved {path}")


if __name__ == "__main__":
    App().mainloop()
