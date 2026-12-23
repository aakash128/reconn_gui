# Recon GUI

A desktop app for Kali Linux that runs Nmap, RustScan, Naabu and Masscan, and shows the results in one place. Written in Python with Tkinter, with no pip packages.

> **Authorised use only.** Scan systems you own or have written permission to test. Unauthorised scanning can be illegal.

![Main window](docs/screenshot.png)

## Features

- Four scanners behind one tool menu, each with presets and a help page
- Automatic Nmap follow-up for service versions and script output
- Several targets and IP ranges in one scan
- Saved open ports, with tick boxes per IP for further Nmap recon
- Result files for every scan and every IP
- Export to CSV, JSON or XML
- Add your own tools without editing code

## Requirements

- Kali Linux with a desktop session
- Python 3.9 or newer with Tkinter
- Nmap, plus any other scanner you want to use

## Install

```bash
sudo apt update
sudo apt install git python3-tk nmap rustscan naabu masscan
git clone https://github.com/aakash128/reconn_gui.git
cd reconn_gui
python3 nmap_gui.py
```

SYN scans, UDP scans, OS detection and Masscan need root:

```bash
sudo python3 nmap_gui.py
```

## Usage

1. Pick a **Tool** and a preset.
2. Enter a **Target**.
3. Press **Scan**.
4. Click a host, then a port, to read its details.

To try it safely, start a test server in another terminal and scan `127.0.0.1` with the options `-sV -p 8000`:

```bash
python3 -m http.server 8000 --bind 127.0.0.1
```

### Targets

| Input | Meaning |
|---|---|
| `192.168.1.10` | One host |
| `192.168.1.0/24` | A subnet |
| `10.0.0.1-20` | A range |
| `10.0.0.5, 172.16.1.0/28` | Several targets |

**Load target list** reads a text file with one target per line. Lines starting with `#` are ignored.

### Follow-up recon

Every scan adds its open ports to the **Saved Ports** tab. Tick single ports or a whole IP, choose a recon type and press **Scan ticked**. Vulnerability scripts are intrusive and can disrupt services.

### Saved files

| Path | Contents |
|---|---|
| `results/<date>_<tool>/host_<ip>.txt` | Report for one IP |
| `results/<date>_<tool>/scan.json` | Full scan data |
| `results/<date>_<tool>/raw_output.txt` | Tool output |
| `saved_ports.json` | Saved open ports |

These files describe your targets. `.gitignore` keeps them out of Git.

## Add your own tool

Open **Tools > Add tool**, fill in the form and press **Save**. You can also put a `.json` file in the `tools/` folder and choose **Tools > Reload tools**.

### Show plain output

`tools/nikto.json`:

```json
{
  "name": "Nikto",
  "command": "nikto {options} -h {target}",
  "parser": "text",
  "profiles": {"Default": ""},
  "help": "Web server checks. Target: a URL or hostname.",
  "install": "sudo apt install nikto"
}
```

### Fill the Ports table

Use `regex` when the tool prints ports. This pattern reads lines such as `10.0.0.5:80`:

```json
{
  "name": "My scanner",
  "command": "myscanner {options} {target}",
  "parser": "regex",
  "pattern": "(?P<host>[\\d.]+):(?P<port>\\d+)",
  "profiles": {"Default": ""}
}
```

`myscanner` is a placeholder. Use your tool's real command.

### Fields

| Field | Required | Meaning |
|---|---|---|
| `name` | Yes | Name in the tool menu |
| `command` | Yes | Program and arguments. No `sudo`, pipes or redirects |
| `parser` | No | `text` (default), `regex` or `nmap_xml` |
| `pattern` | For `regex` | Needs `(?P<port>...)`. Can use `host` and `proto` |
| `profiles` | No | Preset names and their options |
| `help` | No | Text for the Help menu |
| `install` | No | Command shown when the tool is missing |
| `help_flag` | No | Defaults to `-h` |

Command placeholders: `{target}`, `{targets}`, `{options}` and `{xml}` (for Nmap-style XML output).

**Security:** a tool file decides which program runs. Read any file from someone else before you use it, especially before running with `sudo`.

## Troubleshooting

| Problem | Fix |
|---|---|
| `No module named 'tkinter'` | `sudo apt install python3-tk` |
| A tool is reported missing | Run the install command shown |
| "Output was not recognised as ports" | Read **Raw Output**. The tool's format may have changed |
| RustScan misses ports | Add `-b 500 -t 3000` |
| Window does not open over SSH | Run it in a desktop session |

## Known limits

- Tool updates can change options or output. Edit the Options box or the tool file when that happens.
- The Nmap follow-up scans one host at a time, so large ranges are slow.
- Development testing ran on Ubuntu. Naabu was tested with a stand-in script.

## Contributing

Open an issue with your Kali version, the tool version and the text from **Live Output**. Remove private IP addresses and hostnames first.

## License

[MIT](LICENSE)
