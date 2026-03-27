#!/usr/bin/env python3
"""
EOL & Driver Health Cross-Reference Engine v4
Full lifecycle visibility with device-level drill-down, case creation, and client filtering.

Usage:
    python eol_engine_v4.py <inventory_csv> [--output report.html] [--no-api]
"""

import csv, json, re, sys, os, urllib.request, urllib.error
from datetime import datetime, date, timedelta
from collections import defaultdict
from pathlib import Path
import argparse
import html as html_module

# ─────────────────────────────────────────────────────────────────────────────
# PRODUCT MAPPING
# ─────────────────────────────────────────────────────────────────────────────

def xv(name, pattern):
    m = re.search(pattern, name)
    return m.group(1) if m else None

def pm(pattern, slug, category, vendor, vfn):
    return {"pattern": re.compile(pattern, re.I), "slug": slug, "category": category,
            "vendor": vendor, "vfn": vfn}

PRODUCT_MAPPINGS = [
    pm(r"Microsoft 365 Apps", "microsoft-365", "Productivity", "Microsoft", lambda n,v: v),
    pm(r"Office 16 Click-to-Run", "microsoft-365", "Productivity", "Microsoft", lambda n,v: v),
    pm(r"Microsoft Office (Standard|Professional|Home|Business|Enterprise)?\s*(\d{4})", "microsoft-office", "Productivity", "Microsoft", lambda n,v: xv(n, r"(\d{4})")),
    pm(r"SQL Server (\d{4})", "mssqlserver", "Database", "Microsoft", lambda n,v: xv(n, r"SQL Server (\d{4})")),
    pm(r"Microsoft \.NET (\d+\.\d+)", "dotnet", "Runtime", "Microsoft", lambda n,v: xv(n, r"\.NET (\d+\.\d+)")),
    pm(r"\.NET Framework (\d+\.\d+)", "dotnetfx", "Runtime", "Microsoft", lambda n,v: xv(n, r"Framework (\d+\.\d+)")),
    pm(r"Microsoft \.NET Core (\d+\.\d+)", "dotnet", "Runtime", "Microsoft", lambda n,v: xv(n, r"Core (\d+\.\d+)")),
    pm(r"Microsoft Visual C\+\+ (\d{4})", "visual-cpp-redistributable", "Runtime", "Microsoft", lambda n,v: xv(n, r"(\d{4})")),
    pm(r"Microsoft Visual C\+\+ v14", "visual-cpp-redistributable", "Runtime", "Microsoft", lambda n,v: "2022"),
    pm(r"Windows 11", "windows", "Operating System", "Microsoft", lambda n,v: "11"),
    pm(r"Windows 10", "windows", "Operating System", "Microsoft", lambda n,v: "10"),
    pm(r"Windows Server (\d{4})", "windows-server", "Operating System", "Microsoft", lambda n,v: xv(n, r"Server (\d{4})")),
    pm(r"Microsoft Exchange Server", "exchange", "Email Server", "Microsoft", lambda n,v: v),
    pm(r"Microsoft Visual Studio (\d{4})", "visual-studio", "Development", "Microsoft", lambda n,v: xv(n, r"(\d{4})")),
    pm(r"Microsoft Visual Studio Tools for Office Runtime", "visual-studio", "Development", "Microsoft", lambda n,v: "2010"),
    pm(r"Microsoft OneDrive", "onedrive", "Productivity", "Microsoft", lambda n,v: v),
    pm(r"Microsoft Teams", "microsoft-teams", "Collaboration", "Microsoft", lambda n,v: v),
    pm(r"Teams Machine-Wide Installer", "microsoft-teams", "Collaboration", "Microsoft", lambda n,v: v),
    pm(r"Microsoft Edge", "microsoft-edge", "Browser", "Microsoft", lambda n,v: v),
    pm(r"MSXML (\d+\.\d+)", "msxml", "Runtime", "Microsoft", lambda n,v: xv(n, r"MSXML (\d+\.\d+)")),
    pm(r"Microsoft ODBC Driver (\d+)", "odbc-driver", "Data Connector", "Microsoft", lambda n,v: xv(n, r"Driver (\d+)")),
    pm(r"SQL Server Management Studio", "ssms", "Development", "Microsoft", lambda n,v: v),
    pm(r"Azure Data Studio", "azure-data-studio", "Development", "Microsoft", lambda n,v: v),
    pm(r"Adobe Acrobat 2017", "adobe-acrobat", "Productivity", "Adobe", lambda n,v: "2017"),
    pm(r"Adobe Acrobat 2020", "adobe-acrobat", "Productivity", "Adobe", lambda n,v: "2020"),
    pm(r"Adobe Acrobat DC", "adobe-acrobat", "Productivity", "Adobe", lambda n,v: "DC"),
    pm(r"Adobe Acrobat Reader", "adobe-acrobat", "Productivity", "Adobe", lambda n,v: "DC"),
    pm(r"Adobe Acrobat(?! 20| DC| Reader)", "adobe-acrobat", "Productivity", "Adobe", lambda n,v: "DC"),
    pm(r"Adobe Pro (\d{4})", "adobe-acrobat", "Productivity", "Adobe", lambda n,v: xv(n, r"(\d{4})")),
    pm(r"Adobe Creative Cloud", "adobe-creative-cloud", "Productivity", "Adobe", lambda n,v: v),
    pm(r"Adobe Photoshop (\d{4})", "adobe-photoshop", "Productivity", "Adobe", lambda n,v: xv(n, r"(\d{4})")),
    pm(r"Adobe Media Encoder (\d{4})", "adobe-media-encoder", "Productivity", "Adobe", lambda n,v: xv(n, r"(\d{4})")),
    pm(r"Adobe AIR", "adobe-air", "Runtime", "Adobe", lambda n,v: v),
    pm(r"Cisco Webex Meetings", "cisco-webex", "Collaboration", "Cisco", lambda n,v: v),
    pm(r"Cisco Webex(?! Meetings)", "cisco-webex-app", "Collaboration", "Cisco", lambda n,v: v),
    pm(r"Cisco Jabber", "cisco-jabber", "Collaboration", "Cisco", lambda n,v: v),
    pm(r"Cisco Unified Real-Time Monitoring Tool (\d+\.\d+)", "cisco-ucm", "Collaboration", "Cisco", lambda n,v: xv(n, r"Tool (\d+\.\d+)")),
    pm(r"Cisco Unified CCX", "cisco-uccx", "Collaboration", "Cisco", lambda n,v: v),
    pm(r"Cisco Directory Connector", "cisco-dir-connector", "Identity", "Cisco", lambda n,v: v),
    pm(r"Citrix Workspace (\d{4})", "citrix-workspace-app", "Virtualization", "Citrix", lambda n,v: xv(n, r"Workspace (\d{4})")),
    pm(r"Citrix Workspace(?!\s+\d{4})", "citrix-workspace-app", "Virtualization", "Citrix", lambda n,v: v),
    pm(r"Google Chrome", "google-chrome", "Browser", "Google", lambda n,v: v),
    pm(r"Mozilla Firefox", "firefox", "Browser", "Mozilla", lambda n,v: v),
    pm(r"CrowdStrike", "crowdstrike-falcon", "Security", "CrowdStrike", lambda n,v: v),
    pm(r"Fortinet", "fortios", "Security", "Fortinet", lambda n,v: v),
    pm(r"Sophos", "sophos", "Security", "Sophos", lambda n,v: v),
    pm(r"Duo Authentication", "duo", "Security", "Cisco", lambda n,v: v),
    pm(r"VIPRE", "vipre", "Security", "Ziff Davis", lambda n,v: v),
    pm(r"Java.*SE Development Kit (\d+)", "java", "Runtime", "Oracle", lambda n,v: xv(n, r"Kit (\d+)")),
    pm(r"Java \d+ Update", "java", "Runtime", "Oracle", lambda n,v: xv(n, r"Java (\d+)")),
    pm(r"Java Auto Updater", "java", "Runtime", "Oracle", lambda n,v: "8"),
    pm(r"Python (\d+\.\d+)", "python", "Runtime", "Python Software Foundation", lambda n,v: xv(n, r"Python (\d+\.\d+)")),
    pm(r"Zoom (Workplace|Client)", "zoom", "Collaboration", "Zoom", lambda n,v: v),
    pm(r"RingCentral", "ringcentral", "Collaboration", "RingCentral", lambda n,v: v),
    pm(r"GoTo(Meeting|Opener|Resolve)", "goto", "Collaboration", "GoTo", lambda n,v: v),
    pm(r"BlueJeans", "bluejeans", "Collaboration", "Verizon", lambda n,v: v),
    pm(r"ScreenConnect", "screenconnect", "Remote Access", "ConnectWise", lambda n,v: v),
    pm(r"VMware (Workstation|Horizon|Tools)", "vmware", "Virtualization", "VMware", lambda n,v: v),
    pm(r"Veeam", "veeam", "Backup", "Veeam", lambda n,v: v),
    pm(r"RoboForm", "roboform", "Security", "Siber Systems", lambda n,v: v),
]

# ─────────────────────────────────────────────────────────────────────────────
# DRIVER CLASSIFICATION
# ─────────────────────────────────────────────────────────────────────────────

DRIVER_PATTERNS = [
    {"pattern": re.compile(r"(Realtek|Ethernet|NIC|Network Adapter|LAN Driver|Wi-?Fi|Wireless|Intel.*WiFi|Intel.*Wireless)", re.I), "hw_type": "Network Adapter", "priority": "high"},
    {"pattern": re.compile(r"(Intel.*Graphics|NVIDIA|AMD.*Radeon|Display Driver|Video Driver|Graphics Driver)", re.I), "hw_type": "Graphics", "priority": "medium"},
    {"pattern": re.compile(r"(Audio Driver|Realtek Audio|Sound|HD Audio)", re.I), "hw_type": "Audio", "priority": "low"},
    {"pattern": re.compile(r"(Storage Controller|RAID|Intel.*RST|NVMe|AHCI|SATA)", re.I), "hw_type": "Storage Controller", "priority": "high"},
    {"pattern": re.compile(r"(Chipset|Intel.*Chipset|Intel.*ME|Management Engine|Intel.*Serial IO)", re.I), "hw_type": "Chipset / Platform", "priority": "medium"},
    {"pattern": re.compile(r"(USB|Bluetooth|BT Driver)", re.I), "hw_type": "USB / Bluetooth", "priority": "low"},
    {"pattern": re.compile(r"(Biometric|Fingerprint|DigitalPersona|Smart ?Card)", re.I), "hw_type": "Biometric / SmartCard", "priority": "medium"},
    {"pattern": re.compile(r"(Print|Printer|HP\s+(Universal|LaserJet|OfficeJet)|Brother|Canon|Epson|PFU|Xerox|Ricoh)", re.I), "hw_type": "Printer / Scanner", "priority": "low"},
    {"pattern": re.compile(r"(Webcam|Camera|IR Camera)", re.I), "hw_type": "Camera", "priority": "low"},
    {"pattern": re.compile(r"(Touchpad|Mouse|Trackpad|ALPS|Synaptics|Pointing)", re.I), "hw_type": "Input Device", "priority": "low"},
    {"pattern": re.compile(r"(Card Reader|SD Card|Realtek Card)", re.I), "hw_type": "Card Reader", "priority": "low"},
    {"pattern": re.compile(r"(ODBC Driver|OLE DB)", re.I), "hw_type": "Data Connector", "priority": "medium"},
]

DRIVER_DETECT_RE = re.compile(
    r"(Driver Package|Driver$|Drivers$|Driver\b.*\d|ODBC Driver|OLE DB|"
    r"Realtek.*(?:Audio|Ethernet|Card Reader)|Intel.*(?:Graphics|Chipset|Management Engine|WiFi|Wireless|Serial IO|RST)|"
    r"NVIDIA.*(?:Install|Display|Graphics)|AMD.*(?:Chipset|Radeon|Software)|"
    r"Broadcom|Synaptics|ALPS|Plantronics|Jabra Direct|PFU.*Scanner)", re.I)

KNOWN_DRIVER_ISSUES = {
    "Realtek.*Ethernet": {"description": "Realtek NIC drivers older than 3 years may have stability issues causing VPN drops", "max_safe_age_years": 3},
    "Intel.*WiFi|Intel.*Wireless": {"description": "Intel WiFi drivers pre-2024 may have WPA3 compatibility issues", "max_safe_age_years": 2},
}

# ─────────────────────────────────────────────────────────────────────────────
# BUILT-IN EOL DATABASE
# ─────────────────────────────────────────────────────────────────────────────

BUILTIN_EOL_DB = {
    "mssqlserver": {
        "2012": {"eol": "2022-07-12", "eol_ext": "2024-07-09", "name": "SQL Server 2012"},
        "2014": {"eol": "2024-07-09", "name": "SQL Server 2014"},
        "2016": {"eol": "2026-07-14", "name": "SQL Server 2016"},
        "2017": {"eol": "2027-10-12", "name": "SQL Server 2017"},
        "2019": {"eol": "2030-01-08", "name": "SQL Server 2019"},
        "2022": {"eol": "2033-01-11", "name": "SQL Server 2022"},
    },
    "windows": {"10": {"eol": "2025-10-14", "name": "Windows 10"}, "11": {"eol": "2031-10-14", "name": "Windows 11"}},
    "windows-server": {
        "2012": {"eol": "2023-10-10", "eol_ext": "2026-10-13", "name": "Windows Server 2012"},
        "2016": {"eol": "2027-01-12", "name": "Windows Server 2016"},
        "2019": {"eol": "2029-01-09", "name": "Windows Server 2019"},
        "2022": {"eol": "2031-10-14", "name": "Windows Server 2022"},
    },
    "visual-cpp-redistributable": {
        "2008": {"eol": "2018-04-10", "name": "VC++ 2008"}, "2010": {"eol": "2020-07-14", "name": "VC++ 2010"},
        "2012": {"eol": "2023-10-10", "name": "VC++ 2012"}, "2013": {"eol": "2024-04-09", "name": "VC++ 2013"},
        "2015": {"eol": "2025-10-14", "name": "VC++ 2015"}, "2017": {"eol": "2027-04-13", "name": "VC++ 2017"},
        "2019": {"eol": "2029-04-10", "name": "VC++ 2019"}, "2022": {"eol": "2032-04-13", "name": "VC++ 2022"},
    },
    "dotnet": {
        "3.1": {"eol": "2022-12-13", "name": ".NET Core 3.1"}, "5.0": {"eol": "2022-05-10", "name": ".NET 5.0"},
        "6.0": {"eol": "2024-11-12", "name": ".NET 6.0"}, "7.0": {"eol": "2024-05-14", "name": ".NET 7.0"},
        "8.0": {"eol": "2026-11-10", "name": ".NET 8.0"}, "9.0": {"eol": "2026-05-12", "name": ".NET 9.0"},
    },
    "dotnetfx": {
        "3.5": {"eol": "2029-01-09", "name": ".NET Fx 3.5"}, "4.5": {"eol": "2016-01-12", "name": ".NET Fx 4.5"},
        "4.6": {"eol": "2022-04-26", "name": ".NET Fx 4.6"}, "4.7": {"eol": "2027-01-12", "name": ".NET Fx 4.7"},
        "4.8": {"eol": "2032-01-09", "name": ".NET Fx 4.8"},
    },
    "microsoft-365": {"default": {"eol": "evergreen", "name": "Microsoft 365 Apps"}},
    "microsoft-office": {
        "2013": {"eol": "2023-04-11", "name": "Office 2013"}, "2016": {"eol": "2025-10-14", "name": "Office 2016"},
        "2019": {"eol": "2025-10-14", "name": "Office 2019"}, "2021": {"eol": "2026-10-13", "name": "Office 2021"},
        "2024": {"eol": "2029-10-09", "name": "Office 2024"},
    },
    "visual-studio": {
        "2010": {"eol": "2020-07-14", "name": "VS 2010"}, "2012": {"eol": "2023-10-10", "name": "VS 2012"},
        "2013": {"eol": "2024-04-09", "name": "VS 2013"}, "2015": {"eol": "2025-10-14", "name": "VS 2015"},
        "2017": {"eol": "2027-04-13", "name": "VS 2017"}, "2019": {"eol": "2029-04-10", "name": "VS 2019"},
        "2022": {"eol": "2032-04-13", "name": "VS 2022"},
    },
    "exchange": {
        "2013": {"eol": "2023-04-11", "name": "Exchange 2013"}, "2016": {"eol": "2025-10-14", "name": "Exchange 2016"},
        "2019": {"eol": "2025-10-14", "name": "Exchange 2019"},
    },
    "adobe-acrobat": {
        "2017": {"eol": "2022-06-06", "name": "Acrobat 2017"}, "2020": {"eol": "2025-06-01", "name": "Acrobat 2020"},
        "DC": {"eol": "evergreen", "name": "Acrobat DC"}, "2026": {"eol": "2031-06-01", "name": "Acrobat 2026"},
    },
    "java": {"8": {"eol": "2030-12-01", "name": "Java 8"}, "11": {"eol": "2032-01-01", "name": "Java 11"}, "17": {"eol": "2029-09-01", "name": "Java 17"}, "21": {"eol": "2031-09-01", "name": "Java 21"}},
    "python": {"3.8": {"eol": "2024-10-01", "name": "Python 3.8"}, "3.9": {"eol": "2025-10-01", "name": "Python 3.9"}, "3.10": {"eol": "2026-10-01", "name": "Python 3.10"}, "3.11": {"eol": "2027-10-01", "name": "Python 3.11"}, "3.12": {"eol": "2028-10-01", "name": "Python 3.12"}, "3.13": {"eol": "2029-10-01", "name": "Python 3.13"}},
    "msxml": {"4.0": {"eol": "2014-04-08", "name": "MSXML 4.0"}, "6.0": {"eol": "evergreen", "name": "MSXML 6.0"}},
    "citrix-workspace-app": {"1911": {"eol": "2021-06-30", "name": "Citrix Workspace 1911"}, "2405": {"eol": "2026-06-30", "name": "Citrix Workspace 2405"}, "2511": {"eol": "2027-06-30", "name": "Citrix Workspace 2511"}},
    "google-chrome": {"default": {"eol": "evergreen", "name": "Google Chrome"}},
    "firefox": {"default": {"eol": "evergreen", "name": "Mozilla Firefox"}},
    "microsoft-edge": {"default": {"eol": "evergreen", "name": "Microsoft Edge"}},
    "onedrive": {"default": {"eol": "evergreen", "name": "OneDrive"}},
    "microsoft-teams": {"default": {"eol": "evergreen", "name": "Microsoft Teams"}},
    "adobe-creative-cloud": {"default": {"eol": "evergreen", "name": "Adobe Creative Cloud"}},
}


# ─────────────────────────────────────────────────────────────────────────────
# CORE ENGINE
# ─────────────────────────────────────────────────────────────────────────────

class EOLEngine:
    def __init__(self, use_api=True):
        self.use_api = use_api
        self.api_cache = {}
        self.api_available = None

    def _fetch_eol_api(self, slug):
        if slug in self.api_cache: return self.api_cache[slug]
        if self.api_available is False: return None
        try:
            req = urllib.request.Request(f"https://endoflife.date/api/{slug}.json", headers={"Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode())
                self.api_cache[slug] = data
                self.api_available = True
                return data
        except Exception:
            if self.api_available is None:
                print(f"  [INFO] endoflife.date API not reachable — using built-in EOL database")
                self.api_available = False
            return None

    def parse_inventory(self, csv_path):
        items = []
        with open(csv_path, "r", encoding="utf-8-sig", errors="replace") as f:
            reader = csv.reader(f)
            header = [h.strip().lower() for h in next(reader, [])]
            col_map = {}
            for i, h in enumerate(header):
                if "client" in h and "id" in h: col_map["client_id"] = i
                elif "branch" in h: col_map["branch"] = i
                elif "endpoint" in h and "id" in h: col_map["endpoint_id"] = i
                elif "device" in h and "name" in h: col_map["device_name"] = i
                elif "application" in h and "name" in h: col_map["app_name"] = i
                elif h == "vendor": col_map["vendor"] = i
                elif h == "version": col_map["version"] = i
                elif "install" in h and "date" in h: col_map["install_date"] = i
            if "app_name" not in col_map and len(header) >= 3:
                col_map.setdefault("app_name", 0)
                col_map.setdefault("vendor", 1)
                col_map.setdefault("version", 2)
            def get(row, key):
                idx = col_map.get(key)
                return row[idx].strip().strip('"') if idx is not None and idx < len(row) else ""
            for row in reader:
                app_name = get(row, "app_name")
                if not app_name: continue
                install_str = get(row, "install_date")
                install_date = None
                if install_str:
                    for fmt in ("%m/%d/%Y %H:%M", "%m/%d/%Y %H:%M:%S", "%m/%d/%Y", "%Y-%m-%d"):
                        try:
                            install_date = datetime.strptime(install_str.split(".")[0], fmt).date()
                            break
                        except ValueError:
                            continue
                items.append({"client_id": get(row, "client_id"), "branch": get(row, "branch"),
                              "endpoint_id": get(row, "endpoint_id"), "device_name": get(row, "device_name"),
                              "app_name": app_name, "vendor": get(row, "vendor"), "version": get(row, "version"),
                              "install_date": install_date})
        return items

    def is_driver(self, item):
        return bool(DRIVER_DETECT_RE.search(item["app_name"]))

    def classify_driver(self, item):
        for dp in DRIVER_PATTERNS:
            if dp["pattern"].search(item["app_name"]):
                return dp["hw_type"], dp["priority"]
        return "Other", "low"

    def score_driver(self, item):
        today = date.today()
        install_date = item.get("install_date")
        age_days = (today - install_date).days if install_date else None
        age_years = age_days / 365.25 if age_days else None
        hw_type, hw_priority = self.classify_driver(item)
        known_issue = None
        for pattern, info in KNOWN_DRIVER_ISSUES.items():
            if re.search(pattern, item["app_name"], re.I):
                known_issue = info
                break
        if age_years is None:
            urgency, desc = "unknown", "No install date"
        elif known_issue and age_years > known_issue.get("max_safe_age_years", 3):
            urgency, desc = "critical", f"{age_years:.1f}yr — {known_issue['description']}"
        elif hw_priority == "high" and age_years > 4:
            urgency, desc = "critical", f"{age_years:.1f}yr — critical hw class"
        elif age_years > 5:
            urgency, desc = "critical", f"{age_years:.1f}yr old"
        elif age_years > 3:
            urgency, desc = "high", f"{age_years:.1f}yr old"
        elif age_years > 2:
            urgency, desc = "elevated", f"{age_years:.1f}yr old"
        elif age_years > 1:
            urgency, desc = "moderate", f"{age_years:.1f}yr old"
        else:
            urgency, desc = "low", f"{age_years:.1f}yr — current"
        return {"hw_type": hw_type, "hw_priority": hw_priority, "urgency": urgency, "urgency_desc": desc,
                "age_days": age_days, "age_years": age_years, "known_issue": known_issue}

    def match_product(self, item):
        for m in PRODUCT_MAPPINGS:
            if m["pattern"].search(item["app_name"]):
                return {"slug": m["slug"], "category": m["category"], "mapped_vendor": m["vendor"],
                        "matched_version": m["vfn"](item["app_name"], item["version"])}
        return None

    def get_eol_info(self, slug, version):
        if self.use_api:
            api_data = self._fetch_eol_api(slug)
            if api_data and isinstance(api_data, list):
                for cycle in api_data:
                    cid = str(cycle.get("cycle", ""))
                    if cid == str(version) or str(version).startswith(cid):
                        eol = cycle.get("eol", cycle.get("extendedSupport"))
                        if eol is True: return {"eol_date": "EOL (no date)", "source": "endoflife.date API"}
                        elif eol is False: return {"eol_date": "Active", "source": "endoflife.date API"}
                        elif isinstance(eol, str): return {"eol_date": eol, "source": "endoflife.date API"}
        if slug in BUILTIN_EOL_DB:
            db = BUILTIN_EOL_DB[slug]
            if version and str(version) in db:
                e = db[str(version)]
                return {"eol_date": e["eol"], "eol_ext": e.get("eol_ext"), "source": "Built-in EOL DB", "product_name": e.get("name", "")}
            if "default" in db:
                e = db["default"]
                return {"eol_date": e["eol"], "source": "Built-in EOL DB", "product_name": e.get("name", "")}
        return None

    def classify_urgency(self, eol_date_str):
        if eol_date_str == "evergreen": return "evergreen", "Evergreen — auto-updates"
        if eol_date_str in ("Active", "active"): return "active", "Actively supported"
        if eol_date_str == "EOL (no date)": return "critical", "End of life"
        try: eol_date = datetime.strptime(eol_date_str, "%Y-%m-%d").date()
        except: return "unknown", "Unknown"
        days = (eol_date - date.today()).days
        if days < 0: return "critical", f"EOL — expired {abs(days)}d ago"
        elif days <= 180: return "high", f"EOL in {days}d ({eol_date_str})"
        elif days <= 365: return "elevated", f"EOL in ~{days//30}mo ({eol_date_str})"
        elif days <= 730: return "moderate", f"EOL in ~{round(days/365,1)}yr ({eol_date_str})"
        else: return "low", f"EOL in {days//365}+yr ({eol_date_str})"

    def analyze(self, csv_path):
        print(f"[1/5] Parsing inventory...")
        items = self.parse_inventory(csv_path)
        print(f"       {len(items)} entries")
        driver_items, software_items = [], []
        for item in items:
            (driver_items if self.is_driver(item) else software_items).append(item)
        print(f"       {len(software_items)} software | {len(driver_items)} drivers")

        # SOFTWARE: match, group, preserve device-level detail
        print(f"[2/5] Software EOL analysis...")
        sw_groups = {}  # key: (slug, matched_version) -> {meta, devices: []}
        unmatched = defaultdict(lambda: {"count": 0, "vendor": ""})
        for item in software_items:
            match = self.match_product(item)
            if match:
                eol_info = self.get_eol_info(match["slug"], match["matched_version"])
                if eol_info:
                    key = (match["slug"], str(match["matched_version"] or ""))
                    urgency, desc = self.classify_urgency(eol_info.get("eol_date", "Unknown"))
                    if key not in sw_groups:
                        sw_groups[key] = {
                            "product_name": eol_info.get("product_name", match["slug"]),
                            "category": match["category"], "vendor": match["mapped_vendor"],
                            "matched_version": match["matched_version"],
                            "eol_date": eol_info.get("eol_date", "Unknown"),
                            "eol_ext": eol_info.get("eol_ext"),
                            "urgency": urgency, "urgency_desc": desc,
                            "source": eol_info.get("source", ""), "slug": match["slug"],
                            "devices": [],
                        }
                    sw_groups[key]["devices"].append({
                        "client_id": item.get("client_id", ""),
                        "endpoint_id": item.get("endpoint_id", ""),
                        "device_name": item.get("device_name", ""),
                        "branch": item.get("branch", ""),
                        "app_name": item["app_name"],
                        "version": item["version"],
                        "install_date": item["install_date"].isoformat() if item.get("install_date") else "",
                    })
            else:
                u = unmatched[item["app_name"]]
                u["count"] += 1
                u["vendor"] = item["vendor"]

        sw_final = sorted(sw_groups.values(), key=lambda x: (
            {"critical":0,"high":1,"elevated":2,"moderate":3,"low":4,"evergreen":5,"active":5,"unknown":6}.get(x["urgency"],7),
            x.get("eol_date","9999")))
        for g in sw_final:
            g["device_count"] = len(set(d["device_name"] for d in g["devices"] if d["device_name"]))
            g["branch_count"] = len(set(d["branch"] for d in g["devices"] if d["branch"]))
            g["instance_count"] = len(g["devices"])

        # DRIVERS: score, group, preserve device-level detail
        print(f"[3/5] Driver health analysis...")
        drv_groups = {}
        for item in driver_items:
            score = self.score_driver(item)
            key = (item["app_name"], item["version"])
            if key not in drv_groups:
                drv_groups[key] = {
                    "app_name": item["app_name"], "vendor": item["vendor"], "version": item["version"],
                    "hw_type": score["hw_type"], "hw_priority": score["hw_priority"],
                    "urgency": score["urgency"], "urgency_desc": score["urgency_desc"],
                    "known_issue": score["known_issue"], "devices": [],
                }
            drv_groups[key]["devices"].append({
                "client_id": item.get("client_id", ""),
                "endpoint_id": item.get("endpoint_id", ""),
                "device_name": item.get("device_name", ""),
                "branch": item.get("branch", ""),
                "install_date": item["install_date"].isoformat() if item.get("install_date") else "",
            })

        drv_final = sorted(drv_groups.values(), key=lambda x: (
            {"critical":0,"high":1,"elevated":2,"moderate":3,"low":4,"unknown":5}.get(x["urgency"],6),
            -(len(x["devices"]))))
        for g in drv_final:
            g["device_count"] = len(set(d["device_name"] for d in g["devices"] if d["device_name"]))
            g["branch_count"] = len(set(d["branch"] for d in g["devices"] if d["branch"]))
            g["instance_count"] = len(g["devices"])

        # Unmatched major vendors
        print(f"[4/5] Unmatched analysis...")
        major_re = re.compile(r"(Microsoft|Adobe|Cisco|Citrix|VMware|Oracle|Fortinet|Sophos|CrowdStrike)", re.I)
        noise_re = re.compile(r"(GDR|Hotfix|Update for|Security Update|Definition Update|Cumulative|Language Pack|Proofing|MUI|\.NET.*Runtime|\.NET.*Host|\.NET.*SDK|\.NET.*Target|\.NET.*Pack|Shared Framework|Visual C\+\+.*Runtime|Visual C\+\+.*Minimum|Visual C\+\+.*Additional|Click-to-Run|Driver)", re.I)
        major_unmatched = [{"name": n, "vendor": info["vendor"], "count": info["count"]}
                          for n, info in sorted(unmatched.items(), key=lambda x: -x[1]["count"])
                          if (major_re.search(info["vendor"]) or major_re.search(n)) and not noise_re.search(n)][:30]

        # Summary with client_stats
        print(f"[5/5] Summary...")
        sw_urg = defaultdict(int)
        for g in sw_final: sw_urg[g["urgency"]] += 1
        drv_urg = defaultdict(int)
        for g in drv_final: drv_urg[g["urgency"]] += 1

        # Build client_stats
        client_device_counts = defaultdict(set)
        for item in items:
            if item.get("client_id") and item.get("device_name"):
                client_device_counts[item["client_id"]].add(item["device_name"])

        summary = {
            "total": len(items), "sw_count": len(software_items), "drv_count": len(driver_items),
            "clients": sorted(set(i["client_id"] for i in items if i.get("client_id"))),
            "branches": sorted(set(i["branch"] for i in items if i.get("branch"))),
            "device_count": len(set(i["device_name"] for i in items if i.get("device_name"))),
            "sw_urg": dict(sw_urg), "drv_urg": dict(drv_urg),
            "major_unmatched": major_unmatched,
            "client_stats": {k: len(v) for k, v in sorted(client_device_counts.items())},
        }
        uc, dc = summary["sw_urg"], summary["drv_urg"]
        print(f"  SW: {uc.get('critical',0)} CRIT | {uc.get('high',0)} HIGH | {uc.get('elevated',0)} ELEV | {uc.get('moderate',0)} MOD | {uc.get('low',0)} LOW | {uc.get('evergreen',0)+uc.get('active',0)} EG")
        print(f"  DRV: {dc.get('critical',0)} CRIT | {dc.get('high',0)} HIGH | {dc.get('elevated',0)} ELEV | {dc.get('moderate',0)} MOD | {dc.get('low',0)} LOW")
        return sw_final, drv_final, summary


# ─────────────────────────────────────────────────────────────────────────────
# HTML DASHBOARD
# ─────────────────────────────────────────────────────────────────────────────

def generate_dashboard(sw, drv, summary, output_path):
    today_str = date.today().strftime("%B %d, %Y")
    esc = html_module.escape
    uc, dc = summary["sw_urg"], summary["drv_urg"]
    client_label = summary["clients"][0] if len(summary["clients"]) == 1 else f'{len(summary["clients"])} clients'

    # Serialize device data as JSON for drill-down
    # Build sw rows with embedded device JSON
    sw_rows = ""
    for idx, g in enumerate(sw):
        u = g["urgency"]
        eol_d = g.get("eol_date", "")
        if g.get("eol_ext") and g["eol_ext"] != eol_d:
            eol_d += f' <span class="ext">(ext: {g["eol_ext"]})</span>'
        dev_json = json.dumps(g["devices"], default=str)
        ki = ""
        sw_rows += f"""<tr class="main-row" data-urgency="{u}" data-cat="{esc(g.get('category',''))}" data-idx="sw-{idx}" onclick="toggleDrill(this)">
<td><span class="badge b-{u}">{u.upper()}</span></td>
<td class="pn">{esc(g.get('product_name',''))}</td>
<td>{esc(g.get('category',''))}</td>
<td>{esc(g.get('vendor',''))}</td>
<td><code>{esc(str(g.get('matched_version','')))}</code></td>
<td>{eol_d}</td>
<td>{esc(g['urgency_desc'])}</td>
<td class="ct">{g['device_count']}</td>
<td class="ct">{g['branch_count']}</td>
<td class="ct">{g['instance_count']}</td>
<td class="act"><button class="case-btn" onclick="event.stopPropagation();createCase(this,'sw',{idx})">Create Case</button></td>
</tr>
<tr class="drill-row hidden" id="drill-sw-{idx}"><td colspan="11">
<div class="drill-wrap">
<div class="drill-header">
<span class="drill-title">Affected Devices — {esc(g.get('product_name',''))}</span>
<button class="case-btn bulk" onclick="event.stopPropagation();createCase(this,'sw',{idx})">Create Case for All {g['device_count']} Devices</button>
<button class="exp-btn" onclick="event.stopPropagation();exportDrillCSV('sw',{idx})">Export CSV</button>
</div>
<table class="drill-table"><thead><tr><th><input type="checkbox" onchange="toggleAllChecks(this,'sw-{idx}')" checked></th><th>Client</th><th>Endpoint ID</th><th>Device Name</th><th>Branch</th><th>App Name</th><th>Version</th><th>Install Date</th></tr></thead><tbody>"""
        for d in g["devices"]:
            sw_rows += f"""<tr><td><input type="checkbox" class="dev-check" data-group="sw-{idx}" checked></td><td>{esc(d['client_id'])}</td><td><code>{esc(d['endpoint_id'])}</code></td><td>{esc(d['device_name'])}</td><td>{esc(d['branch'])}</td><td>{esc(d['app_name'])}</td><td><code>{esc(d['version'])}</code></td><td>{d['install_date']}</td></tr>"""
        sw_rows += f"""</tbody></table></div><script>window._data=window._data||{{}};window._data['sw-{idx}']={dev_json};</script></td></tr>"""

    # Build drv rows with embedded device JSON
    drv_rows = ""
    for idx, g in enumerate(drv):
        u = g["urgency"]
        ki = ' <span class="ki">KNOWN ISSUE</span>' if g.get("known_issue") else ""
        dev_json = json.dumps(g["devices"], default=str)
        drv_rows += f"""<tr class="main-row" data-urgency="{u}" data-cat="{esc(g.get('hw_type',''))}" data-idx="drv-{idx}" onclick="toggleDrill(this)">
<td><span class="badge b-{u}">{u.upper()}</span></td>
<td class="pn">{esc(g['app_name'])}{ki}</td>
<td>{esc(g.get('hw_type',''))}</td>
<td>{esc(g.get('vendor',''))}</td>
<td><code>{esc(g.get('version',''))}</code></td>
<td>{esc(g['urgency_desc'])}</td>
<td class="ct">{g['device_count']}</td>
<td class="ct">{g['branch_count']}</td>
<td class="ct">{g['instance_count']}</td>
<td class="act"><button class="case-btn" onclick="event.stopPropagation();createCase(this,'drv',{idx})">Create Case</button></td>
</tr>
<tr class="drill-row hidden" id="drill-drv-{idx}"><td colspan="10">
<div class="drill-wrap">
<div class="drill-header">
<span class="drill-title">Affected Devices — {esc(g['app_name'])}</span>
<button class="case-btn bulk" onclick="event.stopPropagation();createCase(this,'drv',{idx})">Create Case for All {g['device_count']} Devices</button>
<button class="exp-btn" onclick="event.stopPropagation();exportDrillCSV('drv',{idx})">Export CSV</button>
</div>
<table class="drill-table"><thead><tr><th><input type="checkbox" onchange="toggleAllChecks(this,'drv-{idx}')" checked></th><th>Client</th><th>Endpoint ID</th><th>Device Name</th><th>Branch</th><th>Install Date</th></tr></thead><tbody>"""
        for d in g["devices"]:
            drv_rows += f"""<tr><td><input type="checkbox" class="dev-check" data-group="drv-{idx}" checked></td><td>{esc(d['client_id'])}</td><td><code>{esc(d['endpoint_id'])}</code></td><td>{esc(d['device_name'])}</td><td>{esc(d['branch'])}</td><td>{d['install_date']}</td></tr>"""
        drv_rows += f"""</tbody></table></div><script>window._data=window._data||{{}};window._data['drv-{idx}']={dev_json};</script></td></tr>"""

    # Unmatched
    um_rows = ""
    for u in summary.get("major_unmatched", []):
        um_rows += f"<tr><td class='pn'>{esc(u['name'])}</td><td>{esc(u['vendor'])}</td><td class='ct'>{u['count']}</td></tr>"

    # Case data JSON for all sw and drv groups
    case_meta_sw = json.dumps([{
        "product_name": g.get("product_name",""), "category": g.get("category",""),
        "vendor": g.get("vendor",""), "matched_version": str(g.get("matched_version","")),
        "eol_date": g.get("eol_date",""), "urgency": g.get("urgency",""),
        "urgency_desc": g.get("urgency_desc",""), "device_count": g.get("device_count",0),
        "branch_count": g.get("branch_count",0),
    } for g in sw], default=str)

    case_meta_drv = json.dumps([{
        "app_name": g.get("app_name",""), "hw_type": g.get("hw_type",""),
        "vendor": g.get("vendor",""), "version": g.get("version",""),
        "urgency": g.get("urgency",""), "urgency_desc": g.get("urgency_desc",""),
        "device_count": g.get("device_count",0), "branch_count": g.get("branch_count",0),
        "known_issue": g["known_issue"]["description"] if g.get("known_issue") else None,
    } for g in drv], default=str)

    # Serialize client_stats JSON
    client_stats_json = json.dumps(summary.get("client_stats", {}))

    html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>Lifecycle Report — {esc(client_label)} — {today_str}</title>
<style>
:root {{ --primary:#251759;--plum:#8A0A59;--coral:#FF525D;--coral-bg:#FFF0F1;--teal:#0A7EBA;--warning:#EA580C;--warning-bg:#FFF7ED;--gold:#FFBF53;--gold-bg:#FFFBEB;--gold-text:#92600A;--success:#00B16A;--success-bg:#F0FDF4;--charcoal:#54565B;--off-white:#F2F1EF;--beige:#E6E6C8;--light-gray:#9CA3AF;--light-gray-bg:#F3F4F6; }}
*{{margin:0;padding:0;box-sizing:border-box}}
body{{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:var(--off-white);color:var(--charcoal);line-height:1.5}}
.ctr{{max-width:1600px;margin:0 auto;padding:20px}}
header{{background:linear-gradient(135deg,var(--primary),var(--plum));color:#fff;padding:28px 0;margin-bottom:0}}
header .ctr{{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px}}
h1{{font-size:21px;font-weight:700}} h1 span{{font-weight:400;opacity:.7;font-size:14px}}
.meta{{font-size:12px;opacity:.7;text-align:right}} .meta b{{opacity:1;font-weight:600}}

.client-bar{{background:#fff;border-bottom:1px solid var(--beige);padding:12px 0}}
.client-bar-inner{{max-width:1600px;margin:0 auto;padding:0 20px;display:flex;gap:16px;align-items:center;flex-wrap:wrap}}
.client-bar label{{font-weight:700;color:var(--primary);font-size:13px}}
.client-select-wrap{{display:flex;gap:8px;align-items:center;flex:1;min-width:280px}}
.client-select-wrap input{{padding:7px 10px;border:1px solid var(--beige);border-radius:6px;font-size:12px;flex:1}}
.client-select-wrap select{{padding:7px 10px;border:1px solid var(--beige);border-radius:6px;font-size:12px;background:#fff;min-width:200px}}
.client-summary{{font-size:11px;color:var(--charcoal);flex:1;text-align:right;min-width:200px}}
@media (max-width: 1200px){{.client-bar-inner{{flex-direction:column;align-items:flex-start}}.client-summary{{text-align:left;width:100%}}}}

.tabs{{display:flex;gap:0;border-bottom:2px solid var(--beige)}}
.tab{{padding:10px 20px;font-size:13px;font-weight:600;cursor:pointer;border:none;background:none;color:var(--charcoal);border-bottom:2px solid transparent;margin-bottom:-2px;transition:.15s}}
.tab:hover{{color:var(--primary)}} .tab.active{{color:var(--primary);border-bottom-color:var(--plum)}}
.tab .pill{{display:inline-block;padding:1px 7px;border-radius:10px;font-size:10px;font-weight:700;margin-left:5px;color:#fff}}
.pill-w{{background:var(--coral)}} .pill-ok{{background:var(--success)}}
.tc{{display:none}} .tc.active{{display:block}}

.sg{{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:8px;margin:16px 0}}
.sc{{background:#fff;border-radius:8px;padding:12px;text-align:center;box-shadow:0 1px 3px rgba(0,0,0,.08);border-left:4px solid var(--beige);cursor:pointer;transition:.15s}}
.sc:hover{{transform:translateY(-2px);box-shadow:0 4px 12px rgba(0,0,0,.12)}}
.sc .n{{font-size:26px;font-weight:800}} .sc .l{{font-size:10px;text-transform:uppercase;letter-spacing:.5px;opacity:.7;margin-top:2px}}
.sc-critical{{border-left-color:var(--coral)}} .sc-critical .n{{color:var(--coral)}}
.sc-high{{border-left-color:var(--warning)}} .sc-high .n{{color:var(--warning)}}
.sc-elevated{{border-left-color:var(--gold)}} .sc-elevated .n{{color:var(--gold)}}
.sc-moderate{{border-left-color:var(--teal)}} .sc-moderate .n{{color:var(--teal)}}
.sc-low{{border-left-color:var(--success)}} .sc-low .n{{color:var(--success)}}
.sc-evergreen{{border-left-color:var(--charcoal)}} .sc-evergreen .n{{color:var(--charcoal)}}

.ctrl{{display:flex;gap:8px;margin-bottom:12px;flex-wrap:wrap;align-items:center}}
.ctrl input{{padding:7px 10px;border:1px solid var(--beige);border-radius:6px;font-size:12px;flex:1;min-width:160px}}
.ctrl select{{padding:7px 10px;border:1px solid var(--beige);border-radius:6px;font-size:12px;background:#fff}}
.ctrl button{{padding:7px 12px;background:var(--primary);color:#fff;border:none;border-radius:6px;font-size:12px;cursor:pointer;transition:.15s}}
.ctrl button:hover{{background:var(--plum)}}
.ctrl .exp{{background:var(--success)}} .ctrl .exp:hover{{background:#059669}}
.ctrl .bulk-case{{background:var(--primary)}} .ctrl .bulk-case:hover{{background:var(--plum)}}

.tw{{background:#fff;border-radius:8px;box-shadow:0 1px 3px rgba(0,0,0,.08);overflow-x:auto}}
table{{width:100%;border-collapse:collapse;font-size:12px}}
th{{background:var(--off-white);padding:8px 12px;text-align:left;font-weight:600;font-size:10px;text-transform:uppercase;letter-spacing:.5px;color:var(--charcoal);position:sticky;top:0;cursor:pointer;user-select:none;white-space:nowrap;border-bottom:1px solid var(--beige)}}
th:hover{{background:#e8e7df}}
td{{padding:7px 12px;border-bottom:1px solid var(--off-white)}}
.main-row{{cursor:pointer}} .main-row:hover{{background:var(--off-white)}}
.badge{{display:inline-block;padding:2px 6px;border-radius:4px;font-size:9px;font-weight:700;letter-spacing:.5px}}
.b-critical{{background:var(--coral-bg);color:var(--coral);border:1px solid var(--coral)}}
.b-high{{background:var(--warning-bg);color:var(--warning);border:1px solid var(--warning)}}
.b-elevated{{background:var(--gold-bg);color:var(--gold-text);border:1px solid var(--gold)}}
.b-moderate{{background:#EFF6FF;color:var(--teal);border:1px solid var(--teal)}}
.b-low{{background:var(--success-bg);color:var(--success);border:1px solid var(--success)}}
.b-evergreen{{background:#F2F1EF;color:var(--charcoal);border:1px solid var(--charcoal)}}
.b-active{{background:#F2F1EF;color:var(--charcoal);border:1px solid var(--charcoal)}}
.b-unknown{{background:var(--light-gray-bg);color:var(--light-gray);border:1px solid var(--light-gray)}}
.pn{{font-weight:600;max-width:380px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}
code{{background:var(--beige);padding:1px 4px;border-radius:3px;font-size:10px;color:var(--charcoal)}}
.ext{{font-size:9px;color:var(--charcoal)}} .ct{{text-align:center}}
.ki{{background:var(--coral-bg);color:var(--coral);border:1px solid var(--coral);padding:1px 4px;border-radius:3px;font-size:8px;font-weight:700}}
tr.hidden{{display:none}}

/* Drill-down */
.drill-row td{{padding:0;background:var(--off-white)}}
.drill-wrap{{padding:12px 16px;border:2px solid var(--beige);border-radius:6px;margin:8px 12px}}
.drill-header{{display:flex;align-items:center;gap:10px;margin-bottom:8px;flex-wrap:wrap}}
.drill-title{{font-weight:700;font-size:13px;flex:1;color:var(--primary)}}
.drill-table{{font-size:11px}} .drill-table th{{font-size:9px;padding:6px 8px}} .drill-table td{{padding:5px 8px}}
.drill-table code{{font-size:10px}}
.dev-check{{cursor:pointer;width:14px;height:14px}}

/* Action buttons */
.act{{text-align:center}}
.case-btn{{background:var(--plum);color:#fff;border:none;padding:4px 10px;border-radius:4px;font-size:10px;font-weight:600;cursor:pointer;white-space:nowrap;transition:.15s}}
.case-btn:hover{{background:var(--primary)}}
.case-btn.bulk{{background:var(--primary)}} .case-btn.bulk:hover{{background:var(--plum)}}
.exp-btn{{background:var(--success);color:#fff;border:none;padding:4px 10px;border-radius:4px;font-size:10px;font-weight:600;cursor:pointer;transition:.15s}}
.exp-btn:hover{{background:#059669}}

/* Case modal */
.modal-bg{{display:none;position:fixed;top:0;left:0;right:0;bottom:0;background:rgba(0,0,0,.5);z-index:1000;align-items:center;justify-content:center}}
.modal-bg.show{{display:flex}}
.modal{{background:#fff;border-radius:12px;max-width:700px;width:90%;max-height:80vh;overflow-y:auto;box-shadow:0 20px 60px rgba(0,0,0,.3);padding:24px}}
.modal h2{{font-size:16px;margin-bottom:12px;color:var(--primary)}} .modal pre{{background:var(--primary);color:var(--off-white);padding:16px;border-radius:8px;font-size:11px;overflow-x:auto;white-space:pre-wrap;margin:8px 0}}
.modal .actions{{display:flex;gap:8px;margin-top:12px;flex-wrap:wrap}}
.modal .actions button{{padding:8px 16px;border:none;border-radius:6px;font-size:12px;font-weight:600;cursor:pointer;transition:.15s}}
.modal .copy-btn{{background:var(--teal);color:#fff}} .modal .copy-btn:hover{{background:#0A5FA0}}
.modal .csv-btn{{background:var(--success);color:#fff}} .modal .csv-btn:hover{{background:#059669}}
.modal .close-btn{{background:var(--beige);color:var(--primary)}} .modal .close-btn:hover{{background:#d4d3c8}}

footer{{margin-top:32px;padding:16px 0;border-top:1px solid var(--beige);text-align:center;font-size:11px;color:var(--charcoal)}}
.section{{margin-top:20px}} .section h2{{font-size:15px;margin-bottom:8px;color:var(--primary)}}
.click-hint{{font-size:11px;color:var(--charcoal);margin-bottom:8px;font-style:italic;opacity:.7}}
</style></head><body>
<header><div class="ctr">
<div><h1>Lifecycle Visibility Report <span>— v4 with Client Filtering</span></h1></div>
<div class="meta"><b>{esc(client_label)}</b><br>Generated: {today_str}<br>{summary['total']:,} items &bull; {summary['device_count']:,} devices &bull; {len(summary['branches'])} branches</div>
</div></header>

<div class="client-bar">
<div class="client-bar-inner">
<label>Client</label>
<div class="client-select-wrap">
<input type="text" id="client-search" placeholder="Search clients..." oninput="filterClientList()">
<select id="client-select" onchange="onClientChange()">
<option value="">All Clients ({len(summary.get('client_stats', {}))})</option>
</select>
</div>
<div id="client-summary" class="client-summary">Showing all products</div>
</div>
</div>

<div class="ctr">
<div class="tabs">
<div class="tab active" onclick="switchTab('sw')">Software EOL <span class="pill pill-w">{uc.get('critical',0)+uc.get('high',0)} at risk</span></div>
<div class="tab" onclick="switchTab('drv')">Driver Health <span class="pill pill-w">{dc.get('critical',0)+dc.get('high',0)} at risk</span></div>
<div class="tab" onclick="switchTab('um')">Unmatched <span class="pill pill-ok">{len(summary.get('major_unmatched',[]))}</span></div>
</div>

<!-- SOFTWARE TAB -->
<div id="tab-sw" class="tc active">
<div class="sg">
<div class="sc sc-critical" onclick="filt('sw','critical')"><div class="n">{uc.get('critical',0)}</div><div class="l">Critical</div></div>
<div class="sc sc-high" onclick="filt('sw','high')"><div class="n">{uc.get('high',0)}</div><div class="l">High &lt;6mo</div></div>
<div class="sc sc-elevated" onclick="filt('sw','elevated')"><div class="n">{uc.get('elevated',0)}</div><div class="l">Elevated 6-12mo</div></div>
<div class="sc sc-moderate" onclick="filt('sw','moderate')"><div class="n">{uc.get('moderate',0)}</div><div class="l">Moderate 1-2yr</div></div>
<div class="sc sc-low" onclick="filt('sw','low')"><div class="n">{uc.get('low',0)}</div><div class="l">Low 2+yr</div></div>
<div class="sc sc-evergreen" onclick="filt('sw','evergreen,active')"><div class="n">{uc.get('evergreen',0)+uc.get('active',0)}</div><div class="l">Evergreen</div></div>
</div>
<div class="ctrl">
<input type="text" id="sw-s" placeholder="Search..." oninput="af('sw')">
<select id="sw-c" onchange="af('sw')"><option value="">All Categories</option></select>
<select id="sw-u" onchange="af('sw')"><option value="">All Urgency</option><option value="critical">Critical</option><option value="high">High</option><option value="elevated">Elevated</option><option value="moderate">Moderate</option><option value="low">Low</option><option value="evergreen">Evergreen</option></select>
<button onclick="rf('sw')">Reset</button>
<button class="exp" onclick="exportTbl('sw-tbl')">Export CSV</button>
<button class="bulk-case" onclick="bulkCase('sw')">Bulk Create Cases (Critical + High)</button>
</div>
<p class="click-hint">Click any row to see affected devices and create a case.</p>
<div class="tw"><table id="sw-tbl"><thead><tr>
<th onclick="sortT('sw-tbl',0)">Urgency</th><th onclick="sortT('sw-tbl',1)">Product</th><th onclick="sortT('sw-tbl',2)">Category</th><th onclick="sortT('sw-tbl',3)">Vendor</th><th onclick="sortT('sw-tbl',4)">Version</th><th onclick="sortT('sw-tbl',5)">EOL Date</th><th onclick="sortT('sw-tbl',6)">Status</th><th onclick="sortT('sw-tbl',7)">Devices</th><th onclick="sortT('sw-tbl',8)">Branches</th><th onclick="sortT('sw-tbl',9)">Instances</th><th>Action</th>
</tr></thead><tbody>{sw_rows}</tbody></table></div></div>

<!-- DRIVER TAB -->
<div id="tab-drv" class="tc">
<div class="sg">
<div class="sc sc-critical" onclick="filt('drv','critical')"><div class="n">{dc.get('critical',0)}</div><div class="l">Critical 4+yr</div></div>
<div class="sc sc-high" onclick="filt('drv','high')"><div class="n">{dc.get('high',0)}</div><div class="l">High 3+yr</div></div>
<div class="sc sc-elevated" onclick="filt('drv','elevated')"><div class="n">{dc.get('elevated',0)}</div><div class="l">Elevated 2-3yr</div></div>
<div class="sc sc-moderate" onclick="filt('drv','moderate')"><div class="n">{dc.get('moderate',0)}</div><div class="l">Moderate 1-2yr</div></div>
<div class="sc sc-low" onclick="filt('drv','low')"><div class="n">{dc.get('low',0)}</div><div class="l">Low &lt;1yr</div></div>
</div>
<div class="ctrl">
<input type="text" id="drv-s" placeholder="Search..." oninput="af('drv')">
<select id="drv-c" onchange="af('drv')"><option value="">All HW Types</option></select>
<select id="drv-u" onchange="af('drv')"><option value="">All Urgency</option><option value="critical">Critical</option><option value="high">High</option><option value="elevated">Elevated</option><option value="moderate">Moderate</option><option value="low">Low</option></select>
<button onclick="rf('drv')">Reset</button>
<button class="exp" onclick="exportTbl('drv-tbl')">Export CSV</button>
<button class="bulk-case" onclick="bulkCase('drv')">Bulk Create Cases (Critical + High)</button>
</div>
<p class="click-hint">Click any row to see affected devices and create a case.</p>
<div class="tw"><table id="drv-tbl"><thead><tr>
<th onclick="sortT('drv-tbl',0)">Urgency</th><th onclick="sortT('drv-tbl',1)">Driver</th><th onclick="sortT('drv-tbl',2)">HW Type</th><th onclick="sortT('drv-tbl',3)">Vendor</th><th onclick="sortT('drv-tbl',4)">Version</th><th onclick="sortT('drv-tbl',5)">Status</th><th onclick="sortT('drv-tbl',6)">Devices</th><th onclick="sortT('drv-tbl',7)">Branches</th><th onclick="sortT('drv-tbl',8)">Instances</th><th>Action</th>
</tr></thead><tbody>{drv_rows}</tbody></table></div></div>

<!-- UNMATCHED TAB -->
<div id="tab-um" class="tc"><div class="section">
<h2>Unmatched Software — Major Vendors</h2>
<p style="font-size:12px;color:var(--charcoal);margin-bottom:10px;opacity:.7">Items from major vendors not mapped to an EOL product. Review for manual tracking.</p>
<div class="tw"><table id="um-tbl"><thead><tr><th>Application</th><th>Vendor</th><th>Instances</th></tr></thead><tbody>{um_rows}</tbody></table></div>
</div></div></div>

<!-- Case Modal -->
<div class="modal-bg" id="caseModal" onclick="if(event.target===this)closeModal()">
<div class="modal">
<h2 id="caseTitle">Create Case</h2>
<p style="font-size:12px;color:var(--charcoal);margin-bottom:8px;opacity:.7" id="caseSummary"></p>
<pre id="casePayload"></pre>
<div class="actions">
<button class="copy-btn" onclick="copyCase()">Copy JSON to Clipboard</button>
<button class="csv-btn" onclick="copyCaseCSV()">Copy as CSV</button>
<button class="close-btn" onclick="closeModal()">Close</button>
</div>
</div></div>

<footer>EOL & Driver Health Engine v4 &bull; {summary['device_count']:,} devices &bull; {len(summary['branches'])} branches</footer>

<script>
const _swMeta = {case_meta_sw};
const _drvMeta = {case_meta_drv};
const _clientStats = {client_stats_json};
const _client = "{esc(client_label)}";

// Populate client dropdown from client_stats
const clientSel = document.getElementById('client-select');
Object.entries(_clientStats).sort((a,b) => a[0].localeCompare(b[0])).forEach(([id,count]) => {{
    const o = document.createElement('option');
    o.value = id;
    o.textContent = id + ' (' + count + ' devices)';
    clientSel.appendChild(o);
}});

function switchTab(id) {{
    document.querySelectorAll('.tc').forEach(t=>t.classList.remove('active'));
    document.querySelectorAll('.tab').forEach(t=>t.classList.remove('active'));
    document.getElementById('tab-'+id).classList.add('active');
    event.currentTarget.classList.add('active');
}}

// Populate dropdowns
function popDD(tblId,selId,attr) {{
    const s=new Set();
    document.querySelectorAll('#'+tblId+' .main-row').forEach(r=>{{const v=r.getAttribute(attr);if(v)s.add(v)}});
    const sel=document.getElementById(selId);
    [...s].sort().forEach(c=>{{const o=document.createElement('option');o.value=c;o.textContent=c;sel.appendChild(o)}});
}}
popDD('sw-tbl','sw-c','data-cat');
popDD('drv-tbl','drv-c','data-cat');

// Client filtering
let _currentClient = '';

function onClientChange() {{
    _currentClient = document.getElementById('client-select').value;
    applyClientFilter();
}}

function filterClientList() {{
    const search = document.getElementById('client-search').value.toLowerCase();
    const opts = document.getElementById('client-select').querySelectorAll('option');
    opts.forEach(o => {{
        if(o.value === '') return;
        const match = o.value.toLowerCase().includes(search);
        o.style.display = match ? '' : 'none';
    }});
}}

function applyClientFilter() {{
    const tblIds = ['sw-tbl', 'drv-tbl'];
    const dataPrefixes = ['sw-', 'drv-'];
    let totalProducts = 0, totalDevices = 0, totalBranches = new Set();

    tblIds.forEach((tblId, tblIdx) => {{
        const prefix = dataPrefixes[tblIdx];
        let rowDevices = new Set(), rowBranches = new Set();

        document.querySelectorAll('#'+tblId+' .main-row').forEach(row => {{
            const idx = row.getAttribute('data-idx').replace(prefix, '');
            const devices = window._data[prefix+idx] || [];

            let show = true;
            if(_currentClient) {{
                show = devices.some(d => d.client_id === _currentClient);
            }}

            row.classList.toggle('hidden', !show);
            if(!show) {{
                document.getElementById('drill-'+prefix+idx)?.classList.add('hidden');
            }} else {{
                totalProducts++;
                devices.forEach(d => {{
                    rowDevices.add(d.device_name);
                    if(d.branch) rowBranches.add(d.branch);
                }});
            }}
        }});

        totalDevices += rowDevices.size;
        rowBranches.forEach(b => totalBranches.add(b));
    }});

    // Update client-summary
    let summary = '';
    if(_currentClient) {{
        summary = 'Showing ' + totalProducts + ' products across ' + totalDevices + ' devices in ' + totalBranches.size + ' branch(es)';
    }} else {{
        const allDevices = new Set();
        Object.keys(_clientStats).forEach(cid => {{
            allDevices.add(cid);
        }});
        summary = 'Showing all products across ' + (Object.values(_clientStats).reduce((a,b)=>a+b,0)) + ' devices in ' + document.querySelectorAll('#tab-sw table tbody tr.main-row:not(.hidden)').length + ' items';
    }}
    document.getElementById('client-summary').textContent = summary;
}}

function af(p) {{
    const s=document.getElementById(p+'-s').value.toLowerCase();
    const c=document.getElementById(p+'-c').value;
    const u=document.getElementById(p+'-u').value;
    const tbl=p==='sw'?'sw-tbl':'drv-tbl';
    document.querySelectorAll('#'+tbl+' .main-row').forEach(row=>{{
        const txt=row.textContent.toLowerCase();
        const rC=row.getAttribute('data-cat')||'';
        const rU=row.getAttribute('data-urgency')||'';
        let show=true;
        if(s&&!txt.includes(s))show=false;
        if(c&&rC!==c)show=false;
        if(u){{const ul=u.split(',');if(!ul.includes(rU))show=false}}

        // Apply client filter on top
        if(_currentClient && show) {{
            const idx=row.getAttribute('data-idx');
            const devices = window._data[idx] || [];
            show = devices.some(d => d.client_id === _currentClient);
        }}

        row.classList.toggle('hidden',!show);
        const idx=row.getAttribute('data-idx');
        if(!show)document.getElementById('drill-'+idx)?.classList.add('hidden');
    }});
}}

function filt(p,u) {{
    document.getElementById(p+'-s').value='';
    document.getElementById(p+'-c').value='';
    document.getElementById(p+'-u').value='';
    const tbl=p==='sw'?'sw-tbl':'drv-tbl';
    const ul=u.split(',');
    document.querySelectorAll('#'+tbl+' .main-row').forEach(row=>{{
        const rU=row.getAttribute('data-urgency');
        let show=ul.includes(rU);

        // Apply client filter on top
        if(_currentClient && show) {{
            const idx=row.getAttribute('data-idx');
            const devices = window._data[idx] || [];
            show = devices.some(d => d.client_id === _currentClient);
        }}

        row.classList.toggle('hidden',!show);
        if(!show)document.getElementById('drill-'+row.getAttribute('data-idx'))?.classList.add('hidden');
    }});
}}

function rf(p) {{
    document.getElementById(p+'-s').value='';
    document.getElementById(p+'-c').value='';
    document.getElementById(p+'-u').value='';
    const tbl=p==='sw'?'sw-tbl':'drv-tbl';
    document.querySelectorAll('#'+tbl+' .main-row').forEach(r=>{{
        const idx = r.getAttribute('data-idx');
        const devices = window._data[idx] || [];
        let show = true;
        if(_currentClient) {{
            show = devices.some(d => d.client_id === _currentClient);
        }}
        r.classList.toggle('hidden', !show);
        document.getElementById('drill-'+idx)?.classList.toggle('hidden', !show);
    }});
}}

// Drill-down toggle
function toggleDrill(row) {{
    const idx=row.getAttribute('data-idx');
    const drill=document.getElementById('drill-'+idx);
    if(drill)drill.classList.toggle('hidden');
}}

// Select all checkboxes
function toggleAllChecks(master,group) {{
    document.querySelectorAll('.dev-check[data-group="'+group+'"]').forEach(cb=>cb.checked=master.checked);
}}

// Create Case
function createCase(btn,type,idx) {{
    const meta = type==='sw' ? _swMeta[idx] : _drvMeta[idx];
    const devices = window._data[type+'-'+idx] || [];

    // Apply client filter to device list
    let filteredDevices = devices;
    if(_currentClient) {{
        filteredDevices = devices.filter(d => d.client_id === _currentClient);
    }}

    // Get checked devices
    const checks = document.querySelectorAll('.dev-check[data-group="'+type+'-'+idx+'"]');
    const selectedDevices = [];
    checks.forEach((cb,i) => {{ if(cb.checked && filteredDevices[i]) selectedDevices.push(filteredDevices[i]) }});
    const devList = selectedDevices.length > 0 ? selectedDevices : filteredDevices;

    const caseObj = {{
        case_type: type === 'sw' ? 'EOL Software Upgrade' : 'Driver Update Required',
        client: _client,
        created: new Date().toISOString().split('T')[0],
        priority: meta.urgency === 'critical' ? 'P1 - Critical' : meta.urgency === 'high' ? 'P2 - High' : 'P3 - Normal',
        ...meta,
        affected_devices: devList.map(d => ({{
            client_id: d.client_id,
            endpoint_id: d.endpoint_id,
            device_name: d.device_name,
            branch: d.branch,
            ...(d.version ? {{version: d.version}} : {{}}),
            ...(d.install_date ? {{install_date: d.install_date}} : {{}})
        }})),
        device_count: devList.length,
        suggested_action: type === 'sw'
            ? (meta.urgency === 'critical' ? 'Immediate upgrade required — product is past end-of-life' : 'Schedule upgrade before EOL date: ' + (meta.eol_date || ''))
            : (meta.known_issue ? meta.known_issue : 'Update driver to latest vendor-supported version'),
    }};

    document.getElementById('caseTitle').textContent = caseObj.case_type;
    document.getElementById('caseSummary').textContent =
        `${{meta.product_name||meta.app_name}} — ${{devList.length}} device(s) across ${{new Set(devList.map(d=>d.branch)).size}} branch(es)`;
    document.getElementById('casePayload').textContent = JSON.stringify(caseObj, null, 2);
    document.getElementById('caseModal').classList.add('show');
}}

function bulkCase(type) {{
    const meta = type === 'sw' ? _swMeta : _drvMeta;
    const cases = [];
    meta.forEach((m,idx) => {{
        if(m.urgency === 'critical' || m.urgency === 'high') {{
            let devices = window._data[type+'-'+idx] || [];
            if(_currentClient) {{
                devices = devices.filter(d => d.client_id === _currentClient);
            }}
            if(devices.length > 0) {{
                cases.push({{
                    case_type: type === 'sw' ? 'EOL Software Upgrade' : 'Driver Update Required',
                    client: _client,
                    priority: m.urgency === 'critical' ? 'P1 - Critical' : 'P2 - High',
                    ...m,
                    affected_devices: devices.map(d => ({{ client_id: d.client_id, endpoint_id: d.endpoint_id, device_name: d.device_name, branch: d.branch }})),
                    device_count: devices.length,
                }});
            }}
        }}
    }});
    document.getElementById('caseTitle').textContent = `Bulk Cases (${{cases.length}} items)`;
    document.getElementById('caseSummary').textContent = `All critical and high urgency ${{type==='sw'?'software':'driver'}} items`;
    document.getElementById('casePayload').textContent = JSON.stringify(cases, null, 2);
    document.getElementById('caseModal').classList.add('show');
}}

function closeModal() {{ document.getElementById('caseModal').classList.remove('show'); }}
function copyCase() {{
    navigator.clipboard.writeText(document.getElementById('casePayload').textContent);
    event.currentTarget.textContent='Copied!';
    setTimeout(()=>event.currentTarget.textContent='Copy JSON to Clipboard',1500);
}}
function copyCaseCSV() {{
    const data = JSON.parse(document.getElementById('casePayload').textContent);
    const items = Array.isArray(data) ? data : [data];
    const rows = ['Case Type,Client,Priority,Product,Urgency,EOL Date,Device Count,Suggested Action'];
    items.forEach(c => {{
        rows.push([c.case_type,c.client,c.priority,c.product_name||c.app_name||'',c.urgency,c.eol_date||'',c.device_count,c.suggested_action||''].map(v=>'"'+(v||'').toString().replace(/"/g,'""')+'"').join(','));
    }});
    navigator.clipboard.writeText(rows.join('\\n'));
    event.currentTarget.textContent='Copied CSV!';
    setTimeout(()=>event.currentTarget.textContent='Copy as CSV',1500);
}}

function exportDrillCSV(type,idx) {{
    let devices = window._data[type+'-'+idx] || [];
    if(_currentClient) {{
        devices = devices.filter(d => d.client_id === _currentClient);
    }}
    const heads = type==='sw'?'Client,Endpoint ID,Device Name,Branch,App Name,Version,Install Date':'Client,Endpoint ID,Device Name,Branch,Install Date';
    const rows = [heads];
    devices.forEach(d => {{
        if(type==='sw') rows.push([d.client_id,d.endpoint_id,d.device_name,d.branch,d.app_name,d.version,d.install_date].map(v=>'"'+(v||'')+'"').join(','));
        else rows.push([d.client_id,d.endpoint_id,d.device_name,d.branch,d.install_date].map(v=>'"'+(v||'')+'"').join(','));
    }});
    const blob=new Blob([rows.join('\\n')],{{type:'text/csv'}});
    const a=document.createElement('a'); a.href=URL.createObjectURL(blob);
    a.download=type+'_devices_{date.today().strftime("%Y%m%d")}.csv'; a.click();
}}

function exportTbl(tblId) {{
    const tbl=document.getElementById(tblId);
    const heads=Array.from(tbl.querySelectorAll('thead th')).slice(0,-1).map(h=>'"'+h.textContent.trim()+'"');
    const rows=[heads.join(',')];
    tbl.querySelectorAll('.main-row:not(.hidden)').forEach(row=>{{
        const cells=Array.from(row.cells).slice(0,-1).map(c=>'"'+c.textContent.trim().replace(/"/g,'""')+'"');
        rows.push(cells.join(','));
    }});
    const blob=new Blob([rows.join('\\n')],{{type:'text/csv'}});
    const a=document.createElement('a'); a.href=URL.createObjectURL(blob);
    a.download='lifecycle_{date.today().strftime("%Y%m%d")}.csv'; a.click();
}}

function sortT(tblId,col) {{
    const tbody=document.querySelector('#'+tblId+' tbody');
    const mainRows=[];
    let current=null;
    tbody.querySelectorAll('tr').forEach(tr=>{{
        if(tr.classList.contains('main-row')){{current={{main:tr,drill:null}};mainRows.push(current)}}
        else if(tr.classList.contains('drill-row')&&current){{current.drill=tr}}
    }});
    const dir=tbody.getAttribute('data-sd')==='asc'?'desc':'asc';
    tbody.setAttribute('data-sd',dir);
    mainRows.sort((a,b)=>{{
        let av=a.main.cells[col]?.textContent.trim()||'';
        let bv=b.main.cells[col]?.textContent.trim()||'';
        if([7,8,9].includes(col)){{av=parseInt(av)||0;bv=parseInt(bv)||0;return dir==='asc'?av-bv:bv-av}}
        return dir==='asc'?av.localeCompare(bv):bv.localeCompare(av);
    }});
    mainRows.forEach(r=>{{tbody.appendChild(r.main);if(r.drill)tbody.appendChild(r.drill)}});
}}
</script></body></html>"""

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)
    print(f"\n✓ Dashboard saved to: {output_path}")


def main():
    parser = argparse.ArgumentParser(description="EOL & Driver Health Engine v4")
    parser.add_argument("inventory", help="Path to inventory CSV")
    parser.add_argument("--output", "-o", default="lifecycle_report.html")
    parser.add_argument("--no-api", action="store_true")
    args = parser.parse_args()
    engine = EOLEngine(use_api=not args.no_api)
    sw, drv, summary = engine.analyze(args.inventory)
    generate_dashboard(sw, drv, summary, args.output)

if __name__ == "__main__":
    main()
