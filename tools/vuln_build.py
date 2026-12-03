#!/usr/bin/env python3
"""
Installed-software vulnerability data for Kovert Shield (intel/build/vulns.json).

For a curated catalog of Windows apps that attackers actually target (browsers, archivers, PDF readers, remote-access,
media players, dev tools, game launchers ...) this collects every CVE with a high or critical CVSS score, or on CISA's
KEV list, together with the exact vulnerable version ranges:
  * NVD CPE configurations (versionStart/End Including/Excluding) - NVD data is public domain, via the
    fkie-cad/nvd-json-data-feeds mirror on GitHub;
  * CNA "affected" data from CVE JSON 5 (lessThan / lessThanOrEqual) for CVEs NVD hasn't analysed yet;
  * CISA KEV (CC0) for "exploited in the wild" and ransomware use; FIRST EPSS (exploit probability) when reachable.
The app matches the catalog against installed programs (Uninstall registry DisplayName + DisplayVersion) and reports
the CVEs that apply to the installed version, with the version that fixes them.
"""
import datetime as dt
import gzip
import io
import json
import lzma
import os
import re
import sys
import urllib.request

FEED = "https://github.com/fkie-cad/nvd-json-data-feeds/releases/latest/download/CVE-{year}.json.xz"
KEV = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
EPSS = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
FIRST_YEAR = 2019
MIN_CVSS = 7.0

# key, display name, DisplayName regex (case-insensitive, matched against the Uninstall entry), NVD CPE vendor:product
# keys, CNA (vendor, product) keys, winget id, download page
CATALOG = [
    ("chrome", "Google Chrome", r"^Google Chrome$", ["google:chrome"], [("google", "chrome")], "Google.Chrome", "https://www.google.com/chrome/"),
    ("edge", "Microsoft Edge", r"^Microsoft Edge$", ["microsoft:edge_chromium"], [("microsoft", "microsoft edge (chromium-based)")], "Microsoft.Edge", "https://www.microsoft.com/edge"),
    ("firefox", "Mozilla Firefox", r"^Mozilla Firefox(?! ESR)\b", ["mozilla:firefox"], [("mozilla", "firefox")], "Mozilla.Firefox", "https://www.mozilla.org/firefox/"),
    ("firefox-esr", "Mozilla Firefox ESR", r"^Mozilla Firefox ESR\b", ["mozilla:firefox_esr"], [("mozilla", "firefox esr")], "Mozilla.Firefox.ESR", "https://www.mozilla.org/firefox/enterprise/"),
    ("thunderbird", "Mozilla Thunderbird", r"^Mozilla Thunderbird\b", ["mozilla:thunderbird"], [("mozilla", "thunderbird")], "Mozilla.Thunderbird", "https://www.thunderbird.net/"),
    ("brave", "Brave", r"^Brave$", ["brave:brave", "brave:brave_browser"], [], "Brave.Brave", "https://brave.com/download/"),
    ("7zip", "7-Zip", r"^7-Zip\b", ["7-zip:7-zip"], [("7-zip", "7-zip")], "7zip.7zip", "https://www.7-zip.org/download.html"),
    ("winrar", "WinRAR", r"^WinRAR\b", ["rarlab:winrar"], [("rarlab", "winrar")], "RARLab.WinRAR", "https://www.win-rar.com/download.html"),
    ("winzip", "WinZip", r"^WinZip\b", ["winzip:winzip", "corel:winzip"], [], "Corel.WinZip", "https://www.winzip.com/"),
    ("acrobat", "Adobe Acrobat / Reader", r"^Adobe Acrobat\b", ["adobe:acrobat", "adobe:acrobat_dc", "adobe:acrobat_reader", "adobe:acrobat_reader_dc"], [], "Adobe.Acrobat.Reader.64-bit", "https://get.adobe.com/reader/"),
    ("foxit", "Foxit PDF Reader/Editor", r"^Foxit (PDF )?(Reader|Editor|PhantomPDF)\b", ["foxit:pdf_reader", "foxit:reader", "foxit:pdf_editor", "foxit:phantompdf"], [], "Foxit.FoxitReader", "https://www.foxit.com/downloads/"),
    ("sumatrapdf", "SumatraPDF", r"^SumatraPDF\b", ["sumatrapdfreader:sumatrapdf"], [], "SumatraPDF.SumatraPDF", "https://www.sumatrapdfreader.org/download-free-pdf-viewer"),
    ("vlc", "VLC media player", r"^VLC media player\b", ["videolan:vlc_media_player"], [("videolan", "vlc media player"), ("videolan", "vlc")], "VideoLAN.VLC", "https://www.videolan.org/vlc/"),
    ("irfanview", "IrfanView", r"^IrfanView\b", ["irfanview:irfanview"], [], "IrfanSkiljan.IrfanView", "https://www.irfanview.com/"),
    ("gimp", "GIMP", r"^GIMP\b", ["gimp:gimp"], [], "GIMP.GIMP", "https://www.gimp.org/downloads/"),
    ("libreoffice", "LibreOffice", r"^LibreOffice\b", ["libreoffice:libreoffice"], [("the document foundation", "libreoffice")], "TheDocumentFoundation.LibreOffice", "https://www.libreoffice.org/download/"),
    ("openoffice", "Apache OpenOffice", r"^(Apache )?OpenOffice\b", ["apache:openoffice"], [("apache software foundation", "apache openoffice")], "Apache.OpenOffice", "https://www.openoffice.org/download/"),
    ("notepadpp", "Notepad++", r"^Notepad\+\+", ["notepad-plus-plus:notepad\\+\\+"], [("notepad-plus-plus", "notepad-plus-plus")], "Notepad++.Notepad++", "https://notepad-plus-plus.org/downloads/"),
    ("vscode", "Visual Studio Code", r"^Microsoft Visual Studio Code\b", ["microsoft:visual_studio_code"], [], "Microsoft.VisualStudioCode", "https://code.visualstudio.com/"),
    ("git", "Git for Windows", r"^Git( version [\d.]+)?$", ["git-scm:git", "git_for_windows_project:git_for_windows"], [("git", "git")], "Git.Git", "https://git-scm.com/download/win"),
    ("nodejs", "Node.js", r"^Node\.js$", ["nodejs:node.js"], [], "OpenJS.NodeJS", "https://nodejs.org/"),
    ("putty", "PuTTY", r"^PuTTY release\b", ["putty:putty", "simon_tatham:putty"], [], "PuTTY.PuTTY", "https://www.chiark.greenend.org.uk/~sgtatham/putty/latest.html"),
    ("winscp", "WinSCP", r"^WinSCP\b", ["winscp:winscp"], [], "WinSCP.WinSCP", "https://winscp.net/eng/download.php"),
    ("filezilla", "FileZilla", r"^FileZilla( Client)?\b", ["filezilla-project:filezilla_client"], [], "TimKosse.FileZilla.Client", "https://filezilla-project.org/download.php"),
    ("wireshark", "Wireshark", r"^Wireshark\b", ["wireshark:wireshark"], [("wireshark foundation", "wireshark")], "WiresharkFoundation.Wireshark", "https://www.wireshark.org/download.html"),
    ("keepass", "KeePass", r"^KeePass Password Safe\b", ["keepass:keepass"], [], "DominikReichl.KeePass", "https://keepass.info/download.html"),
    ("zoom", "Zoom Workplace", r"^Zoom( Workplace)?\b", ["zoom:zoom", "zoom:meetings", "zoom:workplace_desktop"], [], "Zoom.Zoom", "https://zoom.us/download"),
    ("teams", "Microsoft Teams (classic)", r"^Microsoft Teams( classic)?$", ["microsoft:teams"], [], "Microsoft.Teams", "https://www.microsoft.com/microsoft-teams/download-app"),
    ("webex", "Cisco Webex Meetings", r"^Cisco Webex Meetings\b", ["cisco:webex_meetings"], [], "Cisco.WebexMeetings", "https://www.webex.com/downloads.html"),
    ("teamviewer", "TeamViewer", r"^TeamViewer\b", ["teamviewer:teamviewer"], [("teamviewer", "teamviewer")], "TeamViewer.TeamViewer", "https://www.teamviewer.com/download/"),
    ("anydesk", "AnyDesk", r"^AnyDesk\b", ["anydesk:anydesk"], [], "AnyDeskSoftwareGmbH.AnyDesk", "https://anydesk.com/download"),
    ("tightvnc", "TightVNC", r"^TightVNC\b", ["tightvnc:tightvnc"], [], "GlavSoft.TightVNC", "https://www.tightvnc.com/download.php"),
    ("ultravnc", "UltraVNC", r"^UltraVNC\b", ["uvnc:ultravnc"], [], "uvncbvba.UltraVnc", "https://uvnc.com/downloads/ultravnc.html"),
    ("realvnc", "RealVNC Server", r"^(RealVNC|VNC) Server\b", ["realvnc:vnc_server"], [], "RealVNC.VNCServer", "https://www.realvnc.com/download/"),
    ("openvpn", "OpenVPN", r"^OpenVPN( \d|$)", ["openvpn:openvpn"], [], "OpenVPNTechnologies.OpenVPN", "https://openvpn.net/community-downloads/"),
    ("openvpn-connect", "OpenVPN Connect", r"^OpenVPN Connect\b", ["openvpn:openvpn_connect"], [], "OpenVPNTechnologies.OpenVPNConnect", "https://openvpn.net/client/"),
    ("virtualbox", "Oracle VirtualBox", r"^Oracle (VM )?VirtualBox\b", ["oracle:vm_virtualbox"], [], "Oracle.VirtualBox", "https://www.virtualbox.org/wiki/Downloads"),
    ("vmware", "VMware Workstation", r"^VMware Workstation\b", ["vmware:workstation", "vmware:workstation_pro"], [], "VMware.WorkstationPro", "https://www.vmware.com/products/desktop-hypervisor/workstation-and-fusion"),
    ("docker", "Docker Desktop", r"^Docker Desktop\b", ["docker:desktop"], [("docker", "docker desktop")], "Docker.DockerDesktop", "https://www.docker.com/products/docker-desktop/"),
    ("powershell", "PowerShell 7", r"^PowerShell 7\b", ["microsoft:powershell"], [], "Microsoft.PowerShell", "https://aka.ms/powershell-release?tag=stable"),
    ("obs", "OBS Studio", r"^OBS Studio\b", ["obsproject:obs_studio"], [], "OBSProject.OBSStudio", "https://obsproject.com/download"),
    ("qbittorrent", "qBittorrent", r"^qBittorrent\b", ["qbittorrent:qbittorrent"], [], "qBittorrent.qBittorrent", "https://www.qbittorrent.org/download"),
    ("discord", "Discord", r"^Discord$", ["discord:discord"], [], "Discord.Discord", "https://discord.com/download"),
    ("signal", "Signal", r"^Signal\b", ["signal:signal-desktop"], [], "OpenWhisperSystems.Signal", "https://signal.org/download/"),
    ("telegram", "Telegram Desktop", r"^Telegram Desktop\b", ["telegram:telegram_desktop"], [], "Telegram.TelegramDesktop", "https://desktop.telegram.org/"),
    ("bitwarden", "Bitwarden", r"^Bitwarden\b", ["bitwarden:bitwarden"], [], "Bitwarden.Bitwarden", "https://bitwarden.com/download/"),
    ("obsidian", "Obsidian", r"^Obsidian\b", ["obsidian:obsidian"], [], "Obsidian.Obsidian", "https://obsidian.md/download"),
    ("mremoteng", "mRemoteNG", r"^mRemoteNG\b", ["mremoteng:mremoteng"], [], "mRemoteNG.mRemoteNG", "https://mremoteng.org/download"),
    ("postman", "Postman", r"^Postman\b", ["postman:postman"], [], "Postman.Postman", "https://www.postman.com/downloads/"),
    ("tortoisegit", "TortoiseGit", r"^TortoiseGit\b", ["tortoisegit:tortoisegit"], [], "TortoiseGit.TortoiseGit", "https://tortoisegit.org/download/"),
    ("msi-afterburner", "MSI Afterburner", r"^MSI Afterburner\b", ["msi:afterburner"], [], "Guru3D.Afterburner", "https://www.msi.com/Landing/afterburner/graphics-cards"),
    ("cpuz", "CPU-Z", r"^CPUID CPU-Z\b", ["cpuid:cpu-z"], [], "CPUID.CPU-Z", "https://www.cpuid.com/softwares/cpu-z.html"),
    ("razer-synapse", "Razer Synapse", r"^Razer Synapse\b", ["razer:synapse"], [], "", "https://www.razer.com/synapse-4"),
    ("epic", "Epic Games Launcher", r"^Epic Games Launcher\b", ["epicgames:launcher"], [], "EpicGames.EpicGamesLauncher", "https://store.epicgames.com/download"),
    ("protonvpn", "Proton VPN", r"^Proton ?VPN\b", ["proton:protonvpn"], [], "Proton.ProtonVPN", "https://protonvpn.com/download"),
    ("expressvpn", "ExpressVPN", r"^ExpressVPN\b", ["expressvpn:expressvpn"], [], "ExpressVPN.ExpressVPN", "https://www.expressvpn.com/vpn-download"),
    ("blender", "Blender", r"^Blender\b", ["blender:blender"], [], "BlenderFoundation.Blender", "https://www.blender.org/download/"),
    ("unity", "Unity Editor", r"^Unity( \d{4}\.)", ["unity:editor"], [], "", "https://unity.com/releases/editor/archive"),
]

BAD_TARGET = {"android", "iphone_os", "ipados", "macos", "mac_os_x", "linux", "ios", "chrome_os", "android_tv"}


def _get(url, timeout=600):
    req = urllib.request.Request(url, headers={"User-Agent": "KovertIntel"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def cvss_of(item):
    m = item.get("metrics") or {}
    best = None
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        for x in m.get(key, []):
            s = x.get("cvssData", {}).get("baseScore")
            if s is not None and (best is None or (x.get("type") == "Primary" and s > best)):
                best = s if best is None else max(best, s)
    return best


def summary(item):
    for d in item.get("descriptions", []):
        if d.get("lang") == "en":
            return re.sub(r"\s+", " ", d.get("value", "")).strip()[:300]
    return ""


def ranges_from_cpe(item, keys):
    out = []
    for conf in item.get("configurations") or []:
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable"):
                    continue
                p = m["criteria"].split(":")
                if len(p) < 13 or f"{p[3]}:{p[4]}" not in keys:
                    continue
                if p[10] in BAD_TARGET:
                    continue
                ver = p[5]
                r = {k: m[k] for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding") if m.get(k)}
                if r:
                    out.append({"si": r.get("versionStartIncluding"), "se": r.get("versionStartExcluding"),
                                "ei": r.get("versionEndIncluding"), "ee": r.get("versionEndExcluding")})
                elif ver not in ("*", "-", "") and re.match(r"^\d+(\.\d+)*$", ver):
                    out.append({"eq": ver})
    return out


def ranges_from_cna(item, keys):
    out = []
    for a in item.get("affected") or []:
        for ad in a.get("affectedData", []):
            if (ad.get("vendor", "").lower(), ad.get("product", "").lower()) not in keys:
                continue
            platforms = [p.lower() for p in ad.get("platforms", []) or []]
            if platforms and not any("windows" in p for p in platforms):
                continue
            for v in ad.get("versions", []):
                if v.get("status") != "affected":
                    continue
                lt, lte, start = v.get("lessThan"), v.get("lessThanOrEqual"), v.get("version")
                if lt and re.match(r"^\d+(\.\d+)*$", lt):
                    out.append({"si": start if start and re.match(r"^\d+(\.\d+)*$", start) and start != "0" else None, "ee": lt})
                elif lte and re.match(r"^\d+(\.\d+)*$", lte):
                    out.append({"si": start if start and re.match(r"^\d+(\.\d+)*$", start) and start != "0" else None, "ei": lte})
    return out


def clean(r):
    return {k: v for k, v in r.items() if v}


def build(out_path, local_dir=None):
    kev = {}
    try:
        for v in json.loads(_get(KEV, 120)).get("vulnerabilities", []):
            kev[v["cveID"]] = (v.get("knownRansomwareCampaignUse", "").lower() == "known", v.get("dateAdded", ""))
    except Exception as e:
        print("vulns: KEV unavailable:", e)
    epss = {}
    try:
        for line in gzip.decompress(_get(EPSS, 300)).decode().splitlines():
            parts = line.split(",")
            if len(parts) >= 2 and parts[0].startswith("CVE-"):
                epss[parts[0]] = round(float(parts[1]), 4)
        print(f"vulns: EPSS scores for {len(epss):,} CVEs")
    except Exception as e:
        print("vulns: EPSS unavailable:", e)

    cpe_keys = {k: entry[0] for entry in CATALOG for k in entry[3]}
    cna_keys = {k: entry[0] for entry in CATALOG for k in entry[4]}
    found = {entry[0]: {} for entry in CATALOG}
    years = range(FIRST_YEAR, dt.date.today().year + 1)
    for year in years:
        try:
            raw = open(os.path.join(local_dir, f"CVE-{year}.json.xz"), "rb").read() if local_dir and os.path.exists(os.path.join(local_dir, f"CVE-{year}.json.xz")) \
                else _get(FEED.format(year=year))
            items = json.load(lzma.open(io.BytesIO(raw)))["cve_items"]
        except Exception as e:
            print(f"vulns: {year} unavailable: {e}")
            continue
        for it in items:
            cid = it.get("id", "")
            if it.get("vulnStatus") == "Rejected":
                continue
            score = cvss_of(it)
            if cid not in kev and (score is None or score < MIN_CVSS):
                continue
            per_product = {}
            # group ranges by catalog product
            for k, prod in cpe_keys.items():
                rs = ranges_from_cpe(it, {k})
                if rs:
                    per_product.setdefault(prod, []).extend(rs)
            for k, prod in cna_keys.items():
                if prod in per_product:
                    continue  # NVD's analysed CPE ranges win
                rs = ranges_from_cna(it, {k})
                if rs:
                    per_product.setdefault(prod, []).extend(rs)
            for prod, rs in per_product.items():
                rw, added = kev.get(cid, (False, ""))
                uniq = [dict(t) for t in {tuple(sorted(clean(r).items())) for r in rs}]
                found[prod][cid] = {"id": cid, "cvss": score, "kev": cid in kev, "rw": rw, "epss": epss.get(cid),
                                    "pub": (it.get("published") or "")[:10], "sum": summary(it), "r": uniq}
        print(f"vulns: {year} done")
    products = []
    for key, name, rx, _cpe, _cna, winget, url in CATALOG:
        cves = sorted(found[key].values(), key=lambda c: c["id"])
        products.append({"key": key, "name": name, "match": rx, "winget": winget, "url": url, "cves": cves})
    total = sum(len(p["cves"]) for p in products)
    json.dump({"source": "NVD (public domain, via fkie-cad/nvd-json-data-feeds) + CVE JSON 5 CNA data; CISA KEV (CC0); FIRST EPSS",
               "built": dt.date.today().isoformat(), "minCvss": MIN_CVSS, "products": products},
              open(out_path, "w"), separators=(",", ":"))
    print(f"vulns: {total:,} CVEs across {sum(1 for p in products if p['cves'])} of {len(products)} catalog apps "
          f"({sum(1 for p in products for c in p['cves'] if c['kev'])} on CISA KEV)")
    return total


if __name__ == "__main__":
    build(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", "intel", "build", "vulns.json"),
          sys.argv[2] if len(sys.argv) > 2 else None)
