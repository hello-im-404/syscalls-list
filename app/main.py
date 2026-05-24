from flask import Flask, render_template, request, abort, jsonify
import requests
import json
import os
import re

app = Flask(__name__)

CACHE_DIR = "cache"
os.makedirs(CACHE_DIR, exist_ok=True)

URLS = {
    "linux_x64": "https://raw.githubusercontent.com/torvalds/linux/master/arch/x86/entry/syscalls/syscall_64.tbl",
    "linux_x86": "https://raw.githubusercontent.com/torvalds/linux/master/arch/x86/entry/syscalls/syscall_32.tbl",
    "linux_arm": "https://raw.githubusercontent.com/torvalds/linux/master/arch/arm/tools/syscall.tbl",
    "linux_arm64": "https://raw.githubusercontent.com/torvalds/linux/master/include/uapi/asm-generic/unistd.h",
    "win_x64": "https://raw.githubusercontent.com/j00ru/windows-syscalls/master/x64/json/nt-per-syscall.json",
    "win_x86": "https://raw.githubusercontent.com/j00ru/windows-syscalls/master/x86/json/nt-per-syscall.json",
    "win_arm64": "https://raw.githubusercontent.com/j00ru/windows-syscalls/master/arm64/json/nt-per-syscall.json",
    "freebsd": "https://raw.githubusercontent.com/freebsd/freebsd-src/master/sys/kern/syscalls.master",
    "macos": "cache/macos_data.json"
}

def get_cached(name, url):
    path = os.path.join(CACHE_DIR, f"{name}.txt")
    if os.path.exists(path):
        with open(path, 'r') as f: return f.read()
    try:
        r = requests.get(url, timeout=10)
        if r.status_code == 200:
            with open(path, 'w') as f: f.write(r.text)
            return r.text
    except: pass
    return ""

def parse_linux_tbl(content):
    syscalls = []
    for line in content.splitlines():
        if not line.strip() or line.startswith("#"): continue
        p = re.split(r'\s+', line.strip())
        if len(p) >= 3:
            try: syscalls.append({"name": p[2], "id": int(p[0]), "hex_id": f"0x{int(p[0]):04X}"})
            except: continue
    return sorted(syscalls, key=lambda x: x['id'])

def parse_linux_generic(content):
    syscalls = []
    matches = re.findall(r'#define\s+__NR_([a-z0-9_]+)\s+(\d+)', content)
    for name, num_str in matches:
        num = int(num_str)
        syscalls.append({"name": name, "id": num, "hex_id": f"0x{num:04X}"})
    return sorted(syscalls, key=lambda x: x['id'])

def parse_freebsd(content):
    content = re.sub(r'\{([^}]*)\}', lambda m: "{" + m.group(1).replace('\n', ' ') + "}", content)
    syscalls = []
    for line in content.splitlines():
        line = line.strip()
        if not line or any(line.startswith(x) for x in [";", "#", "/*"]): continue
        match = re.match(r'^(\d+)\s+[A-Z0-9_]+\s+[A-Z_|]+)\s+\{(.*)\}', line)
        if match:
            num = int(match.group(1))
            proto = re.sub(r'\s+', ' ', match.group(4).strip())
            name_match = re.search(r'([a-zA-Z0-9_]+)\(', proto)
            name = name_match.group(1) if name_match else "unknown"
            if name.startswith('sys_'): name = name[4:]
            syscalls.append({"name": name, "id": num, "hex_id": f"0x{num:04X}"})
    return sorted(syscalls, key=lambda x: x['id'])

@app.route("/")
def index(): return render_template("home.html")

@app.route("/linux")
def linux_index():
    return render_template("arch_select.html", os_name="Linux", arches=["x64", "x86", "ARM", "ARM64"])

@app.route("/linux/<arch>")
def linux_syscalls(arch):
    arch = arch.lower()
    if arch == "arm64":
        content = get_cached("linux_arm64", URLS["linux_arm64"])
        syscalls = parse_linux_generic(content)
    else:
        content = get_cached(f"linux_{arch}", URLS[f"linux_{arch}"])
        syscalls = parse_linux_tbl(content)
    return render_template("syscalls.html", os_name=f"Linux {arch}", build="Latest", syscalls=syscalls)

@app.route("/windows")
def windows_index():
    return render_template("arch_select.html", os_name="Windows", arches=["x64", "x86", "ARM64"])

@app.route("/windows/<arch>")
def windows_builds(arch):
    arch = arch.lower()
    url = URLS[f"win_{arch}"]
    r = requests.get(url)
    data = r.json()
    os_map = {}
    for sc, info in data.items():
        for os_n, builds in info.items():
            if any(x in os_n for x in ["XP", "Vista", "Server 2003"]): continue
            if os_n not in os_map: os_map[os_n] = set()
            os_map[os_n].update(builds.keys())
    
    custom_order = ["Windows 7", "Windows 8", "Windows 10", "Windows 11 and Server"]
    sorted_os = []
    for name in custom_order:
        if name in os_map:
            sorted_os.append((name, sorted(list(os_map[name]))))
            
    return render_template("windows.html", arch=arch, all_versions=sorted_os)

@app.route("/view/windows/<arch>/<os_name>/<build>")
def view_windows_syscalls(arch, os_name, build):
    url = URLS[f"win_{arch.lower()}"]
    data = requests.get(url).json()
    syscall_list = []
    for sc, info in data.items():
        if os_name in info and build in info[os_name]:
            v = info[os_name][build]
            if v is not None: syscall_list.append({"name": sc, "id": v, "hex_id": f"0x{v:04X}" if isinstance(v, int) else v})
    return render_template("syscalls.html", os_name=f"Windows {arch} ({os_name})", build=build, syscalls=sorted(syscall_list, key=lambda x: x['id'] if isinstance(x['id'], int) else 999999))

@app.route("/freebsd")
def freebsd_index():
    content = get_cached("freebsd", URLS["freebsd"])
    syscalls = parse_freebsd(content)
    return render_template("syscalls.html", os_name="FreeBSD", build="Master", syscalls=syscalls)

@app.route("/macos")
def macos_index():
    with open(URLS["macos"], 'r') as f: syscalls = json.load(f)
    return render_template("syscalls.html", os_name="macOS (XNU)", build="Universal", syscalls=syscalls)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True, threaded=True)
