"""Builds the files of a release from the last commit.

    python scripts/make-release.py <version> <out folder> [--linux <edr-server>]

Writes the installer for sensors, the server for Windows and, if a program built
on Linux is given, the server for Linux, with the licences of everything inside
and the SHA-256 sums. Needs Rust and Windows. Nothing is published.
"""

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import tarfile
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOME = Path.home()
CARGO = Path(os.environ.get("CARGO_HOME", HOME / ".cargo"))
LICENCE = re.compile(r"^(licen[sc]e|copying|notice|copyright|unlicense)", re.I)


def run(*words, cwd=ROOT, env=None):
    return subprocess.run(words, cwd=cwd, env=env, check=True, stdout=subprocess.PIPE).stdout


def build(folder, *extra, **more):
    # Programs name the source files they were made from. Those are nobody's business.
    flags = ["-Ctarget-feature=+crt-static"]
    for path, name in ((HOME, "home"), (CARGO, "cargo"), (ROOT, "pidboss")):
        flags.append(f"--remap-path-prefix={path}={name}")
    env = os.environ | {"CARGO_ENCODED_RUSTFLAGS": "\x1f".join(flags)} | more
    # The libraries written in C do so, too.
    env["CFLAGS"] = f"/d1trimfile:{HOME}\\"
    env.setdefault("CARGO_TARGET_DIR", str(ROOT / "target"))
    run("cargo", "build", "--release", "--locked", *extra, cwd=ROOT / folder, env=env)
    return Path(env["CARGO_TARGET_DIR"]) / "release"


def committed(*paths):
    """The committed files below `paths`, as {name: content}."""
    with tarfile.open(fileobj=io.BytesIO(run("git", "archive", "HEAD", *paths))) as tar:
        return {m.name: tar.extractfile(m).read() for m in tar if m.isfile()}


def licences(*folders):
    """The licence texts of all Rust packages that these programs contain."""
    texts, packages = {}, {}
    for folder in folders:
        found = json.loads(run("cargo", "metadata", "--locked", "--format-version", "1", cwd=ROOT / folder))
        # Without the ones that only tests and builds use.
        tree = run("cargo", "tree", "--locked", "--target", "all", "-e", "normal", "--prefix", "none", "-f", "{p}", cwd=ROOT / folder)
        used = {tuple(line.split()[:2]) for line in tree.decode().splitlines() if line}
        for p in found["packages"]:
            if p["source"] and (p["name"], "v" + p["version"]) in used:
                packages[p["name"], p["version"]] = p
    missing = []
    for (name, version), p in sorted(packages.items()):
        base = Path(p["manifest_path"]).parent
        files = [f for f in base.rglob("*") if f.is_file() and LICENCE.match(f.name) and f.suffix not in {".rs", ".py", ".go", ".c", ".h"}]
        if not files:
            missing.append(f"{name} {version}: {p['license']}, {p['repository']}")
        for f in sorted(files):
            text = f.read_text("utf-8", "replace").strip().replace("\r\n", "\n")
            texts.setdefault(text, set()).add(f"{name} {version} ({p['license']})")
    out = ["PIDboss contains the following software. SQLite, which is also in the server, is in the public domain.\n"]
    out += ["These name their licence, but come without its text:\n"] + [f"  {m}" for m in missing] if missing else []
    for text, names in sorted(texts.items(), key=lambda t: sorted(t[1])):
        out.append("\n" + "=" * 78 + "\n" + "\n".join(sorted(names)) + "\n" + "-" * 78 + "\n" + text)
    return "\n".join(out).encode()


def tgz(files, when, programs=(), top=""):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name, content in sorted(files.items()):
            info = tarfile.TarInfo(top + name)
            info.size, info.mode = len(content), 0o755 if name in programs else 0o644
            info.mtime = when
            tar.addfile(info, io.BytesIO(content))
    return gzip.compress(raw.getvalue(), 9, mtime=0)


def check_private(name, content):
    """Nothing about the PC that built it may be in there."""
    low = content.lower()
    for word in {HOME.name, os.environ.get("COMPUTERNAME", ""), ROOT.parent.name}:
        for coded in (word.lower().encode(), word.lower().encode("utf-16-le")):
            if len(word) > 3 and coded in low:
                at = low.index(coded)
                raise SystemExit(f"{name} holds {word!r}: {content[max(0, at - 60):at + 60]!r}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("version")
    parser.add_argument("out", type=Path)
    parser.add_argument("--linux", type=Path)
    options = parser.parse_args()
    if run("git", "status", "--porcelain"):
        raise SystemExit("commit first: a release is made from the last commit")
    if f"version {options.version}\n" not in (ROOT / "setup/src/main.rs").read_text("utf-8"):
        raise SystemExit("setup/src/main.rs names another version")
    options.out.mkdir(parents=True, exist_ok=True)

    sensor = (build(".", "--bin", "edr") / "edr.exe").read_bytes()
    server = (build("server") / "edr-server.exe").read_bytes()
    common = committed("LICENSE", "INSTALL.md") | {"THIRD-PARTY.txt": licences(".", "server", "setup")}
    rules = committed("rules")
    payload = options.out / "payload.tar.gz"
    # Files dated 1970 would look odd, and those of today would never be the same twice.
    when = int(run("git", "log", "-1", "--format=%ct"))
    packed = tgz(rules | common | {"edr.exe": sensor}, when)
    payload.write_bytes(packed)
    setup = (build("setup", PIDBOSS_PAYLOAD=str(payload.resolve())) / "pidboss-setup.exe").read_bytes()
    payload.unlink()
    if packed not in setup:
        raise SystemExit("the installer does not hold what was packed")
    # Packed bytes are random and could spell anything, so each file is looked at by itself.
    inside = common | {"edr.exe": sensor, "edr-server.exe": server, "setup": setup.replace(packed, b"")}

    # The server reads both folders, and lets the portal decide.
    collection = committed("rules", "rules-trial")
    parts = {f"PIDboss-Setup-{options.version}.exe": setup}
    top = f"pidboss-server-{options.version}"
    archive = io.BytesIO()
    windows = common | collection | {"edr-server.exe": server}
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name, content in sorted(windows.items()):
            z.writestr(zipfile.ZipInfo(f"{top}/{name}", time.gmtime(when)[:6]), content, zipfile.ZIP_DEFLATED)
    parts[f"{top}-windows-x64.zip"] = archive.getvalue()
    if options.linux:
        linux = common | collection | {
            "edr-server": options.linux.read_bytes(),
            "edr-server.service": committed("server/edr-server.service")["server/edr-server.service"],
        }
        inside |= linux
        parts[f"{top}-linux-x64.tar.gz"] = tgz(linux, when, {"edr-server"}, top + "/")

    # Rules are public text, and one of them names a pipe like a PC of ours.
    for name in inside.keys() - collection.keys():
        check_private(name, inside[name])
    sums = ""
    for name, content in parts.items():
        (options.out / name).write_bytes(content)
        sums += f"{hashlib.sha256(content).hexdigest()}  {name}\n"
        print(f"{len(content) / 1e6:6.1f} MB  {name}")
    (options.out / "SHA256SUMS.txt").write_bytes(sums.encode())


main()
