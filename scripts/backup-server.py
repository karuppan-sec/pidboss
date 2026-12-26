"""Keeps encrypted copies of the server's data on a Windows PC.

  python backup-server.py setup <ssh host> [server's data folder]
  python backup-server.py run
  python backup-server.py check [file]
  python backup-server.py restore <file>

Everything lives in the folder this script is in. The server encrypts the copy
before sending it, so alerts, which quote attack commands, never reach this
PC's disk in readable form. Each copy is opened and checked in memory. Only
then does it count, and only then are the oldest ones removed.

A copy holds the database, certificate and key of the server. Opening it takes
key.pem from this folder and the Windows account that ran setup.

restore puts a copy into a new folder on the server and changes nothing else.
"""
import ctypes
import datetime
import io
import json
import os
import re
import secrets
import sqlite3
import subprocess
import sys
import tarfile
from ctypes import wintypes
from pathlib import Path

HERE = Path(__file__).resolve().parent
KEEP = 14
NAME = re.compile(r"server-\d{8}-\d{6}\.cms")
FILES = {"edr.db", "certificate.pem", "key.pem"}
OPENSSL = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / r"Git\mingw64\bin\openssl.exe"
SSH = Path(os.environ.get("SystemRoot", r"C:\Windows")) / r"System32\OpenSSH\ssh.exe"

# Runs on the server. Nothing readable is written there either.
COLLECT = """
import io, os, sqlite3, subprocess, sys, tarfile
folder = os.path.expanduser(FOLDER)
source = sqlite3.connect("file:" + os.path.join(folder, "edr.db") + "?mode=ro", uri=True)
copy = sqlite3.connect(":memory:")
source.backup(copy)
packed = io.BytesIO()
with tarfile.open(fileobj=packed, mode="w:gz") as tar:
    def add(name, data):
        entry = tarfile.TarInfo(name)
        entry.size, entry.mode = len(data), 0o600
        tar.addfile(entry, io.BytesIO(data))
    add("edr.db", copy.serialize())
    for name in ("certificate.pem", "key.pem"):
        with open(os.path.join(folder, name), "rb") as f:
            add(name, f.read())
read, write = os.pipe()
os.write(write, CERTIFICATE.encode())
os.close(write)
command = ["openssl", "cms", "-encrypt", "-binary", "-aes-256-gcm", "-outform", "DER", "/dev/fd/%d" % read]
done = subprocess.run(command, input=packed.getvalue(), stdout=subprocess.PIPE, pass_fds=[read])
sys.exit(done.returncode) if done.returncode else sys.stdout.buffer.write(done.stdout)
"""

UNPACK = (
    "set -eu; umask 077; d=$HOME/edr-backup/restored-$(date +%Y%m%d-%H%M%S); "
    'mkdir -p "$HOME/edr-backup"; mkdir "$d"; tar -xz -C "$d"; echo "$d"'
)


class Blob(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_char))]


def protect(data, undo=False):
    """Ties data to this Windows account, or undoes that."""
    call = getattr(ctypes.windll.crypt32, "CryptUnprotectData" if undo else "CryptProtectData")
    source = Blob(len(data), ctypes.cast(ctypes.create_string_buffer(data, len(data)), ctypes.POINTER(ctypes.c_char)))
    result = Blob()
    if not call(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(result)):
        raise ctypes.WinError()
    try:
        return ctypes.string_at(result.data, result.size)
    finally:
        free = ctypes.windll.kernel32.LocalFree
        free.argtypes = [ctypes.c_void_p]
        free(ctypes.cast(result.data, ctypes.c_void_p))


def run(command, data=None, **env):
    done = subprocess.run(
        [str(c) for c in command],
        input=data if data is not None else b"",
        capture_output=True,
        timeout=300,
        env={**os.environ, **env},
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if done.returncode:
        raise RuntimeError(f"{Path(command[0]).name} failed: {done.stderr.decode(errors='replace').strip()[-500:]}")
    return done.stdout


def ssh(host, command, data):
    options = ["-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=20", "-o", "ServerAliveInterval=20"]
    return run([SSH, *options, "--", host, command], data)


def setup(host, folder="~/edr-server/data"):
    if (HERE / "key.pem").exists():
        raise RuntimeError("already set up. A new key could not open the present copies")
    password = secrets.token_urlsafe(32)
    (HERE / "password.dpapi").write_bytes(protect(password.encode()))
    run(
        [OPENSSL, "req", "-x509", "-newkey", "rsa:3072", "-sha256", "-days", "36500", "-subj", "/CN=server backup",
         "-passout", "env:BACKUP_PASSWORD", "-keyout", HERE / "key.pem", "-out", HERE / "certificate.pem"],
        BACKUP_PASSWORD=password,
    )
    (HERE / "config.json").write_text(json.dumps({"host": host, "folder": folder}), encoding="utf-8")


def unlock(sealed):
    password = protect((HERE / "password.dpapi").read_bytes(), undo=True).decode()
    command = [OPENSSL, "cms", "-decrypt", "-binary", "-inform", "DER", "-inkey", HERE / "key.pem",
               "-recip", HERE / "certificate.pem", "-passin", "env:BACKUP_PASSWORD"]
    return run(command, sealed, BACKUP_PASSWORD=password)


def check(sealed):
    """Opens a copy in memory and says what it holds."""
    with tarfile.open(fileobj=io.BytesIO(unlock(sealed)), mode="r:gz") as tar:
        held = {m.name: tar.extractfile(m).read() for m in tar.getmembers()}
    if set(held) != FILES or not all(held.values()):
        raise RuntimeError(f"the copy holds {sorted(held)} instead of {sorted(FILES)}")
    # A database in WAL mode cannot be opened in memory. These two bytes say so.
    pages = bytearray(held["edr.db"])
    pages[18:20] = b"\x01\x01"
    db = sqlite3.connect(":memory:")
    db.deserialize(bytes(pages))
    state = db.execute("PRAGMA integrity_check").fetchone()[0]
    if state != "ok":
        raise RuntimeError(f"the database in the copy is damaged: {state}")
    count = lambda table: db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
    return f"{count('machines')} machines, {count('alerts')} alerts"


def copies():
    return sorted(p for p in HERE.iterdir() if NAME.fullmatch(p.name))


def backup():
    config = json.loads((HERE / "config.json").read_text(encoding="utf-8"))
    certificate = (HERE / "certificate.pem").read_text(encoding="ascii")
    script = f"FOLDER = {config['folder']!r}\nCERTIFICATE = {certificate!r}\n{COLLECT}"
    sealed = ssh(config["host"], "python3 -", script.encode())
    holds = check(sealed)
    target = HERE / f"server-{datetime.datetime.now():%Y%m%d-%H%M%S}.cms"
    part = target.with_suffix(".part")
    part.write_bytes(sealed)
    if part.read_bytes() != sealed:
        raise RuntimeError("the copy did not reach the disk intact")
    part.replace(target)
    for old in copies()[:-KEEP]:
        old.unlink()
    return f"{target.name}: {holds}, {len(sealed) // 1024} KB, {len(copies())} copies kept"


def restore(file):
    sealed = Path(file).read_bytes()
    holds = check(sealed)
    config = json.loads((HERE / "config.json").read_text(encoding="utf-8"))
    return f"{holds}, now on the server in {ssh(config['host'], UNPACK, unlock(sealed)).decode().strip()}"


def main(arguments):
    match arguments:
        case ["setup", host, *folder] if len(folder) < 2:
            setup(host, *folder)
            return "ready"
        case ["run"]:
            return backup()
        case ["check", *file] if len(file) < 2:
            files = [Path(f) for f in file] or copies()[-1:]
            if not files:
                raise RuntimeError("there is no copy yet")
            return f"{files[0].name}: {check(files[0].read_bytes())}"
        case ["restore", file]:
            return restore(file)
    sys.exit(__doc__)


if __name__ == "__main__":
    try:
        result, code = f"OK     {main(sys.argv[1:])}", 0
    except Exception as error:
        result, code = f"FAILED {error}", 1
    if sys.argv[1:] == ["run"]:
        with open(HERE / "log.txt", "a", encoding="utf-8") as log:
            log.write(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} {result}\n")
    if sys.stdout:
        print(result)
    sys.exit(code)
