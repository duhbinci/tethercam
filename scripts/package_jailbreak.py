"""Packages a built IPA for jailbroken iPhones and TrollStore.

Usage: python3 scripts/package_jailbreak.py App-unsigned.ipa --ldid path/to/ldid --out dir
       --author NAME --homepage URL --description TEXT [--icon URL]

Writes to --out:
  <bundle id>_<version>_iphoneos-arm.deb     rootful jailbreaks   (/Applications)
  <bundle id>_<version>_iphoneos-arm64.deb   rootless jailbreaks  (/var/jb/Applications)
  <bundle id>_<version>_iphoneos-arm64e.deb  RootHide             (/Applications, moved into its own root)
  <App>.tipa                                 TrollStore

Name, version, bundle id and minimum iOS come from the IPA's Info.plist. Only needs Python and ldid
(https://github.com/ProcursusTeam/ldid), so it runs the same on macOS and Linux.
"""
import argparse
import gzip
import io
import os
import plistlib
import stat
import subprocess
import tarfile
import tempfile
import zipfile

LAYOUTS = {
    "iphoneos-arm": "Applications",
    "iphoneos-arm64": "var/jb/Applications",
    "iphoneos-arm64e": "Applications",
}

# Package managers refresh the Home Screen themselves; this also covers `dpkg -i`. Never fails the install.
POSTINST = """#!/bin/sh
if [ "$1" = configure ] && command -v uicache >/dev/null 2>&1; then
\tuicache -p "{path}" >/dev/null 2>&1 || true
fi
exit 0
"""
PRERM = """#!/bin/sh
if [ "$1" = remove ] && command -v uicache >/dev/null 2>&1; then
\tuicache -u "{path}" >/dev/null 2>&1 || true
fi
exit 0
"""


def entitlements(bundle_id):
    """What the app would get from a normal signature: its own sandbox container and keychain group."""
    return {
        "application-identifier": bundle_id,
        "keychain-access-groups": [bundle_id],
        "com.apple.private.security.container-required": True,
    }


def extract(ipa, dest):
    with zipfile.ZipFile(ipa) as z:
        for item in z.infolist():
            path = z.extract(item, dest)
            mode = (item.external_attr >> 16) & 0o777
            if mode and not item.is_dir():
                os.chmod(path, mode)
    payload = os.path.join(dest, "Payload")
    return os.path.join(payload, next(n for n in os.listdir(payload) if n.endswith(".app")))


def files_under(app):
    """(path relative to the .app's parent, absolute path, mode), directories first, in a stable order."""
    parent = os.path.dirname(app)
    executable = os.path.join(app, info_plist(app)["CFBundleExecutable"])
    for root, dirs, files in os.walk(app):
        dirs.sort()
        yield os.path.relpath(root, parent).replace(os.sep, "/"), root, 0o755
        for name in sorted(files):
            full = os.path.join(root, name)
            runs = full == executable or os.stat(full).st_mode & stat.S_IXUSR
            yield os.path.relpath(full, parent).replace(os.sep, "/"), full, 0o755 if runs else 0o644


def info_plist(app):
    with open(os.path.join(app, "Info.plist"), "rb") as f:
        return plistlib.load(f)


def tar_gz(entries):
    """entries: (name, bytes or None for a directory, mode)."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.GNU_FORMAT) as tar:
        for name, data, mode in entries:
            item = tarfile.TarInfo("./" + name if name else "./")
            item.mode, item.uname, item.gname = mode, "root", "wheel"
            if data is None:
                item.type = tarfile.DIRTYPE
                tar.addfile(item)
            else:
                item.size = len(data)
                tar.addfile(item, io.BytesIO(data))
    return gzip.compress(raw.getvalue(), 9, mtime=0)


def write_deb(path, control, data):
    with open(path, "wb") as f:
        f.write(b"!<arch>\n")
        for name, body in (("debian-binary", b"2.0\n"), ("control.tar.gz", control), ("data.tar.gz", data)):
            f.write(f"{name:<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(body):<10}`\n".encode())
            f.write(body + (b"\n" if len(body) % 2 else b""))


def build_deb(app, arch, args):
    info = info_plist(app)
    prefix = LAYOUTS[arch]
    parents = ["/".join(prefix.split("/")[:i + 1]) for i in range(len(prefix.split("/")))]
    data = [("", None, 0o755)] + [(p, None, 0o755) for p in parents]
    size = 0
    for rel, full, mode in files_under(app):
        if os.path.isdir(full):
            data.append((f"{prefix}/{rel}", None, mode))
        else:
            with open(full, "rb") as f:
                body = f.read()
            size += len(body)
            data.append((f"{prefix}/{rel}", body, mode))
    fields = {
        "Package": info["CFBundleIdentifier"],
        "Name": info.get("CFBundleDisplayName") or info["CFBundleName"],
        "Version": info["CFBundleShortVersionString"],
        "Architecture": arch,
        "Maintainer": args.author,
        "Author": args.author,
        "Section": "Applications",
        "Priority": "optional",
        "Depends": f"firmware (>= {info['MinimumOSVersion']})",
        "Installed-Size": str(-(-size // 1024)),
        "Homepage": args.homepage,
        "Icon": args.icon,
        "Description": " ".join(args.description.split()),
    }
    control = "".join(f"{k}: {v}\n" for k, v in fields.items() if v)
    installed = f"/{prefix}/{os.path.basename(app)}"
    meta = [("", None, 0o755), ("control", control.encode(), 0o644),
            ("postinst", POSTINST.format(path=installed).encode(), 0o755),
            ("prerm", PRERM.format(path=installed).encode(), 0o755)]
    path = os.path.join(args.out, f"{fields['Package']}_{fields['Version']}_{arch}.deb")
    write_deb(path, tar_gz(meta), tar_gz(data))
    return path


def build_tipa(app, args):
    path = os.path.join(args.out, os.path.basename(app)[:-len(".app")] + ".tipa")
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for rel, full, mode in files_under(app):
            folder = os.path.isdir(full)
            item = zipfile.ZipInfo(f"Payload/{rel}" + ("/" if folder else ""))
            item.create_system = 3
            item.external_attr = (mode | (stat.S_IFDIR if folder else stat.S_IFREG)) << 16
            item.compress_type = zipfile.ZIP_DEFLATED
            body = b""
            if not folder:
                with open(full, "rb") as f:
                    body = f.read()
            z.writestr(item, body)
    return path


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("ipa")
    for name in ("ldid", "out", "author", "homepage", "description"):
        p.add_argument("--" + name, required=True)
    p.add_argument("--icon", default="")
    args = p.parse_args()
    os.makedirs(args.out, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        app = extract(args.ipa, tmp)
        ents = os.path.join(tmp, "entitlements.plist")
        with open(ents, "wb") as f:
            plistlib.dump(entitlements(info_plist(app)["CFBundleIdentifier"]), f)
        subprocess.run([os.path.abspath(args.ldid), f"-S{ents}", app], check=True)
        for path in [build_deb(app, arch, args) for arch in LAYOUTS] + [build_tipa(app, args)]:
            print(f"{os.path.getsize(path):>9}  {path}")


if __name__ == "__main__":
    main()
