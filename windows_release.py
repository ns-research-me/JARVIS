"""Build and verify a portable Windows archive from an explicit file list."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parent
MEMBERS = {"JARVIS.exe", ".env.example", "config.example.json"}


def check_templates(directory):
    for line in (directory / ".env.example").read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            key, sep, value = line.partition("=")
            if not key.isidentifier() or not sep or value.strip():
                raise ValueError("Expected empty assignments in .env.example")
    config = json.loads((directory / "config.example.json").read_text(encoding="utf-8-sig"))
    for section, key in (("ai_engine", "api_key"), ("ocr", "google_api_key"),
                         ("web_search", "serpapi_key"), ("telephony", "default_to")):
        if config[section][key] != "":
            raise ValueError(f"Clear {section}.{key} before packaging")
    if (config["autonomy"]["require_approval"] is not True
            or config["autonomy"]["kill_switch_enabled"] is not True
            # R10-11: audit logging and the file-op sandbox are safety
            # defaults that must survive template edits.
            or config["autonomy"].get("audit_log_enabled") is not True
            or config["autonomy"].get("file_op_sandbox") is not True
            or config["ocr"]["use_cloud"] is not False
            or config["execution"]["auto_elevate"] is not False
            or config.get("live_navigation", {}).get("enabled", False) is not False
            or config.get("telephony", {}).get("enabled", False) is not False
            or config.get("phase4", {}).get("autonomy", {}).get("enabled", False) is not False):
        raise ValueError("Restore the public safety defaults")
    return config


def sign_binary(path, pfx_path, password=None):
    """Optionally Authenticode-sign dist/JARVIS.exe before packaging.

    No certificate is bundled in this repository. Maintainers supply their own
    PFX via ``--sign-cert``; a password may arrive via ``JARVIS_SIGN_PASSWORD``.
    SHA-256 signing is required; RFC-3161 timestamping uses
    ``JARVIS_TIMESTAMP_URL`` when set. Verification uses the existing strict
    Authenticode check so signed builds still pass `smoke` without --allow-unsigned.
    """
    if os.name != "nt":
        raise ValueError("Authenticode signing requires Windows")
    executable = Path(path)
    certificate = Path(pfx_path)
    if not certificate.is_file():
        raise ValueError("Signing certificate not found")
    if not executable.is_file():
        raise ValueError("Executable not found for signing")
    import shutil
    signtool = shutil.which("signtool")
    if not signtool:
        sdk_root = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
        candidate = Path(sdk_root) / "Windows Kits" / "10" / "bin" / "x64" / "signtool.exe"
        if candidate.is_file():
            signtool = str(candidate)
    if not signtool:
        raise RuntimeError("signtool.exe is required for signing (Windows SDK)")
    secret = os.environ.get("JARVIS_SIGN_PASSWORD") if password is None else password
    if not secret:
        raise ValueError("Set JARVIS_SIGN_PASSWORD for the PFX password")
    command = [signtool, "sign", "/fd", "SHA256", "/f", str(certificate), "/p", secret]
    timestamp_url = (os.environ.get("JARVIS_TIMESTAMP_URL") or "").strip()
    if timestamp_url:
        command.extend(["/tr", timestamp_url, "/td", "sha256"])
    command.append(str(executable))
    env = os.environ.copy()
    env.update({"PYTHONUTF8": "1", "PYTHONHASHSEED": "0"})
    subprocess.run(command, capture_output=True, timeout=60, check=True, env=env)  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-tainted-env-args.dangerous-subprocess-use-tainted-env-args -- argv list, no shell; signtool path resolved from SDK/which, env only adds fixed PYTHONUTF8/PYTHONHASHSEED
    if not _verify_authenticode(executable):
        raise RuntimeError("Authenticode verification failed after signing")


def _write_reproducible_zip(output, members):
    """Create the archive with sorted members and a fixed DOS epoch."""
    with ZipFile(output, "w", ZIP_DEFLATED) as archive:
        for source, name in sorted(members, key=lambda item: item[1]):
            info = ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = ZIP_DEFLATED
            info.external_attr = 0o600 << 16  # no inherited executable bits
            archive.writestr(info, source.read_bytes())
    with ZipFile(output) as archive:
        if sorted(archive.namelist()) != sorted(MEMBERS) or archive.testzip() is not None:
            raise ValueError("Package contents or CRC mismatch")


def package(root=ROOT, *, sign_cert=None):
    check_templates(root)
    binary = root / "dist" / "JARVIS.exe"
    if not binary.is_file() or not binary.stat().st_size:
        raise ValueError("Build dist/JARVIS.exe first")
    if sign_cert:
        sign_binary(binary, sign_cert)
    output = root / "dist" / "JARVIS-Windows.zip"
    _write_reproducible_zip(output, (
        (binary, "JARVIS.exe"),
        (root / ".env.example", ".env.example"),
        (root / "config.example.json", "config.example.json"),
    ))
    return output


def _verify_authenticode(path):
    if os.name != "nt":
        return False
    powershell = os.path.join(
        os.environ.get("SystemRoot") or r"C:\Windows",
        "System32", "WindowsPowerShell", "v1.0", "powershell.exe",
    )
    script = (
        "$s = Get-AuthenticodeSignature -LiteralPath $env:JARVIS_SMOKE_EXE; "
        "Write-Output $s.Status"
    )
    env = {"SystemRoot": os.environ.get("SystemRoot", r"C:\Windows"),
           "JARVIS_SMOKE_EXE": str(path)}
    try:
        # constant script, System32 powershell, path via LiteralPath env
        result = subprocess.run(
            [powershell, "-NoProfile", "-NonInteractive", "-Command", script],  # nosemgrep
            capture_output=True, text=True, timeout=30, check=False, env=env,
        )
        return result.returncode == 0 and result.stdout.strip().lower() == "valid"
    except Exception:
        return False


def _smoke_environment(workspace):
    root = Path(workspace)
    profile = root / "profile"
    local = profile / "AppData" / "Local"
    roaming = profile / "AppData" / "Roaming"
    temp = profile / "Temp"
    for directory in (profile, local, roaming, temp):
        directory.mkdir(parents=True, exist_ok=True)
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    system32 = os.path.join(system_root, "System32")
    return {
        "SystemRoot": system_root,
        "WINDIR": system_root,
        "SystemDrive": os.environ.get("SystemDrive") or "C:",
        "COMSPEC": os.path.join(system32, "cmd.exe"),
        "PATHEXT": os.environ.get("PATHEXT") or ".COM;.EXE;.BAT;.CMD",
        "PATH": system32 + os.pathsep + system_root,
        "TEMP": str(temp),
        "TMP": str(temp),
        "USERPROFILE": str(profile),
        "HOME": str(profile),
        "LOCALAPPDATA": str(local),
        "APPDATA": str(roaming),
        "PYTHONUTF8": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
    }


def smoke(bundle, *, allow_unsigned=False):
    with TemporaryDirectory(prefix="JARVIS release ") as tmp:
        app = Path(tmp) / "JARVIS test"
        app.mkdir(mode=0o700)
        with ZipFile(bundle) as archive:
            if sorted(archive.namelist()) != sorted(MEMBERS):
                raise ValueError("Unexpected release contents")
            for name in MEMBERS:
                info = archive.getinfo(name)
                if info.is_dir() or "/" in name or "\\" in name or ".." in name:
                    raise ValueError("Unexpected release path")
                data = archive.read(info)
                if name == "JARVIS.exe" and not data:
                    raise ValueError("Empty executable in release archive")
                (app / name).write_bytes(data)
        executable = app / "JARVIS.exe"
        if not allow_unsigned and not _verify_authenticode(executable):
            raise ValueError("Release executable is unsigned or signature is invalid; "
                             "pass --allow-unsigned only for artifacts you built yourself")
        expected = check_templates(app)
        command = [str(executable), "--self-test"]
        env = _smoke_environment(Path(tmp) / "sandbox")
        subprocess.run(command, cwd=tmp, timeout=120, check=True, env=env)
        config = app / "config.json"
        if json.loads(config.read_text(encoding="utf-8")) != expected:
            raise RuntimeError("First run seeded incorrect settings")
        expected["app_prefs"]["check"] = "local"
        config.write_text(json.dumps(expected), encoding="utf-8")
        subprocess.run(command, cwd=tmp, timeout=120, check=True, env=env)
        if json.loads(config.read_text(encoding="utf-8")) != expected:
            raise RuntimeError("Existing settings were overwritten")
        if (Path(tmp) / "config.json").exists():
            raise RuntimeError("Wrote settings in the wrong directory")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--smoke-only", type=Path, help="test an existing Windows package")
    parser.add_argument("--sign-cert", type=Path,
                        help="optional PFX for Authenticode signing of dist/JARVIS.exe (password via JARVIS_SIGN_PASSWORD)")
    parser.add_argument("--allow-unsigned", action="store_true",
                        help="allow smoke-testing an unsigned executable built by this run")
    args = parser.parse_args()
    package_args = {}
    if args.sign_cert:
        if args.smoke_only is not None:
            parser.error("--sign-cert is only used when building a package")
        package_args["sign_cert"] = args.sign_cert
    bundle = args.smoke_only or package(**package_args)
    smoke(bundle, allow_unsigned=bool(args.allow_unsigned or args.smoke_only is None))
    print(f"Verified {bundle}")
