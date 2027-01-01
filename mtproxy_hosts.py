"""Opt-in, append-only Windows hosts repair for a small fixed service list."""

import base64
import concurrent.futures
import http.client
import os
from pathlib import Path
import socket
import ssl
import subprocess

SYSTEM = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
HOSTS = SYSTEM / "drivers/etc/hosts"
CDN = tuple(f"185.199.{i}.133" for i in range(108, 112))
TARGETS = {
    "Telegram Web": {"web.telegram.org": ("149.154.167.99", "149.154.167.220")},
    "GitHub": {
        "github.com": ("140.82.121.3", "140.82.121.4"),
        "api.github.com": ("140.82.121.6", "140.82.121.5"),
        "raw.githubusercontent.com": CDN,
        "release-assets.githubusercontent.com": CDN,
        "objects.githubusercontent.com": CDN,
    },
}


def existing(text, group):
    roots = (
        ("telegram.org",)
        if group == "Telegram Web"
        else ("github.com", "githubusercontent.com")
    )
    for line in text.splitlines():
        for name in line.partition("#")[0].lower().split()[1:]:
            name = name.rstrip(".")
            if any(name == root or name.endswith("." + root) for root in roots):
                return True
    return False


def reachable(host, address=None):
    """Use the original TLS name and Host, even for a candidate IP."""
    try:
        with socket.create_connection((address or host, 443), timeout=3) as sock:
            with ssl.create_default_context().wrap_socket(
                sock, server_hostname=host
            ) as stream:
                stream.sendall(
                    f"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: MTProxyAutoSwitch\r\nConnection: close\r\n\r\n".encode(
                        "ascii"
                    )
                )
                with http.client.HTTPResponse(stream) as response:
                    response.begin()
                    return (
                        200 <= response.status < 400
                        or (
                            host.endswith(".githubusercontent.com")
                            and response.status in (400, 404)
                        )
                        or (host == "api.github.com" and response.status in (403, 429))
                    )
    except (OSError, http.client.HTTPException):
        return False


def diagnose(group):
    targets = TARGETS[group]
    text = HOSTS.read_text(encoding="utf-8-sig", errors="replace")
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
        failed = [h for h, ok in zip(targets, pool.map(reachable, targets)) if not ok]
    if existing(text, group):
        return (
            "Есть свои записи. "
            + ("Нет доступа: " + ", ".join(failed) if failed else "Доступ есть."),
            (),
        )
    if not failed:
        return ("Доступ есть. Изменения не нужны.", ())
    lines = []
    for host in failed:
        for ip in targets[host]:
            if reachable(host, ip):
                lines.append(f"{ip} {host}")
                break
    return (
        "Нет доступа: " + ", ".join(failed) + ("" if lines else ". Рабочих замен нет."),
        tuple(lines),
    )


def repair_script(group, lines):
    allowed = {f"{ip} {h}" for h, ips in TARGETS[group].items() for ip in ips}
    if not lines or not set(lines) <= allowed:
        raise ValueError("Неизвестная запись hosts")
    roots = (
        r"telegram\.org"
        if group == "Telegram Web"
        else r"(github\.com|githubusercontent\.com)"
    )
    block = "\r\n# MTProxy AutoSwitch " + group + "\r\n" + "\r\n".join(lines) + "\r\n"
    return r"""
$ErrorActionPreference = 'Stop'
$p = [IO.Path]::Combine([Environment]::SystemDirectory,'drivers\etc\hosts')
if (([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint) -ne 0) {exit 2}
$f = [IO.File]::Open($p,'Open','ReadWrite','None')
try {
    $ms = [IO.MemoryStream]::new()
    $f.CopyTo($ms)
    $old = $ms.ToArray()
    if ($old -contains 0) {exit 3}
    foreach ($row in ([Text.Encoding]::UTF8.GetString($old) -split "[\r\n]+")) {
        if (($row -split '#')[0] -match '(?:\s|\.)ROOTS\.?(?:\s|$)') {exit 4}
    }
    $backup = $p + '.mtproxy-' + [guid]::NewGuid().ToString('N') + '.bak'
    [IO.File]::WriteAllBytes($backup,$old)
    $addition = [Text.Encoding]::ASCII.GetBytes('BLOCK')
    try { $f.Write($addition,0,$addition.Length); $f.Flush($true) }
    catch { $f.SetLength($old.Length); throw }
} finally { $f.Dispose() }
""".replace("ROOTS", roots).replace("BLOCK", block)


def apply(group, lines):
    if os.name != "nt":
        raise OSError("Только для Windows")
    script = repair_script(group, lines)
    if diagnose(group)[1] != lines:
        raise RuntimeError("Сеть или hosts изменились. Повторите проверку.")
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    # The elevated process receives no paths, script files or arbitrary text from disk.
    launcher = (
        "$ErrorActionPreference='Stop'; $p=Start-Process -FilePath "
        "([IO.Path]::Combine([Environment]::SystemDirectory,'WindowsPowerShell\\v1.0\\powershell.exe')) "
        "-Verb RunAs -PassThru -Wait -WindowStyle Hidden "
        f"-ArgumentList '-NoProfile -NonInteractive -EncodedCommand {encoded}'; exit $p.ExitCode"
    )
    result = subprocess.run(
        [
            str(SYSTEM / "WindowsPowerShell/v1.0/powershell.exe"),
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            launcher,
        ],
        creationflags=subprocess.CREATE_NO_WINDOW,
        capture_output=True,
    )
    if result.returncode:
        raise RuntimeError(
            "Изменение отменено или hosts уже содержит записи. Проверьте доступ повторно."
        )
    return diagnose(group)
