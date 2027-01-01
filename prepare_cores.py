"""Download the official Windows x64 cores for this source version."""

from hashlib import sha256
from io import BytesIO
from pathlib import Path
import urllib.request
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parent / "bin"
RELEASES = {
    "XTLS/Xray-core/releases/download/v26.12.31/Xray-windows-64.zip": {
        "xray.exe": "c23874c287c218c3371bb115a9e95d30fa722725899b7e1e11b3fcf3006b9a40"
    },
    "SagerNet/sing-box/releases/download/v1.14.13/sing-box-1.14.13-windows-amd64.zip": {
        "sing-box.exe": "a6cef9c2aea0d2bfa6497e21b84ef2405cef0304183e668a5f598309e8b55978",
        "libcronet.dll": "605af9efeb8daeab3926f6c3f34e0f075edf31645e2952be2e2a5dca13a97fc2",
    },
}


def prepare():
    ROOT.mkdir(exist_ok=True)
    for release, files in RELEASES.items():
        if all(
            (ROOT / n).is_file() and sha256((ROOT / n).read_bytes()).hexdigest() == h
            for n, h in files.items()
        ):
            continue
        with urllib.request.urlopen(
            "https://github.com/" + release, timeout=90
        ) as response:
            with ZipFile(BytesIO(response.read())) as archive:
                for name, expected in files.items():
                    (entry,) = [n for n in archive.namelist() if Path(n).name == name]
                    data = archive.read(entry)
                    if sha256(data).hexdigest() != expected:
                        raise ValueError(f"Unexpected SHA-256: {name}")
                    tmp = (ROOT / name).with_suffix(".download")
                    tmp.write_bytes(data)
                    tmp.replace(ROOT / name)


if __name__ == "__main__":
    prepare()
