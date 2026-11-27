"""Shared deterministic fixtures for pymimecage tests."""
from __future__ import annotations

import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
JPEG = b"\xff\xd8\xff\xe0" + b"\x00" * 32
GIF89 = b"GIF89a" + b"\x00" * 32
GIF87 = b"GIF87a" + b"\x00" * 32
PDF = b"%PDF-1.7\n" + b"%\xe2\xe3\xcf\xd3\n" + b"0" * 24
ZIP = b"PK\x03\x04" + b"\x00" * 48
HTML = b"<!doctype html><html><body>x</body></html>"
SVG = b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>"
XML = b"<?xml version=\"1.0\"?><root/>"
PHP = b"<?php echo 'x'; ?>"
TEXT = b"plain safe text\nsecond line\n"


def webp_bytes() -> bytes:
    return b"RIFF\x20\x00\x00\x00WEBP" + b"\x00" * 24


def wav_bytes() -> bytes:
    return b"RIFF\x20\x00\x00\x00WAVE" + b"\x00" * 24


def ftyp_bytes(brand: bytes, compatible: bytes = b"") -> bytes:
    payload = brand + b"\x00\x00\x00\x00" + compatible
    return (len(payload) + 8).to_bytes(4, "big") + b"ftyp" + payload


def tar_bytes() -> bytes:
    data = bytearray(512)
    data[257:262] = b"ustar"
    return bytes(data)


def pe_bytes() -> bytes:
    data = bytearray(128)
    data[0:2] = b"MZ"
    data[60:64] = (64).to_bytes(4, "little")
    data[64:68] = b"PE\x00\x00"
    return bytes(data)


def zip_like(name: bytes) -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr(name.decode("ascii"), b"x")
    return output.getvalue()


def utf16le_text() -> bytes:
    return b"\xff\xfe" + "plain unicode text\n".encode("utf-16-le")


def utf16be_text() -> bytes:
    return b"\xfe\xff" + "plain unicode text\n".encode("utf-16-be")


def cli_env():
    env = dict(os.environ)
    env["PYTHONPATH"] = "src"
    return env


def run_cli(args, input_bytes=None, cwd=None):
    command = []
    if shutil.which("taskpolicy"):
        command.extend(["taskpolicy", "-c", "background", "nice", "-n", "15"])
    command.append(sys.executable)
    return subprocess.run(
        command + ["-m", "pymimecage"] + list(args),
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=cwd,
        env=cli_env(),
        check=False,
    )


class TempFileMixin:
    def write_temp(self, data: bytes) -> str:
        handle = tempfile.NamedTemporaryFile(delete=False)
        try:
            handle.write(data)
            return handle.name
        finally:
            handle.close()

    def cleanup_temp(self, path: str) -> None:
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass


def add_generated_test(cls, name: str, function) -> None:
    if hasattr(cls, name):
        raise RuntimeError("duplicate generated test name: " + name)
    setattr(cls, name, function)
