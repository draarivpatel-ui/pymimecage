"""Polyglot and mismatch examples."""
from pymimecage import audit_upload, sniff_bytes

gifar = b"GIF89a" + b"\x00" * 32 + b"PK\x03\x04" + b"archive bytes"
png_php = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32 + b"<?php echo 1; ?>"

for name, data, claimed, filename in (
    ("gifar", gifar, "image/gif", "image.gif"),
    ("png_php", png_php, "image/png", "image.png"),
):
    sniffed = sniff_bytes(data)
    report = audit_upload(data, content_type=claimed, filename=filename)
    print(name + "_primary=", sniffed.type, sep="")
    print(name + "_polyglot=", sniffed.polyglot.detected, sep="")
    print(name + "_codes=", ",".join(item.code for item in report.findings), sep="")
