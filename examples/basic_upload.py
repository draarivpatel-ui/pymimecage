"""Basic upload firewall decisions."""
from pymimecage import audit_upload, is_safe_upload

png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
html_named_as_png = b"<!doctype html><script>alert(1)</script>"

safe = audit_upload(png, content_type="image/png", filename="avatar.png", policy="avatar")
print("safe_png_ok=", safe.ok, sep="")
print("safe_png_type=", safe.details["sniff"].type, sep="")

hostile = audit_upload(html_named_as_png, content_type="image/png", filename="avatar.png", policy="avatar")
print("hostile_ok=", hostile.ok, sep="")
print("hostile_codes=", ",".join(item.code for item in hostile.findings), sep="")
print("boolean_decision=", is_safe_upload(png, content_type="image/png", filename="avatar.png", policy="avatar"), sep="")
