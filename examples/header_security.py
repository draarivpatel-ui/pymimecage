"""Content-Type and Content-Disposition boundary examples."""
from pymimecage import audit_content_disposition, audit_content_type, build_content_disposition, format_content_type, parse_content_type

parsed = parse_content_type('Text/Plain; Charset=UTF-8; x-note="a b"')
print("media_type=", parsed.media_type, sep="")
print("canonical=", format_content_type(parsed), sep="")

active = audit_content_type("text/html", policy="strict")
print("active_content_type_ok=", active.ok, sep="")
print("active_content_type_codes=", ",".join(item.code for item in active.findings), sep="")

header = build_content_disposition("../../CON résumé.txt")
print("safe_disposition=", header, sep="")

divergent = 'attachment; filename="safe.txt"; filename*=UTF-8\'\'evil.html'
report = audit_content_disposition(divergent, content_type="text/plain")
print("divergent_ok=", report.ok, sep="")
print("divergent_codes=", ",".join(item.code for item in report.findings), sep="")
