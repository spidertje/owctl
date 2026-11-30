#!/usr/bin/env python3
"""checks_dashboard_xss.py - static assertions for dashboard XSS fixes."""
import os
import sys
import re

html_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "static", "index.html")
with open(html_path, "r") as f:
    html = f.read()

passed = failed = 0
def check(name, cond, extra=""):
    global passed, failed
    if cond: passed += 1; print("PASS", name)
    else: failed += 1; print("FAIL", name, extra)

# 1. Check esc() function escapes ' and `
esc_idx = html.find("const esc=s=>String")
if esc_idx >= 0:
    line_end = html.find('\n', esc_idx)
    esc_line = html[esc_idx:line_end]
    check("esc function exists", True)
    # Check for HTML entities in the line
    check("esc() replaces & with &", "&" in esc_line)
    check("esc() replaces < with <", "<" in esc_line)
    check("esc() replaces > with >", ">" in esc_line)
    check("esc() replaces \" with \"", "\"" in esc_line)
    check("esc() replaces ' with '", "'" in esc_line)
    check("esc() replaces ` with &#96;", "&#96;" in esc_line)
else:
    check("esc function exists", False)

# 2. Check confirm() in destructive functions - extract function bodies properly
def extract_function(html, fname):
    """Extract the body of an async function, handling nested braces."""
    pattern = r"async function " + re.escape(fname) + r"\s*\([^)]*\)\s*\{"
    m = re.search(pattern, html)
    if not m:
        return None
    start = m.end() - 1  # position of opening brace
    brace_count = 0
    for i, ch in enumerate(html[start:], start):
        if ch == '{':
            brace_count += 1
        elif ch == '}':
            brace_count -= 1
            if brace_count == 0:
                return html[start:i+1]
    return None

funcs_with_confirm = ["gnRemove", "routingDelRoute", "routingFleetDelete", "vlanDelete", "resetUserPass"]
for fname in funcs_with_confirm:
    body = extract_function(html, fname)
    if body:
        check(f"{fname} contains confirm()", "confirm(" in body)
    else:
        check(f"{fname} function exists", False)

# 3. Double-click guards
for fname in ["applyAllPending", "gnApply"]:
    body = extract_function(html, fname)
    if body:
        check(f"{fname} has double-click guard", "btn.disabled=true" in body or "btn.disabled = true" in body)
        check(f"{fname} re-enables in finally", "btn.disabled=false" in body or "btn.disabled = false" in body)
    else:
        check(f"{fname} function exists", False)

# 4. Buttons pass 'this'
check("pending-apply-btn passes this", 'onclick="applyAllPending(this)"' in html)
check("pending panel Apply all passes this", 'onclick="applyAllPending(this)' in html)
check("gnApply button passes this", 'onclick="gnApply(this)"' in html)

print(f"\n=== SUMMARY ===\n{passed}/{passed+failed} checks passed")
print("ALL DASHBOARD XSS CHECKS PASSED" if failed == 0 else "SOME CHECKS FAILED")
sys.exit(1 if failed else 0)
