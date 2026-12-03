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
    # Exact mapping assertions (a bare "contains char" check is vacuous:
    # quotes appear in the line regardless of what they map to).
    _DQ, _SQ = chr(34), chr(39)  # avoid quote-swapping slips in literals
    check("esc maps \" to &quot;", (_SQ + _DQ + _SQ + ":'&quot;'") in esc_line)
    check("esc maps ' to &#39;", (_DQ + _SQ + _DQ + ":'&#39;'") in esc_line)
    check("esc maps ` to &#96;", "'`':'&#96;'" in esc_line)
    # Character class must include all six targets.
    check("esc char class covers &<>\"'`",
          re.search(r"replace\(/\[&<>\"'`\]/g", esc_line) is not None)
    # Parse the JS object literal {key:value,...} properly: a key is either a
    # double-quoted string (may contain ') or a single-quoted string (may contain ").
    m = re.search(r"\{.*\}", esc_line)
    obj = m.group(0) if m else ""
    pair_re = (r"(?:\"((?:[^\"\\\\]|\\\\.)*)\"|'((?:[^'\\\\]|\\\\.)*)')"
               r"\s*:\s*(?:\"((?:[^\"\\\\]|\\\\.)*)\"|'((?:[^'\\\\]|\\\\.)*)')")
    pairs = [(a or b, c or d) for a, b, c, d in re.findall(pair_re, obj)]
    model = dict(pairs)
    check("esc map parses 6 pairs", len(pairs) == 6 and len(model) == 6, str(pairs))
    check("esc model maps all breakout chars",
          set(model) >= {"&", "<", ">", '"', "'", "`"}, str(sorted(model)))
    expected = {"&": "&amp;", "<": "&lt;", ">": "&gt;",
                '"': "&quot;", "'": "&#39;", "`": "&#96;"}
    check("esc model values correct",
          all(model.get(k) == v for k, v in expected.items()), str(model))
    def esc_model(s):
        return "".join(model.get(ch, ch) if ch in "&<>\"'`" else ch for ch in s)
    t = esc_model("""a'"&<>`b""")
    check("esc model escapes ' and `", "&#39;" in t and "&#96;" in t and "<" not in t and '"' not in t)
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

# 5. Sink context (blind spot closed 2026-12-03: validating esc() alone never
#    checked WHERE it is applied). Every b-/dot- CSS-class interpolation and
#    every status/severity text node must be sanitized at the sink.
raw_class = re.findall(r"(?:b-|dot-)\$\{(?!tok\()[^}]+\}", html)
check("no raw class-token interpolation (b-/dot- sites)", not raw_class, str(raw_class[:3]))
check("tok() class-token helper exists", "const tok=s=>" in html)
bad_text = re.findall(r">\$\{(gw\.status|d\.status|a\.severity|h\.severity|l\.severity)\}<", html)
check("status/severity text nodes wrapped in esc()", not bad_text, str(bad_text[:3]))

print(f"\n=== SUMMARY ===\n{passed}/{passed+failed} checks passed")
print("ALL DASHBOARD XSS CHECKS PASSED" if failed == 0 else "SOME CHECKS FAILED")
sys.exit(1 if failed else 0)
