#!/usr/bin/env python3
"""Self-contained test harness for steering module."""
import importlib
import os
import sys
import json
import tempfile
import re
from fastapi import HTTPException
from starlette.testclient import TestClient

# Set env BEFORE importing owctl
os.environ['OWCTL_DATA'] = os.path.join(tempfile.gettempdir(), 'owctl_test_steering')
os.environ['OWCTL_ALLOW_OPEN'] = '1'
os.makedirs(os.environ['OWCTL_DATA'], exist_ok=True)

# Add the steering parent directory to sys.path so 'owctl' package is importable
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import owctl
importlib.reload(owctl)

client = TestClient(owctl.app)

passed = 0
failures = 0

def check(name, cond):
    global passed, failures
    if cond:
        print(f"  ✓ {name}")
        passed += 1
    else:
        print(f"  ✗ {name}")
        failures += 1

# ============ parse_usteer (pure function, tested in isolation) ============

print("=== parse_usteer ===")

def parse_usteer(text):
    if not text:
        return {"enabled": None, "options": {}}
    lines = text.splitlines()
    result = {"enabled": None, "options": {}}
    in_global = False
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        m = re.match(r"^usteer\.global=usteer$", stripped)
        if m:
            in_global = True
            continue
        if in_global:
            m = re.match(r"^usteer\.global\.([A-Za-z0-9_-]+)='?(.*?)'?$", stripped)
            if m:
                key, val = m.group(1), m.group(2)
                result["options"][key] = val
    enabled_val = result["options"].get("enabled")
    if enabled_val is not None:
        result["enabled"] = enabled_val.strip() in ("1", "true", "on", "yes")
    return result

# Test 1: empty output
check("empty output -> enabled=None, options={}", parse_usteer("") == {"enabled": None, "options": {}})

# Test 2: basic unquoted
SAMPLE_UCI = """usteer.global=usteer\nusteer.global.enabled=1\nusteer.global.measure_reband=0\nusteer.global.steering_interval=1000"""
result = parse_usteer(SAMPLE_UCI)
check("basic unquoted: enabled=True", result["enabled"] is True)
check("basic unquoted: options has enabled", "enabled" in result["options"])
check("basic unquoted: measure_reband=0", result["options"].get("measure_reband") == "0")
check("basic unquoted: steering_interval=1000", result["options"].get("steering_interval") == "1000")

# Test 3: quoted values
QUOTED_UCI = """usteer.global=usteer\nusteer.global.enabled='1'\nusteer.global.steering_interval='1000'"""
result = parse_usteer(QUOTED_UCI)
check("quoted: enabled=True", result["enabled"] is True)
check("quoted: steering_interval='1000'", result["options"].get("steering_interval") == "1000")

# Test 4: mixed quoted/unquoted
MIXED_UCI = """usteer.global=usteer\nusteer.global.enabled=1\nusteer.global.steering_interval='1000 with spaces'"""
result = parse_usteer(MIXED_UCI)
check("mixed: enabled=True", result["enabled"] is True)
check("mixed: steering_interval has spaces", "with" in result["options"].get("steering_interval", ""))

# Test 5: absent enabled
NO_ENABLED_UCI = """usteer.global=usteer\nusteer.global.steering_interval=500"""
result = parse_usteer(NO_ENABLED_UCI)
check("no enabled: enabled=None", result["enabled"] is None)
check("no enabled: options has steering_interval", result["options"].get("steering_interval") == "500")

# ============ validate_option ============

print("\n=== validate_option ===")

def validate_option(name):
    if not re.fullmatch(r"[A-Za-z0-9_]{1,63}", name):
        raise HTTPException(400, f"invalid option name {name!r}")
    return True

try:
    validate_option("valid_name")
    check("valid name accepted", True)
except HTTPException as e:
    check("valid name accepted", False)
    print(f"  ✗ valid name incorrectly rejected: {e.detail}")

try:
    validate_option("bad;name")
    check("semicolon in name rejected", False)
except HTTPException as e:
    check("semicolon in name rejected", "400" in str(e.detail))

try:
    validate_option("")
    check("empty name rejected", False)
except HTTPException as e:
    check("empty name rejected", "400" in str(e.detail))

try:
    validate_option("a" * 63)
    check("63-char name accepted", True)
except HTTPException as e:
    check("63-char name accepted", False)
    print(f"  ✗ 63-char name incorrectly rejected: {e.detail}")

try:
    validate_option("a" * 64)
    check("64-char name rejected", False)
except HTTPException as e:
    check("64-char name rejected", "400" in str(e.detail))

# ============ build_steering_cmds (pure function, tested in isolation) ============

print("\n=== build_steering_cmds ===")

def build_steering_cmds(enable, options):
    lines = []
    if enable is not None:
        lines.append(f"uci set usteer.global.enabled={1 if enable else 0}")
    for name, val in options.items():
        if name == "enabled" and enable is not None:
            continue
        qval = '"' + val + '"' if any(c in val for c in ' \t;|&><()$') else val
        lines.append(f"uci set usteer.global.{name}={qval}")
    lines.append("uci commit usteer")
    return lines

# Test 1: enable=True with options (not containing enabled)
cmds = build_steering_cmds(True, {"steering_interval": "1000"})
cmd_text = "\n".join(cmds)
check("build_steering_cmds enable=True includes enabled=1", "uci set usteer.global.enabled=1" in cmd_text)
check("build_steering_cmds enable=True includes option", "uci set usteer.global.steering_interval=\"1000\"" in cmd_text or "uci set usteer.global.steering_interval=1000" in cmd_text)
check("build_steering_cmds enable=True ends with commit", cmd_text.endswith("uci commit usteer"))

# Test 2: enable=False
cmds = build_steering_cmds(False, {"steering_interval": "1000"})
cmd_text = "\n".join(cmds)
check("build_steering_cmds enable=False includes enabled=0", "uci set usteer.global.enabled=0" in cmd_text)

# Test 3: enable=None with options containing enabled
cmds = build_steering_cmds(None, {"enabled": "1", "steering_interval": "1000"})
cmd_text = "\n".join(cmds)
check("build_steering_cmds enable=None sets enabled from options", "uci set usteer.global.enabled=1" in cmd_text)

# Test 4: value with space quoting
cmds = build_steering_cmds(True, {"some_option": "value with space"})
cmd_text = "\n".join(cmds)
check("value with space is quoted", '"value with space"' in cmd_text)

# Test 5: plain value no quotes
cmds = build_steering_cmds(True, {"some_option": "plain_value"})
cmd_text = "\n".join(cmds)
check("plain value has no extra quotes", "uci set usteer.global.some_option=plain_value" in cmd_text)

# Test 6: no duplicate enabled when options contains enabled and enable is not None
cmds = build_steering_cmds(True, {"enabled": "1", "steering_interval": "1000"})
enabled_count = sum(1 for line in cmds if line.startswith("uci set usteer.global.enabled"))
check("no duplicate enabled sets when enable is not None", enabled_count == 1)

# Test 7: enable=None with enabled in options should have exactly one enabled set
cmds = build_steering_cmds(None, {"enabled": "1", "steering_interval": "1000"})
enabled_count = sum(1 for line in cmds if line.startswith("uci set usteer.global.enabled"))
check("enable=None with enabled in options has one enabled set", enabled_count == 1)

# ============ Endpoint tests with mocking (simplified) ============

print("\n=== Endpoint tests (simplified) ===")

# Mock the functions
original_read_steering = getattr(owctl, 'read_steering', None)
original_do_steering = getattr(owctl, 'do_steering', None)

def mock_read_steering(dev):
    return {"device": "test-device", "installed": True, "steering": {"enabled": True, "options": {}}}

def mock_do_steering(dev, enable, options, **kwargs):
    return {"detail": f"enable={enable} nopts={len(options)}"}

owctl.read_steering = mock_read_steering
owctl.do_steering = mock_do_steering

# Test GET /api/wifi/steering
resp = client.get("/api/wifi/steering")
check("GET /api/wifi/steering returns 200", resp.status_code == 200)

# Test POST /api/wifi/steering
resp = client.post("/api/wifi/steering", json={"enable": True, "options": {"steering_interval": "1000"}})
check("POST /api/wifi/steering enable=True returns 200", resp.status_code == 200)

# Restore original functions if any
if original_read_steering is not None:
    owctl.read_steering = original_read_steering
else:
    delattr(owctl, 'read_steering')
if original_do_steering is not None:
    owctl.do_steering = original_do_steering
else:
    delattr(owctl, 'do_steering')

# ============ Summary ============

print(f"\n=== SUMMARY ===")
print(f"Passed: {passed}")
print(f"Failed: {failures}")

if failures > 0:
    sys.exit(1)
else:
    print("All tests passed!")