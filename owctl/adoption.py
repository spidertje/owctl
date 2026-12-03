"""owctl.adoption — zero-touch guided enroll of newly discovered OpenWrt boxes."""

import ipaddress

import owctl


def list_candidates():
    """Return sweep candidates not already enrolled.

    Returns a dict with keys:
        'found'       – hosts from owctl.run_sweep over the default sweep spec
        'candidates'  – found hosts NOT already in the devices table (compared by host string)
        'known'       – count already enrolled

    If the sweep fails, return an error dict instead of crashing.
    """
    # Run sweep over default spec
    try:
        sweep = owctl.run_sweep("192.168.1.0/24")
    except Exception as e:
        return {"error": str(e)}

    # The real run_sweep returns: {"requested": N, "found": M, "openwrt": [...], "candidates": out}
    # where out is a list of host dicts (each with at least a "host" key).
    # Extract the host strings from the candidates list.
    found_hosts = list(sweep.get("openwrt", [])) if isinstance(sweep, dict) else []

    # Determine which hosts are already enrolled
    try:
        existing = {r["host"] for r in owctl.q("SELECT host FROM devices")}
    except Exception:
        existing = set()

    # Build candidates: found hosts not already enrolled
    candidates = [h for h in found_hosts if h not in existing]

    return {
        "found": found_hosts,
        "candidates": candidates,
        "known": len(existing),
    }


def enroll_device(host, name, role, ssh_user, ssh_password, ssh_port=22):
    """Guided enroll of a newly discovered OpenWrt box.

    Returns dict with 'ok' (insert succeeded), 'device' (id,name,host), 'steps' list.
    Each step is {'step':..., 'ok':bool, 'error'?}.
    Steps:
      (a) validate host via ipaddress.ip_address (400 on bad),
          409 if host already in devices, role must be one of router/ap/switch/gateway (400).
      (b) INSERT device row mirroring POST /api/devices semantics
          (access='ssh', status='unknown', added_at now(), tags 'adopted').
      (c) if ssh_password given: push SSH key by calling the same helper
          device_push_key uses (operations.py), failure recorded as step error,
          device stays enrolled.
      (d) run initial device check via the existing check function
          (failure = step error, not fatal).
      (e) take a config backup via the existing backup function
          (failure = step error, not fatal).
    """
    steps = []

    # Step (a): validate host
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return {
            'ok': False,
            'device': None,
            'steps': [{'step': 'validate_host', 'ok': False, 'error': 'invalid host'}],
        }

    # Validate role
    valid_roles = {'router', 'ap', 'switch', 'gateway'}
    if role not in valid_roles:
        return {
            'ok': False,
            'device': None,
            'steps': [{'step': 'validate_role', 'ok': False, 'error': f'invalid role {role}'}],
        }

    # Check if host already enrolled
    try:
        existing = owctl.q("SELECT host FROM devices WHERE host=?", (host,))
        if existing:
            return {
                'ok': False,
                'device': None,
                'steps': [{'step': 'duplicate_host', 'ok': False, 'error': f'host {host} already registered'}],
            }
    except Exception as e:
        return {
            'ok': False,
            'device': None,
            'steps': [{'step': 'check_duplicate', 'ok': False, 'error': str(e)}],
        }

    if not (name or "").strip():
        name = "openwrt-" + str(host).split(".")[-1]

    # Step (b): INSERT device row mirroring POST /api/devices semantics
    try:
        from datetime import datetime, timezone
        now_str = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]
        key_path = ''
        luci_user = 'root'
        luci_pass = ''
        access = 'ssh'
        tags = 'adopted'

        did = owctl.execute(
            """INSERT INTO devices(name,host,role,access,ssh_port,ssh_user,ssh_password,key_path,
            luci_user,luci_pass,added_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
            (name, host, role, access, int(ssh_port), ssh_user, owctl._store_device_cred(ssh_password or ''),
             key_path, luci_user, owctl._store_device_cred(luci_pass), owctl.now())
        )
        # Set tags to 'adopted' after insert
        owctl.execute("UPDATE devices SET tags=? WHERE id=?", (tags, did))
        steps.append({'step': 'insert_device', 'ok': True})
    except Exception as e:
        steps.append({'step': 'insert_device', 'ok': False, 'error': str(e)})
        return {
            'ok': False,
            'device': None,
            'steps': steps,
        }

    device = {'id': did, 'name': name, 'host': host}

    # Step (c): push SSH key if ssh_password given
    if True:  # always attempt key push; failure is recorded, not fatal
        try:
            # Call the same helper device_push_key uses from operations.py
            pub = owctl._key_pub_line()
            key_path_val = owctl.ensure_server_key()
            c = owctl._ssh_connect({'host': host, 'user': ssh_user, 'password': ssh_password, 'port': ssh_port})
            try:
                import base64
                b64 = base64.b64encode(pub.encode()).decode()
                # Build the command similar to operations.py push_ssh_key
                cmd = "set -e; H=\"" + "${HOME:-/root}" + "; "
                cmd += "mkdir -p \"$H/.ssh\" && chmod 700 \"$H/.ssh\"; "
                cmd += "grep -qF '" + pub + "' \"$H/.ssh/authorized_keys\" 2>/dev/null || "
                cmd += "printf '%s' '" + b64 + "' | base64 -d >> \"$H/.ssh/authorized_keys\"; "
                cmd += "chmod 600 \"$H/.ssh/authorized_keys\""
                out, err, status = owctl._exec_capture(c, cmd, timeout=60)
                if status != 0:
                    enriched = owctl.enrich_device_error(device, (err or out).strip(), "push_ssh_key")
                    raise RuntimeError(enriched)
            finally:
                c.close()
            owctl.execute('UPDATE devices SET key_path=? WHERE id=?', (key_path_val, did))
            steps.append({'step': 'push_ssh_key', 'ok': True})
        except Exception as e:
            steps.append({'step': 'push_ssh_key', 'ok': False, 'error': str(e)})
    # Step (d): run initial device check
    try:
        owctl.check_device({'id': did, 'host': host, 'name': name, 'role': role, 'access': 'ssh',
                            'ssh_port': ssh_port, 'ssh_user': ssh_user, 'ssh_password': ssh_password or '',
                            'key_path': '', 'luci_user': 'root', 'luci_pass': '', 'status': 'unknown',
                            'last_checked': now_str, 'added_at': now_str, 'tags': tags})
        steps.append({'step': 'run_check', 'ok': True})
    except Exception as e:
        steps.append({'step': 'run_check', 'ok': False, 'error': str(e)})

    # Step (e): take config backup
    try:
        owctl.do_backup({'id': did, 'host': host, 'name': name, 'role': role, 'access': 'ssh',
                        'ssh_port': ssh_port, 'ssh_user': ssh_user, 'ssh_password': ssh_password or '',
                        'key_path': '', 'luci_user': 'root', 'luci_pass': '', 'status': 'unknown',
                        'last_checked': now_str, 'added_at': now_str, 'tags': tags})
        steps.append({'step': 'take_backup', 'ok': True})
    except Exception as e:
        steps.append({'step': 'take_backup', 'ok': False, 'error': str(e)})

    steps.append({'step': 'enrolled', 'ok': True})
    return {
        'ok': True,
        'device': device,
        'steps': steps,
    }