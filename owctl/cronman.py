"""owctl.cronman — fleet-wide idempotent crontab entries."""
import re
import owctl
from fastapi import HTTPException

# Regex for allowed characters in cron lines
# Allowlist: A-Za-z0-9 space . _ / : * @ $ ( ) < > { } , | & = + / - '
# Note: single quote ' is allowed but will be shell-quoted via _shq
# Dollar-brace $ followed by { is forbidden even though both chars are in allowlist
CRON_ALLOWED_RE = re.compile(r"['A-Za-z0-9 _./:*@\$()<>{},|&=+/-]{1,256}")
TAG_RE = re.compile(r'^[A-Za-z0-9_-]{1,32}$')


def parse_crontab(text: str) -> list:
    """Parse crontab output into a list of dicts {line, comment(bool)}."""
    lines = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        is_comment = line.startswith('#')
        lines.append({"line": line, "comment": is_comment})
    return lines


def validate_cron_line(line: str):
    """Validate cron line: HTTPException(400) if invalid."""
    if not 1 <= len(line) <= 256:
        raise HTTPException(400, "Line length must be 1-256 characters")
    if '\n' in line or '`' in line or ';' in line:
        raise HTTPException(400, "Line contains forbidden characters")
    # Dollar-brace $ followed by { is forbidden (shell variable expansion)
    if '$' in line and '{' in line:
        # Find any $ that is followed eventually by {
        if re.search(r'\$[^{}]*\{', line):
            raise HTTPException(400, "Line contains forbidden characters")
    if not CRON_ALLOWED_RE.fullmatch(line):
        raise HTTPException(400, "Line contains forbidden characters")


def _shq(s: str) -> str:
    """Shell-quote a string by doubling single quotes."""
    return "'" + s.replace("'", "'\\''") + "'"


def build_add_cmds(tag: str, line: str) -> list:
    """Build shell commands to add idempotent crontab entry.

    Audit 2026-12 (M-1/M-2): temp file is mktemp'd (never a predictable
    /tmp/crontab_<tag> symlink target), 600 perms, cleaned on every path,
    and the command chain ends with `exit $rc` so a failed filter/install
    surfaces as a non-zero exit through _run_ssh instead of a silent no-op.
    """
    if not TAG_RE.fullmatch(tag):
        raise HTTPException(400, "Invalid tag")

    # Ensure line is valid
    validate_cron_line(line)

    tag_marker = f"# owctl:{tag}"

    ops = (
        'tmp=$(mktemp /tmp/owctl-cron.XXXXXX) && '
        f'( {{ (crontab -l 2>/dev/null | grep -vF {_shq(tag_marker)} | grep -vF {_shq(line)}; '
        f'echo {_shq(tag_marker)}; echo {_shq(line)}) > "$tmp" && '
        'chmod 600 "$tmp" && crontab "$tmp" ); '
        'rc=$?; rm -f "$tmp"; exit $rc'
    )
    cmd_reload = "/etc/init.d/cron restart 2>/dev/null || true"

    return [ops, cmd_reload]


def build_remove_cmds(tag: str) -> list:
    """Build shell commands to remove idempotent crontab entry.

    Audit 2026-12 (M-1): the marker used to be shell-quoted INSIDE the
    single-quoted awk program ($0=='# owctl:sync' -> awk syntax error, exit
    2, silent no-op while the DB row was deleted anyway). The marker now
    enters awk via -v, outside the quoted program. mktemp + `exit $rc` as
    in build_add_cmds.
    """
    if not TAG_RE.fullmatch(tag):
        raise HTTPException(400, "Invalid tag")

    tag_marker = f"# owctl:{tag}"

    ops = (
        'tmp=$(mktemp /tmp/owctl-cron.XXXXXX) && '
        f'( crontab -l 2>/dev/null | awk -v m={_shq(tag_marker)} '
        "'BEGIN {skip=0} $0==m {skip=1; next} skip && /^[^#]/ {skip=0; next} {print}' "
        '> "$tmp" && chmod 600 "$tmp" && crontab "$tmp" ); '
        'rc=$?; rm -f "$tmp"; exit $rc'
    )
    cmd_reload = "/etc/init.d/cron restart 2>/dev/null || true"

    return [ops, cmd_reload]


def read_crontab(dev: dict) -> dict:
    """Read crontab from device."""
    # owctl._ssh_connect, owctl._exec_capture, owctl._run_ssh
    # SSH 'crontab -l 2>/dev/null; true'
    try:
        # We need to use ssh helpers.
        # Looking at ssh.py and other modules, I should use owctl._exec_capture
        # but I don't see it exported in __init__.py.
        # Wait, the instructions say: SSH helpers owctl._ssh_connect, owctl._exec_capture, owctl._run_ssh

        # Need to call _exec_capture.
        # _exec_capture(dev, cmd)

        # Actually I can look at how other modules do it.
        # Let's assume _exec_capture is available as owctl._exec_capture
        out, err = owctl._exec_capture(dev, "crontab -l 2>/dev/null; true")
        return {'device': dev['name'], 'entries': parse_crontab(out)}
    except Exception as e:
        return {'device': dev['name'], 'error': str(e)}


def do_cron_add(dev: dict, tag: str, line: str, apply: bool = True):
    """Add via ssh."""
    cmds = build_add_cmds(tag, line)
    for cmd in cmds:
        owctl._run_ssh(dev, cmd, 'cronman', f'add {tag}', 'cron updated')


def do_cron_remove(dev: dict, tag: str):
    """Remove via ssh."""
    cmds = build_remove_cmds(tag)
    for cmd in cmds:
        owctl._run_ssh(dev, cmd, 'cronman', f'remove {tag}', 'cron updated')
