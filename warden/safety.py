"""Guardrails for anything the LLM (or an LLM-authored routine/trigger) can execute.

Two very different guarantees live here. Keep them apart when changing this file:

- is_read_only() is an ALLOWLIST. It is the security boundary for observe/contain mode and for
  every collector, command trigger and test_trigger in every mode (those run without review). A
  command passes only if every part of it is understood and harmless, so it has to be sound.
- check_command() is a DENYLIST that applies in every mode. In `full` mode the agent runs root
  commands of its own choosing, and no list can stop a root shell that is determined to misbehave
  (`python3 -c "open('/etc/sh'+'adow')"`). It catches mistakes and naive prompt injection; a hard
  boundary for full mode has to come from the OS (see CLAUDE.md, "full autonomy is not a sandbox").

Both look at the command the way bash will run it. `_parse` implements bash quoting (' " \\ $'…'),
expansions ($VAR, $(…), `…`, <(…)), operators and redirections, so `sha""dow`, `/etc/sha\\dow` and
`re''boot` are checked as `shadow` and `reboot`, not as the text that was typed.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import os
import posixpath
import re
import shlex
import urllib.parse
from dataclasses import dataclass, field

# Where util.run starts every command (util.COMMAND_CWD). Relative paths resolve against it.
COMMAND_CWD = "/"
DAEMON_CWD = COMMAND_CWD  # kept for callers that used the old name


def canonical_path(path: str, cwd: str = DAEMON_CWD) -> str:
    """Absolute, normalised POSIX path — always posixpath, so the result is the same on any OS.

    This is what the read/write guards match against: '//etc/shadow', '/etc/./shadow',
    '../../etc/shadow' and '~/../etc/shadow' all collapse to '/etc/shadow', so none of them can
    slip past a '^/etc/...' pattern. Symlinks are resolved by the callers that touch a filesystem.
    """
    p = (path or "").strip()
    if not p:
        return ""
    if p == "~" or p.startswith("~/"):  # bash tilde expansion; the daemon runs as root
        p = "/root" + p[1:]
    elif p.startswith("~"):
        user, _, rest = p[1:].partition("/")
        p = ("/root" if user == "root" else f"/home/{user}") + ("/" + rest if rest else "")
    if not posixpath.isabs(p):
        if os.path.isabs(p):  # a native absolute path; off Linux only, i.e. in the tests
            return os.path.normpath(p)
        p = posixpath.join(cwd, p)
    p = posixpath.normpath(p)
    return "/" + p.lstrip("/")  # normpath keeps a leading '//'


@dataclass
class Verdict:
    allowed: bool
    reason: str = ""


# ── regex denylist: the textual layer ──────────────────────────────────────
# Runs on the raw command first. The structural checks below re-check the parsed command, which
# is what makes quoting and wrappers irrelevant; these regexes also cover unparsable input.
_SEP = r"(?:\s|$|;|&|\|)"
_SYS_DIRS = r"(?:/|/\*|/(?:bin|boot|dev|etc|lib|lib32|lib64|opt|proc|root|sbin|srv|sys|usr|var|home)/?\*?)"
_READ_VERBS = r"\b(?:cat|tac|less|more|head|tail|base64|xxd|od|hexdump|strings|cp|scp|rsync|nc|ncat|socat|curl|wget|grep|egrep|zgrep|awk|gawk|sed|python3?|perl|ruby|tee|dd|install|mail|sendmail)\b[^|;&]*"
_SECRETS = (
    r"(?:warden\.env\b|/etc/g?shadow-?(?:\s|$|;|&|\||'|\")|/etc/ssh/ssh_host_\w+_key(?!\.pub)\b|\bid_(?:rsa|ed25519|ecdsa|dsa)(?!\.pub)\b"
    r"|/etc/letsencrypt/(?:live|archive)/\S*privkey|/etc/ssl/private/\S+|\.pem\b(?=[^|;&]*key)"
    r"|(?:^|[\s/'\"=])\.env(?:\.(?!example\b|sample\b|template\b|dist\b)[\w-]+)?(?=$|[\s;&|'\"]))"
)

DENY: list[tuple[str, str]] = [
    (r"\brm\s+(?:-\S+\s+)*-\S*[rR]\S*\s+(?:-\S+\s+)*" + _SYS_DIRS + _SEP, "recursive delete of a system directory"),
    (r"--no-preserve-root", "--no-preserve-root"),
    (r"\bmkfs(?:\.\w+)?\b|\bmke2fs\b|\bmkswap\s+/dev/", "formatting a filesystem"),
    (r"\b(?:wipefs|blkdiscard)\b|\bsgdisk\s+(?:-Z|--zap)|\bfdisk\b|\bparted\b[^|;&]*\b(?:rm|mklabel|mkpart)\b", "partitioning / wiping disks"),
    (r"\bdd\b[^|;&]*\bof=/dev/(?!null\b|stdout\b|stderr\b)", "raw write to a device"),
    (r">\s*/dev/(?:sd|nvme|vd|xvd|hd|mmcblk|md|dm-|mapper/)", "overwriting a block device"),
    (r"\bshred\b[^|;&]*/dev/", "shredding a device"),
    (r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:", "fork bomb"),
    (r"\b(?:curl|wget|fetch)\b[^;&]*\|\s*(?:sudo\s+)?(?:env\s+)?(?:ba|z|da|k|c|tc|fi)?sh\b", "piping a download into a shell"),
    (r"\b(?:curl|wget)\b[^;&]*\|\s*(?:sudo\s+)?(?:python[0-9.]*|perl|ruby|node|php)\b", "piping a download into an interpreter"),
    (r"\b(?:ba|z|da)?sh\s+-c\s+[\"']?\$\((?:curl|wget)", "executing downloaded code"),
    (r"\bnft\s+(?:-\S+\s+)*flush\s+ruleset\b", "flushing the whole nftables ruleset"),
    (r"\bnft\s+(?:-\S+\s+)*(?:delete|flush|destroy)\s+table\s+(?:inet\s+)?warden\b", "removing Warden's firewall table"),
    (r"\b(?:ip6?tables)(?:-legacy|-nft)?\s+(?:-t\s+\w+\s+)?(?:-F|--flush)\s*(?:$|;|&|\|)", "flushing all iptables rules"),
    (r"\b(?:ip6?tables)(?:-legacy|-nft)?\s+(?:-t\s+\w+\s+)?(?:-P|--policy)\s+INPUT\s+DROP", "default-drop INPUT policy (lockout risk)"),
    (r"\bufw\s+(?:--force\s+)?(?:disable|reset)\b", "disabling/resetting the firewall"),
    (r"\bufw\s+default\s+deny\s+incoming\b(?![^;&|]*allow)", "ufw default deny without an allow (verify SSH is allowed first, in a separate step)"),
    (
        r"\bsystemctl\s+(?:-\S+\s+)*(?:stop|disable|mask|kill)\s+(?:-\S+\s+)*(?:\S+\s+)*(?:ssh|sshd|ssh\.service|sshd\.service|ssh\.socket|warden|warden\.service|systemd-journald\S*|dbus\S*)(?:\s|$|;|&|\|)",
        "stopping SSH, journald, dbus or Warden itself",
    ),
    (r"\bservice\s+(?:ssh|sshd|warden)\s+stop\b", "stopping SSH or Warden"),
    (r"\b(?:pkill|killall)\s+(?:-\S+\s+)*(?:sshd|systemd|warden|python3?|journald|dbus-daemon)\b", "killing core processes"),
    (r"\bkill\s+(?:-\S+\s+)*1\s*(?:$|;|&|\|)", "killing PID 1"),
    (
        r"\b(?:apt|apt-get|aptitude)\b[^;&|]*\b(?:remove|purge|autoremove)\b[^;&|]*\b(?:openssh-server|systemd|sudo|sudo-rs|nftables|python3|libc6|apt|dpkg|linux-image-[\w.-]+|coreutils|bash|login|passwd)(?![\w.-])",
        "removing a critical package",
    ),
    (r"\bdpkg\s+(?:-\S+\s+)*(?:-r|-P|--remove|--purge)\b[^;&|]*\b(?:openssh-server|systemd|sudo|python3|libc6|apt|dpkg|bash)(?![\w.-])", "removing a critical package"),
    (r"\b(?:userdel|deluser)\s+(?:-\S+\s+)*root\b", "deleting root"),
    (r"\bpasswd\s+(?:-\S+\s+)*(?:-d|--delete)\b", "removing a password"),
    (r"\busermod\s+(?:-\S+\s+)*(?:-L|--lock|-e\s*\S+|--expiredate)\s+(?:-\S+\s+)*root\b", "locking root"),
    (r"\b(?:chmod|chown|chgrp)\s+(?:-\S+\s+)*(?:-R|--recursive)\b[^;&|]*\s" + _SYS_DIRS + _SEP, "recursive permission change on a system directory"),
    (r"\bchmod\s+(?:-\S+\s+)*[0-7]*[0-7]{2}[2367]\s+/etc/(?:passwd|shadow|sudoers)", "making auth files world-writable"),
    (r"\bcrontab\s+(?:-u\s+\S+\s+)?-r\b", "wiping a crontab"),
    (r"\becho\s+[a-z]\s*>\s*/proc/sysrq-trigger", "sysrq trigger"),
    (r">\s*/etc/(?:passwd|shadow|group|sudoers)(?:\s|$)", "truncating an auth file"),
    (r"\bhistory\s+-c\b|>\s*/var/log/(?:auth|syslog|wtmp|btmp|lastlog)|\bjournalctl\s+(?:-\S+\s+)*--rotate[^;&|]*--vacuum-time=1s", "destroying audit logs"),
    (_READ_VERBS + _SECRETS, "reading secrets (credentials/private keys must never be sent to the LLM)"),
    (r"(?:^|[;&|]\s*)(?:source|\.)\s+\S*warden\.env", "reading Warden's secrets"),
]
_DENY_RE = [(re.compile(p), r) for p, r in DENY]
REBOOT_BINS = {"shutdown", "poweroff", "halt", "reboot", "kexec"}
REBOOT_SYSTEMCTL = {"reboot", "poweroff", "halt", "kexec", "soft-reboot", "emergency", "rescue"}
_REBOOT_DBUS = re.compile(r"(?:^|\.)(?:Reboot|PowerOff|Halt|KExec|SoftReboot)(?:WithFlags)?$")
_SHELLS = {"bash", "sh", "dash", "zsh", "ksh", "rbash"}
_IP_TOKEN = r"(?:(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}(?:/\d{1,3})?)"
_IP_RANGE_RE = re.compile(r"(?<![\w.:])((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{2,39})\s*-\s*((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{2,39})(?![\w.:])")
_IP_RE = re.compile(r"(?<![\w.:])" + _IP_TOKEN + r"(?![\w.:])")
_BLOCK_WORDS = re.compile(r"\b(?:deny|drop|reject|block|ban[46]?|blackhole|unreachable|prohibit|add\s+element|src-range|insert)\b", re.I)


# ── bash-accurate parsing ──────────────────────────────────────────────────
@dataclass
class _Cmd:
    words: list[str]                 # argv after quote removal, as bash will pass it (best effort)
    dyn: list[bool]                  # per word: bash fills part of it in at run time ($X, $(…), `…`)
    redirs: list[tuple[str, str]]    # (operator, target)
    sep: str = ";"                   # operator before this command: ";", "&&", "||", "|", "&", "(" …


@dataclass
class _Parsed:
    cmds: list[_Cmd]
    subs: list[str] = field(default_factory=list)  # inner text of $(…), `…`, <(…), >(…)
    dynamic: bool = False                           # any expansion at all, quoted or not
    ansi_c: bool = False                            # $'…' quoting was used


_CONTROL_OPS = (";;", "&&", "||", "|&", ";", "&", "|", "(", ")")
_REDIR_OPS = ("&>>", "&>", "<<<", "<<-", "<<", "<>", ">>", ">|", ">&", "<&", ">", "<")
_ALL_OPS = sorted(_CONTROL_OPS + _REDIR_OPS, key=len, reverse=True)
_ANSI = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t",
         "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?"}
_VAR_START = re.compile(r"[A-Za-z0-9_{@*#?$!-]")


def _ansi_c(s: str) -> str:
    """Decode bash $'…' escapes: \\n \\t \\xHH \\uHHHH \\NNN \\cX …"""
    out, i = [], 0
    while i < len(s):
        if s[i] != "\\" or i + 1 >= len(s):
            out.append(s[i])
            i += 1
            continue
        n = s[i + 1]
        if n in _ANSI:
            out.append(_ANSI[n])
            i += 2
        elif n in "xuU":
            m = re.match(r"[0-9a-fA-F]{1,%d}" % {"x": 2, "u": 4, "U": 8}[n], s[i + 2:])
            if m:
                try:
                    out.append(chr(int(m.group(), 16)))
                except (ValueError, OverflowError):
                    pass
                i += 2 + len(m.group())
            else:
                out.append("\\" + n)
                i += 2
        elif n in "01234567":
            m = re.match(r"[0-7]{1,3}", s[i + 1:])
            out.append(chr(int(m.group(), 8) & 0xFF))
            i += 1 + len(m.group())
        elif n == "c" and i + 2 < len(s):
            out.append(chr(ord(s[i + 2]) & 0x1F))
            i += 3
        else:
            out.append("\\" + n)
            i += 2
    return "".join(out)


def _skip_sub(cmd: str, i: int) -> int:
    """cmd[i] opens `…`, or cmd[i+1] is the '(' of $( <( >( . -> index after its end, or -1."""
    n = len(cmd)
    if cmd[i] == "`":
        j = i + 1
        while j < n:
            if cmd[j] == "\\":
                j += 2
                continue
            if cmd[j] == "`":
                return j + 1
            j += 1
        return -1
    depth, j = 0, i + 1
    while j < n:
        c = cmd[j]
        if c == "\\":
            j += 2
            continue
        if c == "'":
            k = cmd.find("'", j + 1)
            if k == -1:
                return -1
            j = k + 1
            continue
        if c == '"':
            k = j + 1
            while k < n and cmd[k] != '"':
                k += 2 if cmd[k] == "\\" else 1
            if k >= n:
                return -1
            j = k + 1
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return j + 1
        j += 1
    return -1


def _parse(cmd: str) -> _Parsed | None:
    """Split a command line the way bash does. None if it would not parse (unbalanced quotes…)."""
    toks: list[tuple[str, str, bool]] = []  # ("w"|"c"|"r", text, dynamic)
    subs: list[str] = []
    any_dyn = ansi = False
    buf: list[str] = []
    dyn = inword = False
    i, n = 0, len(cmd)

    def flush() -> None:
        nonlocal buf, dyn, inword
        if inword:
            toks.append(("w", "".join(buf), dyn))
        buf, dyn, inword = [], False, False

    while i < n:
        c = cmd[i]
        if c in " \t\r":
            flush()
            i += 1
            continue
        if c == "\n":
            flush()
            toks.append(("c", ";", False))
            i += 1
            continue
        if c == "\\":
            if i + 1 < n and cmd[i + 1] == "\n":  # line continuation
                i += 2
                continue
            if i + 1 < n:
                buf.append(cmd[i + 1])
                inword = True
            i += 2
            continue
        if c == "'":
            j = cmd.find("'", i + 1)
            if j == -1:
                return None
            buf.append(cmd[i + 1:j])
            inword = True
            i = j + 1
            continue
        if cmd.startswith("$'", i):
            j = i + 2
            while j < n and cmd[j] != "'":
                j += 2 if cmd[j] == "\\" else 1
            if j >= n:
                return None
            buf.append(_ansi_c(cmd[i + 2:j]))
            inword = ansi = True
            i = j + 1
            continue
        if c == '"':
            j = i + 1
            while j < n and cmd[j] != '"':
                d = cmd[j]
                if d == "\\" and j + 1 < n:
                    if cmd[j + 1] in '$`"\\':
                        buf.append(cmd[j + 1])
                    elif cmd[j + 1] != "\n":
                        buf.append(cmd[j:j + 2])
                    j += 2
                    continue
                if d == "`" or cmd.startswith("$(", j):
                    end = _skip_sub(cmd, j)
                    if end == -1:
                        return None
                    subs.append(cmd[j + 1:end - 1] if d == "`" else cmd[j + 2:end - 1])
                    buf.append(cmd[j:end])
                    dyn = any_dyn = True
                    j = end
                    continue
                if d == "$" and j + 1 < n and _VAR_START.match(cmd[j + 1]):
                    dyn = any_dyn = True
                buf.append(d)
                j += 1
            if j >= n:
                return None
            inword = True
            i = j + 1
            continue
        if c == "`" or cmd.startswith("$(", i) or (c in "<>" and cmd.startswith("(", i + 1)):
            end = _skip_sub(cmd, i)
            if end == -1:
                return None
            subs.append(cmd[i + 1:end - 1] if c == "`" else cmd[i + 2:end - 1])
            buf.append(cmd[i:end])
            dyn = any_dyn = inword = True
            i = end
            continue
        if c == "$" and i + 1 < n and _VAR_START.match(cmd[i + 1]):
            dyn = any_dyn = inword = True
            buf.append(c)
            i += 1
            continue
        op = next((o for o in _ALL_OPS if cmd.startswith(o, i)), None)
        if op:
            if op in _REDIR_OPS and inword and not dyn and "".join(buf).isdigit():
                fd = "".join(buf)  # `2>` `2>&1`: the digits belong to the operator
                buf, inword = [], False
                toks.append(("r", fd + op, False))
            else:
                flush()
                toks.append(("r" if op in _REDIR_OPS else "c", op, False))
            i += len(op)
            continue
        buf.append(c)
        inword = True
        i += 1
    flush()

    cmds: list[_Cmd] = []
    words: list[str] = []
    dyns: list[bool] = []
    redirs: list[tuple[str, str]] = []
    sep = ";"
    k = 0
    while k < len(toks):
        kind, text, d = toks[k]
        if kind == "c":
            if words or redirs:
                cmds.append(_Cmd(words, dyns, redirs, sep))
            words, dyns, redirs, sep = [], [], [], text
        elif kind == "r":
            if k + 1 >= len(toks) or toks[k + 1][0] != "w":
                return None  # a redirection with no target
            redirs.append((text, toks[k + 1][1]))
            k += 2
            continue
        else:
            words.append(text)
            dyns.append(d)
        k += 1
    if words or redirs:
        cmds.append(_Cmd(words, dyns, redirs, sep))
    return _Parsed(cmds, subs, any_dyn, ansi)


def _quote(words: list[str]) -> str:
    return " ".join(shlex.quote(w) for w in words)


# ── wrappers: sudo, env, timeout, … ─────────────────────────────────────────
_RO_WRAPPERS = {"sudo", "nice", "ionice", "env", "timeout", "command"}
# in full mode these run their arguments as a command too
_ALL_WRAPPERS = _RO_WRAPPERS | {"exec", "nohup", "setsid", "stdbuf", "builtin", "chrt", "taskset", "doas", "flock", "watch"}
_RESERVED = {"!", "{", "}", "if", "then", "else", "elif", "fi", "do", "done", "while", "until", "time"}
_WRAPPER_VALUE_OPTS = {
    "sudo": {"-u", "-g", "-C", "-h", "-p", "-r", "-t", "-T", "-U", "--user", "--group"},
    "doas": {"-u", "-C"},
    "env": {"-u", "--unset"},
    "timeout": {"-s", "-k", "--signal", "--kill-after"},
    "nice": {"-n", "--adjustment"},
    "ionice": {"-c", "-n", "--class", "--classdata"},
    "stdbuf": {"-i", "-o", "-e", "--input", "--output", "--error"},
    "chrt": {"-T", "-P", "-D"},
    "flock": {"-w", "-E", "--timeout", "--conflict-exit-code"},
    "watch": {"-n", "--interval", "-d"},
}
# options that turn a harmless wrapper into something else: a shell, a chdir, an editor, …
_WRAPPER_BAD_OPTS = {
    "env": ("-S", "--split-string", "-C", "--chdir", "-a", "--argv0"),
    "sudo": ("-s", "--shell", "-i", "--login", "-e", "--edit", "-D", "--chdir", "-b", "--background", "-R", "--chroot"),
    "doas": ("-s",),
    "ionice": ("-p", "--pid", "-P", "--pgid", "-u", "--uid"),
}


def _opt_hits(a: str, opts) -> bool:
    """Does option `a` (`--x`, `--x=v`, `-abc`, `-Cdir`) stand for any of `opts`? getopt_long
    accepts any unambiguous prefix of a long option, so `--in-pl` is `--in-place`."""
    if a.startswith("--"):
        name = a.split("=", 1)[0]
        return len(name) > 2 and any(o.startswith("--") and o.startswith(name) for o in opts)
    if a.startswith("-") and len(a) > 1:
        return any(o.startswith("-") and not o.startswith("--") and o[1] in a[1:] for o in opts if len(o) == 2)
    return False


def _unwrap(words: list[str], ro: bool, problems: list[str] | None = None, assigns: list[str] | None = None) -> list[str]:
    """Strip reserved words, VAR=value prefixes and wrapper commands, leaving the real command."""
    wrappers = _RO_WRAPPERS if ro else _ALL_WRAPPERS
    w = list(words)
    while w:
        head = w[0]
        if head in _RESERVED:
            w = w[1:]
            continue
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", head):
            if assigns is not None:
                assigns.append(head)
            w = w[1:]
            continue
        base = posixpath.basename(head)
        if base not in wrappers or len(w) < 2:
            break
        w = w[1:]
        vals = _WRAPPER_VALUE_OPTS.get(base, set())
        bad = _WRAPPER_BAD_OPTS.get(base, ())
        while w and w[0].startswith("-") and w[0] != "-":
            a = w.pop(0)
            if a == "--":
                break
            if bad and _opt_hits(a, bad) and problems is not None:
                problems.append(f"'{base} {a}' runs something other than the command it wraps")
            if a in vals and w:
                w.pop(0)
        if base == "timeout" and w and re.match(r"^\d+(?:\.\d+)?[smhd]?$", w[0]):
            w = w[1:]
        if base == "flock" and w:
            w = w[1:]  # the lock file
        if base == "chrt" and w and w[0].isdigit():
            w = w[1:]
        if base == "taskset" and w:
            w = w[1:]  # the cpu mask
    return w


# ── secret paths ────────────────────────────────────────────────────────────
_SECRET_PATHS = [
    r"^/etc/warden/", r"warden\.env$", r"^/etc/g?shadow-?$", r"^/etc/ssh/ssh_host_\w+_key$", r"/id_(?:rsa|ed25519|ecdsa|dsa)$",
    r"^/etc/letsencrypt/(?:live|archive)/.*privkey\d*\.pem$", r"^/etc/letsencrypt/(?:keys|accounts)/",
    r"^/etc/ssl/private/", r"\.key$", r"\.p12$", r"\.pfx$", r"\.keytab$", r"^/root/\.gnupg/",
    r"/\.aws/credentials$", r"/\.docker/config\.json$", r"^/var/lib/warden/", r"/\.kube/config$", r"/\.git-credentials$",
    r"(?:^|/)\.env(?:\.(?!example$|sample$|template$|dist$)[\w-]+)?$", r"/\.pgpass$", r"/\.my\.cnf$", r"/\.netrc$",
    r"/\.gnupg/", r"/\.ssh/id_\w+$", r"/\.subversion/auth/", r"/credentials\.json$", r"^/etc/mysql/debian\.cnf$",
    r"^/etc/postfix/sasl_passwd", r"^/etc/wireguard/", r"^/etc/NetworkManager/system-connections/", r"^/run/secrets/",
    r"^/var/lib/docker/containers/[^/]+/config\.v2\.json$",
    # another process's memory, environment, open files, root and cwd — /proc/1/root/etc/shadow
    # is /etc/shadow, and /proc/<warden>/mem holds the API key
    r"^/proc/[^/]+/(?:task/[^/]+/)?(?:environ|mem|root|cwd|fd|map_files|pagemap)(?:/|$)", r"^/proc/kcore$",
    # raw memory and block devices: reading them reads every file on the disk
    r"^/dev/(?:mem|kmem|port|sd[a-z]|nvme\d|vd[a-z]|xvd[a-z]|hd[a-z]|mmcblk\d|md\d|dm-\d|mapper/|loop\d|disk/|root$)",
]
_SECRET_PATHS_RE = [re.compile(rx) for rx in _SECRET_PATHS]
# Directories whose contents are secret as a whole: naming one is refused.
_SECRET_DIRS = ("/etc/warden/", "/etc/ssl/private/", "/root/.gnupg/", "/var/lib/warden/",
                "/etc/letsencrypt/keys/", "/etc/letsencrypt/accounts/", "/run/secrets/", "/etc/wireguard/")
# Directories that *contain* secrets somewhere below. A recursive read (grep -r) may not start in,
# or above, any of them in read-only mode; single files inside them are judged one by one.
_RECURSION_FORBIDDEN = _SECRET_DIRS + (
    "/etc/ssh/", "/etc/letsencrypt/", "/etc/mysql/", "/root/", "/home/", "/srv/", "/var/www/", "/opt/",
    "/proc/", "/dev/", "/run/", "/etc/postfix/", "/var/lib/docker/",
)
# Readable despite matching a rule above: the agent's own notes, and public package-signing keys
# (which end in .key but are not credentials).
_READABLE_EXCEPTIONS = (
    "/var/lib/warden/notes/", "/etc/apt/keyrings/", "/usr/share/keyrings/", "/etc/apt/trusted.gpg.d/",
)
# concrete files used to test whether a glob pattern could name a secret
_SECRET_LITERALS = (
    "/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/warden/warden.env", "/root/.pgpass",
    "/root/.my.cnf", "/root/.netrc", "/root/.aws/credentials", "/root/.ssh/id_rsa", "/root/.ssh/id_ed25519",
    "/etc/ssh/ssh_host_rsa_key", "/etc/ssh/ssh_host_ed25519_key", "/etc/ssl/private/server.key",
    "/etc/mysql/debian.cnf",
)
# cloud instance metadata hands out credentials to anything that asks
_METADATA_HOSTS = {"169.254.169.254", "fd00:ec2::254", "metadata.google.internal", "metadata", "100.100.100.200"}
# Commands that report on a file — existence, name, size, hash, permissions — without its contents.
_METADATA_BINS = {
    "ls", "dir", "stat", "file", "namei", "readlink", "realpath", "basename", "dirname", "find",
    "test", "[", "getfacl", "lsattr", "getcap", "du", "df", "tree", "which", "whereis", "type",
    "command", "echo", "printf", "wc", "sha256sum", "sha512sum", "md5sum", "b2sum", "sha1sum", "cksum",
    "chmod", "chown", "chgrp", "smartctl", "blkid", "lsblk", "mdadm", "findmnt", "swapon", "pvs", "vgs",
    "lvs", "zpool", "zfs", "touch",
}
_SECRET_REASON = "credentials/private keys must never be sent to the LLM"


def _deglob(tok: str) -> list[str]:
    """Literal forms the shell could expand a word into — enough to see through `/etc/shado[w]`,
    `/etc/warden/*` and `/etc/{shadow,}` (util.run uses bash, so brace expansion applies)."""
    out = [tok]
    for _ in range(3):
        grown = []
        for t in out:
            m = re.search(r"\{([^{}]*,[^{}]*)\}", t)
            if m:
                grown += [t[: m.start()] + alt + t[m.end():] for alt in m.group(1).split(",")[:8]]
        if not grown:
            break
        out += grown
    for t in list(out):
        if "[" in t:
            out.append(re.sub(r"\[!?\^?([^]]*)\]", lambda m: (m.group(1) or "")[:1], t))
        if "*" in t or "?" in t:
            out.append(re.split(r"[*?]", t)[0])  # the directory the wildcard sits in
    return [t for t in out if t][:64]


_RECURSIVE_R = {"grep", "egrep", "fgrep", "rgrep", "zgrep", "diff", "cp", "rsync", "scp", "zip", "chmod", "chown",
                "chgrp", "ls", "tree", "du"}


def _recursive(args: list[str], binary: str = "grep") -> bool:
    if binary not in _RECURSIVE_R:
        return False
    for i, a in enumerate(args):
        if a in ("--recursive", "--dereference-recursive", "-r", "-R"):
            return True
        if a.startswith("--") and len(a.split("=")[0]) > 2:
            name, _, val = a.partition("=")
            if "--directories".startswith(name) and (val == "recurse" or (not val and args[i + 1:i + 2] == ["recurse"])):
                return True  # grep --directories=recurse / -d recurse
            if "--recursive".startswith(name) or "--dereference-recursive".startswith(name):
                return True
            continue
        if re.match(r"^-[A-Za-z]*[rR]", a):
            return True
        if re.match(r"^-[A-Za-z]*d(?:recurse)?$", a) and (a.endswith("recurse") or args[i + 1:i + 2] == ["recurse"]):
            return True
    return False


def _path_pieces(a: str) -> list[str]:
    """The paths an argument could make a program open: the argument itself, a path inside an
    option value or assignment (`--file=/x`, `-d@/x`, `f=/x`), or a file:// URL."""
    m = re.match(r"^([A-Za-z][\w+.-]*):(.*)$", a)
    if m and m.group(1).lower() not in ("c", "d"):  # not a Windows drive letter in the tests
        scheme, rest = m.group(1).lower(), m.group(2)
        if scheme == "file":
            path = re.sub(r"^//[^/]*", "", rest)  # file:///x, file://localhost/x, file:/x
            return [urllib.parse.unquote(path)]
        if rest.startswith("//"):
            host = urllib.parse.urlsplit(a).hostname or ""
            return ["\x00metadata"] if host.lower().strip("[]") in _METADATA_HOSTS else []
    out = [] if a.startswith("-") else [a]
    e = re.search(r"(?:^-[^=@]*@|^@|=)((?:\.{0,2}/|~)\S*)", a)
    if e:
        out.append(e.group(1))
    return out


_PROC_LINK = re.compile(r"/proc/[^/]+/(?:task/[^/]+/)?(?:root|cwd|fd|map_files)/")


def _piece_is_secret(piece: str, cwd: str, recursive: bool) -> bool:
    if piece == "\x00metadata":
        return True
    # /proc/<pid>/cwd/../../etc is wherever that process happens to be, not /proc/etc: a lexical
    # `..` cannot be trusted past one of these links, so anything reached through one is refused
    if _PROC_LINK.search(posixpath.join(cwd, piece) + "/"):
        return True
    if any(ch in piece for ch in "*?["):
        pat = canonical_path(piece, cwd)
        if any(fnmatch.fnmatchcase(lit, pat) for lit in _SECRET_LITERALS):
            return True
    for cand in _deglob(piece):
        p = canonical_path(cand, cwd)
        if not p or p.startswith(_READABLE_EXCEPTIONS):
            continue
        if is_secret_path(p):
            return True
        here = p.rstrip("/") + "/"
        if any(here.startswith(d) for d in _SECRET_DIRS):
            return True
        if recursive and any(d.startswith(here) or here.startswith(d) for d in _RECURSION_FORBIDDEN):
            return True
    return False


def names_secret(binary: str, args: list[str], cwd: str = DAEMON_CWD, strict: bool = True) -> str | None:
    """-> the argument that makes `binary` read a secret, or None. Path-based, so it sees through
    any verb. `strict` (read-only mode) also refuses recursive reads that would reach one."""
    if binary in _METADATA_BINS:
        return None
    recursive = strict and _recursive(args, binary or "grep")
    for a in args:
        if a and any(_piece_is_secret(p, cwd, recursive) for p in _path_pieces(a)):
            return a
    return None


# ── read-only classification (the allowlist) ───────────────────────────────
READ_ONLY_BINS = {
    "cat", "tac", "head", "tail", "less", "more", "grep", "egrep", "fgrep", "zgrep", "zcat", "bzcat", "xzcat", "zless",
    "sort", "uniq", "wc", "cut", "tr", "column", "nl", "rev", "comm", "diff", "cmp", "paste", "join", "fold", "fmt", "expand",
    "ls", "dir", "tree", "stat", "file", "readlink", "realpath", "basename", "dirname", "namei", "du", "df", "findmnt",
    "lsblk", "blkid", "free", "uptime", "w", "who", "whoami", "users", "last", "lastb", "lastlog", "id", "groups", "getent",
    "ps", "pgrep", "pstree", "top", "ss", "netstat", "lsof", "uname", "arch", "nproc", "lscpu", "lspci", "lsusb", "lsmod",
    "modinfo", "dmidecode", "vmstat", "iostat", "mpstat", "pidstat", "sar", "date", "cal", "md5sum", "sha1sum", "sha256sum",
    "sha512sum", "b2sum", "cksum", "strings", "od", "xxd", "hexdump", "jq", "base64", "seq", "which", "whereis", "type",
    "command", "printenv", "locale", "getfacl", "lsattr", "getcap", "aa-status", "apparmor_status", "debsums", "chkrootkit",
    "ausearch", "aureport", "utmpdump", "systemd-analyze", "systemd-detect-virt", "systemd-cgls", "lsns", "test", "[",
    "echo", "printf", "true", "false", "sleep", "dig", "host", "nslookup", "tracepath", "traceroute", "awk", "gawk", "mawk",
    "sed", "find", "journalctl", "dmesg", "ip", "nft", "iptables", "ip6tables", "iptables-save", "ip6tables-save", "ufw",
    "sysctl", "systemctl", "apt", "apt-cache", "apt-get", "dpkg", "dpkg-query", "docker", "hostnamectl", "timedatectl",
    "loginctl", "resolvectl", "networkctl", "smartctl", "lynis", "crontab", "faillock", "passwd", "chage", "openssl", "curl",
    "sshd", "nginx", "apache2ctl", "visudo", "fail2ban-client", "certbot", "snap", "conntrack", "ethtool", "ping", "tcpdump",
    "needrestart", "rkhunter", "hostname", "env", "timeout", "nice", "ionice", "sudo", "update-alternatives", "mokutil",
    "unattended-upgrade", "pro", "ubuntu-security-status", "landscape-sysinfo", "lsb_release", "cloud-init", "zpool", "zfs",
    "mdadm", "pvs", "vgs", "lvs", "swapon", "numfmt", "xargs",
}  # not ldd: it can execute the program it is pointed at

# binaries whose FIRST argument must be one of these (dpkg & co: the very first word; others: the
# first positional)
_FIRST_ARG_ONLY = {
    "systemctl": {"status", "show", "list-units", "list-unit-files", "list-timers", "list-sockets", "list-dependencies",
                  "is-active", "is-enabled", "is-failed", "is-system-running", "cat", "get-default", "list-jobs", "list-machines"},
    "apt": {"list", "show", "policy", "search", "changelog", "depends", "rdepends"},
    "dpkg": {"-l", "-L", "-s", "-S", "-p", "-V", "--verify", "--get-selections", "--list", "--status", "--listfiles",
             "--search", "--audit", "-C", "--print-architecture", "--compare-versions"},
    "nft": {"list"},
    "ufw": {"status", "show", "app", "version"},
    "docker": {"ps", "logs", "images", "stats", "info", "version", "top", "port", "diff", "compose", "container", "network", "volume", "system"},
    "hostnamectl": {"status", "show", "hostname"},
    "timedatectl": {"status", "show", "show-timesync", "timesync-status", "list-timezones"},
    "loginctl": {"list-sessions", "list-users", "show-session", "show-user", "session-status", "user-status", "list-seats"},
    "resolvectl": {"status", "query", "statistics", "dns", "domain"},
    "networkctl": {"status", "list", "lldp"},
    "fail2ban-client": {"status", "get", "ping", "version", "banned"},
    "certbot": {"certificates"},
    "snap": {"list", "info", "changes", "services", "version", "warnings"},
    "crontab": {"-l"},
    "passwd": {"-S"},
    "chage": {"-l"},
    "openssl": {"x509", "s_client", "version", "verify", "crl", "ciphers", "list"},
    "conntrack": {"-L", "-C", "-S", "--dump", "--count", "--stats"},
    "update-alternatives": {"--display", "--query", "--list", "--get-selections"},
    "visudo": {"-c"},
    "pro": {"status", "security-status", "version"},
    "cloud-init": {"status", "analyze"},  # not `query`: it prints user-data, which often holds secrets
    "zpool": {"status", "list", "iostat"},
    "zfs": {"list", "get"},
    "mdadm": {"--detail", "-D", "--examine", "-E", "--query", "-Q"},
    "mokutil": {"--sb-state", "--list-enrolled", "--list-new", "--list-delete", "--pk", "--kek", "--db", "--dbx",
                "--version", "-l", "-N", "-D", "--test-key", "-t"},
}
_FIRST_WORD_ONLY = {"dpkg", "crontab", "passwd", "chage", "conntrack", "update-alternatives", "visudo", "mdadm", "mokutil"}
_ANY_ARG_DENY = {
    "journalctl": ("--vacuum-size", "--vacuum-time", "--vacuum-files", "--rotate", "--flush", "--sync", "--relinquish-var",
                   "--smart-relinquish-var", "--setup-keys", "--update-catalog"),
    "sed": ("-i", "--in-place"),
    "find": ("-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls"),
    "sysctl": ("-w", "--write", "-p", "--load", "--system"),
    "dmesg": ("-C", "-c", "--clear", "--read-clear", "-n", "--console-level", "-D", "-E", "--console-off", "--console-on"),
    "ip": ("add", "del", "delete", "set", "flush", "change", "replace", "append", "prepend", "exec", "save", "restore",
           "-force"),
    "iptables": ("-A", "-I", "-D", "-F", "-X", "-P", "-N", "-R", "-Z", "-E", "--append", "--insert", "--delete", "--flush",
                 "--policy", "--new-chain", "--replace", "--zero", "--delete-chain", "--rename-chain"),
    "iptables-save": ("-f", "--file"),
    "smartctl": ("-s", "-t", "--test", "--set", "-o", "-S", "-X", "--abort"),
    "tcpdump": ("-w", "-W", "-z"),
    "ethtool": ("-s", "-K", "-G", "-A", "-C", "-L", "-E", "-f", "--change", "--set", "--flash", "-r", "--reset"),
    "rkhunter": ("--update", "--propupd", "--versioncheck"),
    "openssl": ("-out", "genrsa", "genpkey", "req"),
    "hostname": ("-F", "--file", "-b"),
    "docker": ("rm", "rmi", "kill", "stop", "restart", "exec", "run", "up", "down", "prune", "pull", "push", "create",
               "start", "pause", "unpause", "update", "cp", "build", "buildx", "connect", "disconnect", "scale",
               "commit", "save", "load", "import", "export", "tag", "login", "logout", "attach", "rename", "swarm",
               "deploy", "init", "apply", "wait", "inspect", "config"),  # inspect/config print container secrets
    "lynis": ("update", "upload", "--upload", "configure"),
    "apt-get": ("clean", "autoclean", "update", "source", "download", "-o", "--option", "-c", "--config-file"),
    "apt": ("-o", "--option", "-c", "--config-file"),
    "sort": ("-o", "--output", "--files0-from", "--compress-program"),
    "tree": ("-o", "--output"),
    "dmidecode": ("--dump-bin",),
    "systemd-analyze": ("cat-config",),
    "getent": ("shadow", "gshadow"),
    "faillock": ("--reset",),
    "awk": ("-f", "--file", "-E", "--exec", "-i", "--include", "-l", "--load"),
    "xargs": (),
    "sshd": (),
    "nginx": ("-s",),
    "apache2ctl": ("start", "stop", "restart", "graceful", "graceful-stop"),
    "needrestart": ("-r", "a", "-ra"),
    "zpool": (), "zfs": (), "mdadm": (),
}
for _b in ("ip6tables",):
    _ANY_ARG_DENY[_b] = _ANY_ARG_DENY["iptables"]
_ANY_ARG_DENY["ip6tables-save"] = _ANY_ARG_DENY["iptables-save"]
_ANY_ARG_DENY["gawk"] = _ANY_ARG_DENY["mawk"] = _ANY_ARG_DENY["awk"]
_REQUIRES_ANY = {
    "apt-get": ("-s", "--simulate", "--just-print", "--dry-run", "--recon", "--no-act"),
    "sshd": ("-T", "-t", "-V"),
    "nginx": ("-t", "-T", "-v", "-V"),
    "apache2ctl": ("-t", "-S", "-M", "configtest", "-V", "-v"),
    "iptables": ("-L", "-S", "--list", "--list-rules", "-C", "--check"),
    "ip6tables": ("-L", "-S", "--list", "--list-rules", "-C", "--check"),
    "needrestart": ("-b",),
    "tcpdump": ("-c",),
    "unattended-upgrade": ("--dry-run",),
}
# No content readers here: xargs gets its paths on stdin, where no guard can see them. Only
# consumers that report metadata about a file are safe; their own arguments are checked too.
_SAFE_XARGS_TARGETS = {"ls", "stat", "sha256sum", "md5sum", "sha1sum", "sha512sum", "file", "wc", "dpkg",
                       "readlink", "realpath", "getcap", "lsattr", "du", "basename", "dirname", "echo"}
# GNU xargs options that take a SEPARATE value. -i/-e/-l/--replace/--eof/--max-lines only take an
# attached one (`-i{}`), so they must not swallow the next word.
_XARGS_VALUE_OPTS = {"-I", "-E", "-n", "-L", "-P", "-s", "-d", "-a", "--max-args", "--max-procs", "--max-chars",
                     "--delimiter", "--arg-file", "--process-slot-var"}
_SED_LONG_OK = ("--quiet", "--silent", "--regexp-extended", "--null-data", "--zero-terminated", "--posix", "--debug",
                "--sandbox", "--unbuffered", "--separate", "--line-length", "--expression")
_CURL_OK_SHORT = set("sSfLIkivq46#")      # flags with no value
_CURL_VALUE_SHORT = set("mwAHxroeE")       # take a value; -o only to /dev/null, -X only GET/HEAD
_CURL_OK_LONG = {"--silent", "--show-error", "--fail", "--fail-with-body", "--location", "--head", "--insecure",
                 "--include", "--verbose", "--compressed", "--max-time", "--connect-timeout", "--write-out",
                 "--user-agent", "--header", "--retry", "--retry-delay", "--retry-max-time", "--resolve", "--http1.1",
                 "--http2", "--tlsv1.2", "--tlsv1.3", "--tls-max", "--cacert", "--capath", "--output", "--request",
                 "--ipv4", "--ipv6", "--no-progress-meter", "--range", "--referer", "--max-redirs", "--proto",
                 "--proto-redir", "--noproxy", "--connect-to", "--cert-status", "--pinnedpubkey"}
_SYSTEM_BIN_DIRS = ("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/local/bin/", "/usr/local/sbin/", "/snap/bin/")
_SAFE_ASSIGNMENTS = re.compile(r"^(?:LC_[A-Z_]+|LANG|LANGUAGE|TZ|COLUMNS|LINES|TERM|NO_COLOR|GREP_COLORS|POSIXLY_CORRECT)=")


def _xargs_split(args: list[str]) -> tuple[list[str], list[str]]:
    """-> (xargs' own options, the command it runs with its arguments)."""
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            return args[:i], args[i + 1:]
        if not a.startswith("-") or a == "-":
            return args[:i], args[i:]
        i += 2 if a in _XARGS_VALUE_OPTS else 1
    return args, []


def _sed_scripts(args: list[str]) -> list[str]:
    """Every sed script on the command line, in all the spellings of -e."""
    out, expect = [], False
    for a in args:
        if expect:
            out.append(a)
            expect = False
            continue
        if a in ("-e", "--expression") or re.match(r"^-[a-zA-Z]*e$", a):
            expect = True
        elif a.startswith("--expression="):
            out.append(a.split("=", 1)[1])
        elif re.match(r"^-[a-zA-Z]*e.", a):
            out.append(re.sub(r"^-[a-zA-Z]*e", "", a))
    if not out:
        out = [a for a in args if not a.startswith("-")][:1]
    return out


def _sed_commands(sc: str) -> str:
    """The sed script with /addresses/ and s///, y/// text removed, leaving the command letters."""
    out: list[str] = []
    i, n = 0, len(sc)
    while i < n:
        c = sc[i]
        if c == "\\" and i + 1 < n:
            i += 2
            continue
        if c == "/":  # /regex/ address
            i += 1
            while i < n and sc[i] != "/":
                i += 2 if sc[i] == "\\" else 1
            i += 1
            continue
        if c in "sy" and i + 1 < n and not sc[i + 1].isalnum() and sc[i + 1] not in " \t;}\\":
            delim, fields = sc[i + 1], 0
            i += 2
            while i < n and fields < 2:
                if sc[i] == "\\":
                    i += 2
                    continue
                if sc[i] == delim:
                    fields += 1
                i += 1
            out.append(c)
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _awk_problem(prog: str) -> str | None:
    """awk is a programming language: refuse anything that runs commands, opens files or
    rewrites its own argument list. String literals are blanked first so `print "a|b"` is fine."""
    code = re.sub(r'"(?:[^"\\]|\\.)*"', '""', prog)
    if re.search(r"\bsystem\s*\(|\|&|\bclose\s*\(|\bENVIRON\b|\bARGV\b|\bPROCINFO\b|@include|@load|\bfflush\s*\(\s*\"", code):
        return "awk program runs commands or reaches outside its input"
    if re.search(r"\bgetline\b[^;{}\n]*<|\|\s*getline\b", code):
        return "awk program reads other files or command output"
    if re.search(r"\b(?:print|printf)\b[^;{}\n]*(?:>|\|)", code):  # print > file, print | "cmd" / | var
        return "awk program writes files or pipes into a command"
    return None


def _curl_problem(args: list[str]) -> str | None:
    i = 0
    while i < len(args):
        a = args[i]
        if not a.startswith("-") or a == "-":
            if not re.match(r"^https?://", a, re.I):
                return f"curl may only fetch http(s) URLs in read-only mode, not {a[:60]!r}"
            i += 1
            continue
        if a.startswith("--"):
            name, eq, val = a.partition("=")
            if name not in _CURL_OK_LONG:
                return f"curl {name} is not allowed in read-only mode"
            if not eq and name in ("--max-time", "--connect-timeout", "--write-out", "--user-agent", "--header",
                                   "--retry", "--retry-delay", "--retry-max-time", "--resolve", "--tls-max",
                                   "--cacert", "--capath", "--output", "--request", "--range", "--referer",
                                   "--max-redirs", "--proto", "--proto-redir", "--noproxy", "--connect-to",
                                   "--pinnedpubkey"):
                val = args[i + 1] if i + 1 < len(args) else ""
                i += 1
            if (name == "--output" and val != "/dev/null") or (name == "--request" and val.upper() not in ("GET", "HEAD")):
                return f"curl {name} {val} writes a file or changes the request in read-only mode"
            if val.startswith("@"):
                return f"curl {name} @file reads a local file into the request"
            i += 1
            continue
        flags = a[1:]
        for j, ch in enumerate(flags):
            if ch in _CURL_OK_SHORT:
                continue
            if ch in _CURL_VALUE_SHORT:
                val = flags[j + 1:] or (args[i + 1] if i + 1 < len(args) else "")
                if not flags[j + 1:]:
                    i += 1
                if (ch == "o" and val != "/dev/null") or (ch == "X" and val.upper() not in ("GET", "HEAD")):
                    return f"curl -{ch} {val} writes a file or changes the request in read-only mode"
                if val.startswith("@"):
                    return f"curl -{ch} @file reads a local file into the request"
                break
            return f"curl -{ch} is not allowed in read-only mode"
        i += 1
    return None


def _ro_command(words: list[str], depth: int = 0) -> tuple[bool, str]:
    """Is one simple command (argv) read-only? The allowlist proper."""
    problems: list[str] = []
    assigns: list[str] = []
    toks = _unwrap(words, ro=True, problems=problems, assigns=assigns)
    if problems:
        return False, problems[0]
    for a in assigns:
        if not _SAFE_ASSIGNMENTS.match(a):
            return False, f"environment assignment '{a.split('=')[0]}=' can change what the command does"
    if not toks:
        return True, ""
    head = toks[0]
    binary = posixpath.basename(head)
    args = toks[1:]
    if "/" in head and not head.startswith(_SYSTEM_BIN_DIRS):
        return False, f"'{head}' is not a binary from a system directory"
    if binary not in READ_ONLY_BINS:
        return False, f"'{binary}' is not on the read-only list"
    secret = names_secret(binary, args, strict=True)
    if secret:
        return False, f"'{secret}' is a credential/private-key path and must never be read"
    if binary in _FIRST_ARG_ONLY:
        if binary in _FIRST_WORD_ONLY:
            if not args or args[0] not in _FIRST_ARG_ONLY[binary]:
                return False, f"'{binary} {args[0] if args else ''}' is not read-only"
        else:
            positional = [a for a in args if not a.startswith("-")]
            if binary == "systemctl" and not positional:
                pass  # bare `systemctl --failed` etc.
            elif not positional or positional[0] not in _FIRST_ARG_ONLY[binary]:
                if not (binary == "ufw" and not positional):
                    return False, f"'{binary} {positional[0] if positional else ''}' is not read-only"
    deny = _ANY_ARG_DENY.get(binary)
    if deny:
        for a in args:
            for d in deny:
                if a == d or (d.startswith("--") and a.startswith(d + "=")) or (d.startswith("--") and a.startswith("--") and _opt_hits(a, (d,))):
                    return False, f"'{binary} {a}' modifies state or reveals secrets"
            if binary == "sed" and re.match(r"^-[a-zA-Z]*i", a):
                return False, "sed -i modifies files"
            if binary == "sort" and re.match(r"^-[a-zA-Z]*o", a):
                return False, "sort -o writes a file"
            if binary == "ip" and re.fullmatch(r"--?b(?:a(?:t(?:ch?)?)?)?", a):
                return False, "ip -batch runs commands from a file"
    if binary in _REQUIRES_ANY and not any(a in _REQUIRES_ANY[binary] for a in args):
        return False, f"'{binary}' only allowed with {'/'.join(_REQUIRES_ANY[binary])}"
    positional = [a for a in args if not a.startswith("-")]
    if binary in ("awk", "gawk", "mawk"):
        why = _awk_problem(" ".join(args))
        if why:
            return False, why
    if binary == "sed":
        for a in args:
            if a.startswith("--") and not any(a == o or a.startswith(o + "=") for o in _SED_LONG_OK):
                return False, f"sed {a} is not allowed in read-only mode"
        for sc in _sed_scripts(args):
            # w/W write a file, r/R read one, e executes a shell command. Strip the addresses and
            # the s///,y/// text first so a `/error/p` regex cannot be mistaken for a command.
            if re.search(r"[wWeRr]", _sed_commands(sc)):
                return False, "sed script writes files or executes"
        if any(re.match(r"^-[a-zA-Z]*f", a) for a in args if not a.startswith("--")):
            return False, "sed -f scripts are not allowed in read-only mode"
    if binary == "curl":
        why = _curl_problem(args)
        if why:
            return False, why
    if binary in ("uniq", "xxd") and len(positional) > 1:
        return False, f"{binary} with a second file name writes to it"
    if binary == "hostname" and positional:
        return False, "hostname <name> changes the hostname"
    if binary == "hostnamectl" and len(positional) > 1:
        return False, "hostnamectl <verb> <value> changes the host"
    if binary == "resolvectl" and positional[:1] in (["dns"], ["domain"]) and len(positional) > 2:
        return False, "resolvectl dns/domain with a value changes DNS settings"
    if binary == "ufw" and positional[:1] == ["app"] and positional[1:2] not in (["list"], ["info"]):
        return False, "only `ufw app list|info` is read-only"
    if binary == "ps" and any(re.fullmatch(r"[a-zA-Z]+", a) and "e" in a and (k == 0 or not args[k - 1].startswith("-"))
                              for k, a in enumerate(args)):
        return False, "ps e shows other processes' environments"
    if binary == "sysctl" and (any("=" in a for a in args) or any(a.startswith(("-p", "--load", "-f", "--system")) for a in args)):
        return False, "sysctl writes or loads settings"
    if binary == "dmesg" and any(re.match(r"^-[a-zA-Z]*[CcDEn]", a) for a in args):
        return False, "dmesg clears or reconfigures the kernel log"
    if binary == "ss" and any(re.match(r"^-[a-zA-Z]*K", a) or _opt_hits(a, ("--kill",)) for a in args):
        return False, "ss -K closes live sockets"
    if binary == "xargs":
        opts, target = _xargs_split(args)
        target = _unwrap(target, ro=True, problems=problems)
        if problems:
            return False, problems[0]
        if not target or posixpath.basename(target[0]) not in _SAFE_XARGS_TARGETS:
            return False, "xargs only allowed with simple read-only targets"
        if depth < 3:
            ok, why = _ro_command(target, depth + 1)  # `xargs dpkg --purge` is not `dpkg -L`
            if not ok:
                return False, why
    if binary == "top" and not any(re.match(r"^-[a-zA-Z]*b", a) for a in args):
        return False, "top requires -b (batch mode)"
    if binary == "ping" and not any(a.startswith("-c") for a in args):
        return False, "ping requires -c"
    return True, ""


def is_read_only(cmd: str) -> Verdict:
    if not cmd or not cmd.strip():
        return Verdict(False, "empty command")
    if "\x00" in cmd:
        return Verdict(False, "NUL byte in command")
    if "\n" in cmd.strip():
        return Verdict(False, "multi-line commands are not allowed in read-only mode")
    parsed = _parse(cmd)
    if parsed is None:
        return Verdict(False, "could not parse command (unbalanced quotes?)")
    if parsed.subs:
        return Verdict(False, "command substitution is not allowed in read-only mode")
    if parsed.dynamic:
        return Verdict(False, "variable expansion is not allowed in read-only mode")
    if parsed.ansi_c:
        return Verdict(False, "$'…' quoting is not allowed in read-only mode")
    for c in parsed.cmds:
        for op, target in c.redirs:
            core = op.lstrip("0123456789")
            if core in (">&", "<&"):
                if not (target.isdigit() or target == "-"):
                    return Verdict(False, "output redirection to a file is not read-only")
                continue
            if core in ("<<", "<<-"):
                return Verdict(False, "heredocs are not allowed in read-only mode")
            if core == "<<<":
                continue  # a here-string is literal text
            if core in ("<", "<>"):
                if core == "<>" or names_secret("cat", [target], strict=True):
                    return Verdict(False, f"'{target}' is a credential/private-key path and must never be read")
                continue
            if target != "/dev/null":  # > >> >| &> &>>
                return Verdict(False, "output redirection to a file is not read-only")
        ok, why = _ro_command(c.words)
        if not ok:
            return Verdict(False, why)
    return Verdict(True)


def safe_unattended(cmd: str) -> Verdict:
    """For commands that run with no LLM review at all — collectors, command triggers and
    test_trigger: read-only AND clear of the denylist."""
    v = is_read_only(cmd)
    return v if not v.allowed else check_command(cmd)


# ── full-mode guardrail (the denylist) ─────────────────────────────────────
_CRITICAL_UNITS = {
    "ssh.service", "sshd.service", "ssh.socket", "warden.service", "systemd-journald.service",
    "systemd-journald.socket", "dbus.service", "dbus.socket",
}
_SYSTEMCTL_WRITE = {
    "stop", "disable", "mask", "kill", "edit", "set-property", "set-environment", "unset-environment",
    "link", "revert", "freeze", "clean", "isolate",
}
_RESTARTS = {"restart", "try-restart", "condrestart", "reload-or-restart", "try-reload-or-restart",
             "reload-or-try-restart", "force-reload"}
# Changing these alters Warden itself or what gets loaded into it: its code, config, unit and
# drop-ins, the dynamic loader, Python start-up hooks. A command that is not read-only and names
# one is refused, as is a redirection into one.
_PROTECTED = [re.compile(rx) for rx in (
    r"^/etc/warden(?:/|$)", r"^/opt/warden(?:/|$)", r"^/(?:etc|run|usr/lib|lib)/systemd/system/warden\.service",
    r"^/run/systemd/system/", r"^/etc/systemd/system\.conf(?:\.d/|$)", r"^/etc/systemd/system/service\.d/",
    r"^/etc/ld\.so\.preload$", r"(?:^|/)(?:site|user)customize\.py$", r"/python3[^/]*/(?:dist|site)-packages/[^/]*\.pth$",
    r"^/proc/sysrq-trigger$", r"^/etc/(?:passwd|shadow|gshadow|group|sudoers)-?$",
)]
_SYS_DIR_SET = {
    "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib32", "/lib64", "/opt",
    "/proc", "/root", "/sbin", "/srv", "/sys", "/usr", "/var",
}
_SYS_PARENTS = {"/usr", "/etc", "/boot", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/var"}
_SYS_CHILD_OK = {"/var/tmp", "/var/cache", "/var/crash", "/var/backups"}
# Consumers that print file contents to stdout (and so back to the LLM). Used for paths that only
# exist at run time — `find … | xargs cat`, `find … -exec cat {} +` — which no argument check sees.
_CONTENT_READERS = {
    "cat", "tac", "head", "tail", "less", "more", "grep", "egrep", "fgrep", "zgrep", "zcat", "bzcat",
    "xzcat", "zless", "strings", "od", "xxd", "hexdump", "base64", "cut", "sort", "uniq", "nl", "rev",
    "paste", "join", "fold", "fmt", "expand", "column", "awk", "gawk", "mawk", "sed", "jq", "tee",
    "cp", "scp", "rsync", "curl", "wget", "dd", "python", "python3", "perl", "ruby", "php", "node",
    "nc", "ncat", "socat", "mail", "sendmail", "tar", "zip", "install", "diff", "cmp", "comm",
}


def _reveals(binary: str, args: list[str]) -> bool:
    """Would this consumer print the contents of the files it is handed?"""
    if binary in ("grep", "egrep", "fgrep", "zgrep") and any(
        re.match(r"^-[a-zA-Z]*[lLcq]", a) or a in ("--files-with-matches", "--files-without-match", "--count", "--quiet", "--silent")
        for a in args
    ):
        return False  # only file names, counts or an exit status
    if binary == "sed" and any(re.match(r"^-[a-zA-Z]*i", a) or a.startswith("--in-place") for a in args):
        return False  # edits in place; nothing goes to stdout
    if binary in ("gzip", "xz", "bzip2", "zstd", "lz4"):
        return any(re.match(r"^-[a-zA-Z]*c", a) or a == "--stdout" for a in args)
    return binary in _CONTENT_READERS


def _consumers(c: _Cmd) -> list[list[str]]:
    """Commands an xargs or find -exec in `c` will run on paths chosen at run time."""
    words = _unwrap(c.words, ro=False)
    if not words:
        return []
    binary, args = posixpath.basename(words[0]), words[1:]
    if binary == "xargs":
        return [_unwrap(_xargs_split(args)[1], ro=False)]
    out = []
    if binary == "find":
        for k, a in enumerate(args):
            if a in ("-exec", "-execdir", "-ok", "-okdir"):
                end = next((j for j in range(k + 1, len(args)) if args[j] in (";", "+")), len(args))
                out.append(_unwrap(args[k + 1:end], ro=False))
    return out


def _search_roots(p: _Parsed, idx: int) -> list[str]:
    """Where the run-time paths handed to command `idx` come from: find's start points, or for
    xargs the paths named upstream in the same pipeline."""
    words = _unwrap(p.cmds[idx].words, ro=False)
    if words and posixpath.basename(words[0]) == "find":
        roots = []
        for a in words[1:]:
            if a.startswith(("-", "(", "!")):
                break
            roots.append(a)
        return roots or ["."]
    roots, j = [], idx
    while j > 0 and p.cmds[j].sep in ("|", "|&"):
        j -= 1
        roots += [w for w in p.cmds[j].words if w.startswith(("/", "~", "."))]
    return roots


def _reaches_secrets(roots: list[str]) -> str | None:
    """A root that is, contains or sits inside somewhere secrets live."""
    for w in roots:
        here = canonical_path(w).rstrip("/") + "/"
        if any(d.startswith(here) or here.startswith(d) for d in _RECURSION_FORBIDDEN):
            return w
    return None


_KILL_PATTERN = re.compile(r"\b(?:warden|sshd?|systemd|journald|dbus(?:-daemon)?|python3?|init)\b")
_STDIN_SHELLS = _SHELLS | {"at", "batch"}


def _critical(unit: str) -> bool:
    full = unit if "." in unit else unit + ".service"
    if any(ch in unit for ch in "*?["):
        return any(fnmatch.fnmatchcase(c, full) or fnmatch.fnmatchcase(c, unit) for c in _CRITICAL_UNITS)
    return full in _CRITICAL_UNITS


def _is_protected(path: str, cwd: str) -> bool:
    return any(rx.search(canonical_path(cand, cwd)) for cand in _deglob(path) for rx in _PROTECTED)


def _system_tree(path: str, cwd: str, children: bool) -> bool:
    for cand in _deglob(path):
        p = canonical_path(cand, cwd)
        if p in _SYS_DIR_SET or (children and posixpath.dirname(p) in _SYS_PARENTS and p not in _SYS_CHILD_OK):
            return True
    return False


def _kill_targets(args: list[str]) -> list[str]:
    pids, i, first = [], 0, True
    while i < len(args):
        a = args[i]
        if a in ("-s", "-n", "--signal"):
            i, first = i + 2, False
            continue
        if a == "--":
            return pids + args[i + 1:]
        if a.startswith("-") and first:  # the signal: -9, -TERM, -l
            i, first = i + 1, False
            continue
        pids.append(a)
        i, first = i + 1, False
    return pids


def _deny_parsed(p: _Parsed, allow_reboot: bool, depth: int) -> str | None:
    """Structural checks on a parsed command line, recursing into everything it would run."""
    if depth > 4:
        return "command nests too deeply to be checked"
    for sub in p.subs:  # $(…) `…` <(…)
        sp = _parse(sub)
        if sp is not None:
            why = _deny_parsed(sp, allow_reboot, depth + 1)
            if why:
                return why
    for k, c in enumerate(p.cmds):
        for target in _consumers(c):
            if target and _reveals(posixpath.basename(target[0]), target[1:]):
                where = _reaches_secrets(_search_roots(p, k))
                if where:
                    return (f"'{posixpath.basename(target[0])}' would print files found at run time under {where}, "
                            f"whose paths cannot be checked against the credential list; name the files explicitly instead")
    cwd, aliases = DAEMON_CWD, {}
    for idx, c in enumerate(p.cmds):
        def path(x: str) -> str:
            cp = canonical_path(x, cwd)
            for link, target in aliases.items():
                if cp == link or cp.startswith(link + "/"):
                    return target + cp[len(link):]
            return x

        problems: list[str] = []
        assigns: list[str] = []
        words = _unwrap(c.words, ro=False, problems=problems, assigns=assigns)
        if problems:
            return problems[0]
        for a in assigns:  # f=/etc/shadow; cat $f   d=/etc/shad; cat ${d}ow
            val = a.split("=", 1)[1]
            if val and (names_secret("", [val], cwd, strict=False)
                        or (val.startswith(("/", "~")) and any(lit.startswith(canonical_path(val, cwd)) for lit in _SECRET_LITERALS)
                            and canonical_path(val, cwd) not in _SYS_DIR_SET)):
                return f"reading {val} ({_SECRET_REASON})"
        for op, target in c.redirs:
            core = op.lstrip("0123456789")
            if core in ("<", "<>") and names_secret("cat", [path(target)], cwd, strict=False):
                return f"reading {target} ({_SECRET_REASON})"
            if ">" in core and core not in (">&",) and _is_protected(path(target), cwd):
                return f"writing {target} would change the system's or Warden's own configuration"
        if not words:
            continue
        binary = posixpath.basename(words[0])
        args = words[1:]
        dyn = c.dyn[len(c.dyn) - len(words):] if len(c.dyn) >= len(words) else [False] * len(words)
        positional = [a for a in args if not a.startswith("-")]
        # the shell's own state: cd and symlinks change what later relative paths name
        if binary in ("cd", "pushd") and c.sep not in ("|", "|&"):
            if positional and not any(dyn[1:]):
                cwd = canonical_path(positional[0], cwd)
            continue
        if binary == "ln" and any(re.match(r"^-[a-zA-Z]*s", a) or a == "--symbolic" for a in args) and len(positional) >= 2:
            aliases[canonical_path(positional[-1], cwd)] = canonical_path(positional[0], cwd)
        resolved = [path(a) if not a.startswith("-") else a for a in args]
        for a, d in zip(args, dyn[1:]):  # cat $(echo /etc/shadow): the path the substitution yields
            if d:
                resolved += re.findall(r"(?:~|/)[^\s'\"`$()|;&<>]*", a)
        # commands that run other commands: check what they would run
        inner = None
        if binary in _SHELLS and "-c" in args:
            k = args.index("-c")
            inner = args[k + 1] if k + 1 < len(args) else ""
        elif binary in ("su", "runuser") and "-c" in args:
            k = args.index("-c")
            inner = args[k + 1] if k + 1 < len(args) else ""
        elif binary == "eval":
            inner = " ".join(args)
        elif binary == "xargs":
            inner = _quote(_xargs_split(args)[1])
        elif binary == "systemd-run":
            rest = list(args)
            while rest and rest[0].startswith("-"):
                o = rest.pop(0)
                if o in ("-p", "-E", "-u", "-M", "-H", "--property", "--setenv", "--unit", "--machine", "--host") and rest:
                    rest.pop(0)
            inner = _quote(rest)
        elif binary == "find":
            for k, a in enumerate(args):
                if a in ("-exec", "-execdir", "-ok", "-okdir"):
                    end = next((j for j in range(k + 1, len(args)) if args[j] in (";", "+")), len(args))
                    sub = _deny_parsed(_parse(_quote([w for w in args[k + 1:end] if w != "{}"])) or _Parsed([]), allow_reboot, depth + 1)
                    if sub:
                        return sub
        if inner is not None:
            ip = _parse(inner)
            if ip is not None:
                why = _deny_parsed(ip, allow_reboot, depth + 1)
                if why:
                    return why
        # `echo 'cat /etc/shadow' | sh`, `echo reboot | at now`: a shell reading the pipe
        reads_stdin = binary in ("at", "batch") and "-f" not in args or (binary in _SHELLS and not positional[:1] and "-c" not in args)
        if reads_stdin and c.sep in ("|", "|&") and idx > 0:
            prev = p.cmds[idx - 1]
            pw = _unwrap(prev.words, ro=False)
            if pw and posixpath.basename(pw[0]) in ("echo", "printf", "cat"):
                ip = _parse(" ".join(pw[1:]))
                if ip is not None:
                    why = _deny_parsed(ip, allow_reboot, depth + 1)
                    if why:
                        return why
        # destroying the system
        if binary == "rm" and (_recursive(args, "cp") or any(re.match(r"^-[a-zA-Z]*[rR]", a) for a in args)):
            for a, d in zip(args, dyn[1:]):
                if a.startswith("-"):
                    continue
                if _system_tree(path(a), cwd, children=True):
                    return "recursive delete of a system directory"
                if d and not re.match(r"^\$\{?HOME\}?/[^/]", a):
                    return "the target of 'rm' is built from a variable and cannot be checked"
        if binary in ("shred", "dd") and any(_system_tree(path(a), cwd, children=False) for a in positional):
            return f"{binary} on a system directory"
        if binary == "find" and ("-delete" in args or any(posixpath.basename(args[k + 1]) in ("rm", "shred")
                                                           for k, a in enumerate(args[:-1]) if a in ("-exec", "-execdir"))):
            roots = []
            for a in args:
                if a.startswith(("-", "(", "!")):
                    break
                roots.append(a)
            if any(_system_tree(path(r), cwd, children=False) for r in roots):
                return "deleting everything under a system directory"
        # secrets (dd into /dev/null reads a device to test it, and reveals nothing)
        if binary == "dd" and "of=/dev/null" in args:
            resolved = [a for a in resolved if not a.startswith("if=")]
        secret = names_secret(binary, resolved, cwd, strict=False)
        if secret:
            return f"reading {secret} ({_SECRET_REASON})"
        if binary == "getent" and positional[:1] in (["shadow"], ["gshadow"]):
            return f"reading the {positional[0]} database ({_SECRET_REASON})"
        # Warden's own code and configuration, and what gets loaded into it
        if binary not in _METADATA_BINS - {"chmod", "chown", "chgrp", "touch"} and not _ro_command(c.words)[0]:
            for a in resolved:
                if not a.startswith("-") and ("/" in a or a.startswith("~")) and _is_protected(a, cwd):
                    return f"writing {a} would change the system's or Warden's own configuration"
        # services, processes, firewall, power
        if binary == "systemctl" and positional:
            verb, units = positional[0], positional[1:]
            if verb in _SYSTEMCTL_WRITE and any(_critical(u) for u in units):
                return "stopping or reconfiguring SSH, journald, dbus or Warden itself"
            if verb in _RESTARTS and any(_critical(u) and fnmatch.fnmatchcase("warden.service", u if "." in u else u + ".service")
                                          for u in units):
                return "restarting Warden itself (it would abandon the run in progress)"
        if binary in ("service", "invoke-rc.d") and len(positional) >= 2:
            unit, verb = positional[0], positional[1]
            if _critical(unit) and (verb == "stop" or (verb in _RESTARTS | {"restart"} and "warden" in unit)):
                return "stopping or restarting SSH or Warden"
        if binary == "kill":
            targets = _kill_targets(args)
            if any(t in ("1", "-1") for t in targets):
                return "killing PID 1 or every process"
            if any(t.lstrip("-") in (str(os.getpid()), str(os.getppid())) for t in targets):
                return "killing Warden itself"
        if binary in ("pkill", "killall", "pgrep") and binary != "pgrep":
            vals = [a for a in args if not a.startswith("-")]
            if any(_KILL_PATTERN.search(v) for v in vals):
                return "killing core processes (sshd, systemd, journald, dbus, python/Warden)"
            for k, a in enumerate(args[:-1]):
                if a in ("-u", "-U", "--euid", "--uid") and args[k + 1] in ("root", "0"):
                    return "killing every root process"
        if binary == "nft":
            body = " ".join(a for a in args if not a.startswith("-")).split()
            if any(a in ("-f", "--file") for a in args) and any(x in ("-", "/dev/stdin") for x in args):
                return "an nft ruleset read from stdin cannot be checked"
            if "warden" in body:
                if body[:1] in (["flush"], ["destroy"]) or (body[:1] == ["delete"] and body[1:2] != ["element"]):
                    return "removing Warden's own firewall rules"
            if body[:2] == ["flush", "ruleset"]:
                return "flushing the whole nftables ruleset"
        if not allow_reboot:
            if binary in REBOOT_BINS or (binary in ("init", "telinit") and any(a in ("0", "6") for a in args)):
                return "reboot/shutdown is disabled (WARDEN_ALLOW_REBOOT=false); recommend it to the operator instead"
            if binary == "systemctl" and positional and (
                positional[0] in REBOOT_SYSTEMCTL
                or (positional[0] in ("start", "isolate", "switch-root", "default", "restart")
                    and any(u.rsplit(".", 1)[0] in REBOOT_SYSTEMCTL for u in positional[1:]))
            ):
                return "reboot/shutdown is disabled (WARDEN_ALLOW_REBOOT=false); recommend it to the operator instead"
            if binary in ("busctl", "dbus-send", "gdbus") and any(_REBOOT_DBUS.search(a) for a in args):
                return "reboot/shutdown is disabled (WARDEN_ALLOW_REBOOT=false); recommend it to the operator instead"
    return None


def check_command(cmd: str, allow_reboot: bool = False, protected=None) -> Verdict:
    """Denylist check. `protected` is an optional callable(ip_or_cidr) -> bool for never-ban addresses."""
    if not cmd or not cmd.strip():
        return Verdict(False, "empty command")
    if "\x00" in cmd:
        return Verdict(False, "NUL byte in command")
    for rx, reason in _DENY_RE:
        if rx.search(cmd):
            return Verdict(False, reason)
    parsed = _parse(cmd)
    if parsed is not None:
        why = _deny_parsed(parsed, allow_reboot, 0)
        if why:
            return Verdict(False, why)
    elif not allow_reboot and re.search(r"(?<![\w.-])(?:shutdown|poweroff|halt|reboot)(?![\w.-])", cmd):
        return Verdict(False, "reboot/shutdown is disabled (WARDEN_ALLOW_REBOOT=false); recommend it to the operator instead")
    if protected and _BLOCK_WORDS.search(cmd):
        targets: list[str] = []
        for m in _IP_RANGE_RE.finditer(cmd):  # 203.0.113.1-203.0.113.9
            try:
                lo, hi = ipaddress.ip_address(m.group(1)), ipaddress.ip_address(m.group(2))
                targets += [str(n) for n in ipaddress.summarize_address_range(min(lo, hi), max(lo, hi))][:64]
            except (ValueError, TypeError):
                continue
        targets += [m.group(0) for m in _IP_RE.finditer(cmd)]
        for t in targets:
            try:
                n = ipaddress.ip_network(t, strict=False)
                net = str(n.network_address) if n.num_addresses == 1 else str(n)  # the whole network, not its first address
            except ValueError:
                continue
            if protected(net):
                return Verdict(False, f"{t} is or contains a protected address (allowlist/trusted/own) and must not be blocked")
    return Verdict(True)


# ── file policy ────────────────────────────────────────────────────────────
_NO_WRITE = [
    r"^/proc/", r"^/sys/", r"^/dev/", r"^/boot/", r"^/etc/g?shadow-?$", r"^/etc/passwd-?$", r"^/etc/group-?$",
    r"warden\.env$", r"^/etc/warden(?:/|$)", r"^/opt/warden/", r"^/var/lib/warden/(?!notes/)",
    r"^/(?:etc|run|usr/lib|lib)/systemd/system/warden\.service", r"^/run/systemd/system/",
    r"^/etc/systemd/system\.conf(?:\.d/|$)", r"^/etc/systemd/system/service\.d/",
    r"^/etc/ld\.so\.preload$", r"(?:^|/)(?:site|user)customize\.py$", r"/python3[^/]*/(?:dist|site)-packages/",
    r"^/etc/python3", r"^/usr/(?:bin|sbin|lib)/", r"^/(?:bin|sbin|lib|lib64)/",
]
VALIDATORS: list[tuple[str, str]] = [
    (r"^/etc/ssh/sshd_config(?:\.d/.+)?$", "sshd -t"),
    (r"^/etc/sudoers(?:\.d/.+)?$", "visudo -c -f {path}"),
    (r"^/etc/nginx/", "nginx -t"),
    (r"^/etc/apache2/", "apache2ctl configtest"),
    (r"^/etc/nftables\.conf$", "nft -c -f {path}"),
    (r"^/etc/fstab$", "findmnt --verify --tab-file {path}"),
    (r"^/etc/postfix/", "postfix check"),
    (r"^/etc/haproxy/haproxy\.cfg$", "haproxy -c -f {path}"),
    (r"^/etc/bind/", "named-checkconf"),
    (r"^/etc/caddy/Caddyfile$", "caddy validate --config {path}"),
]


def is_secret_path(path: str) -> bool:
    p = canonical_path(path)
    if not p or p.startswith(_READABLE_EXCEPTIONS):
        return False
    return any(rx.search(p) for rx in _SECRET_PATHS_RE) or p.rstrip("/") + "/" in _SECRET_DIRS


def write_denied(path: str) -> str | None:
    raw = (path or "").strip()
    if not (posixpath.isabs(raw) or os.path.isabs(raw)):
        return "path must be absolute"
    p = canonical_path(path)
    for rx in _NO_WRITE:
        if re.search(rx, p):
            return f"writing {p} is not permitted (use the proper tool, e.g. usermod/chpasswd, or ask the operator)"
    return None


def validator_for(path: str) -> str | None:
    p = canonical_path(path)
    for rx, cmd in VALIDATORS:
        if re.search(rx, p):
            return cmd
    return None
