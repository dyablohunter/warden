"""Guardrails for anything the LLM (or an LLM-authored routine/trigger) can execute.

- check_command(): denylist that applies in every autonomy mode.
- is_read_only(): conservative classifier used for observe/contain modes, collectors and command triggers.
- read/write path policy and mandatory config validators for write_file.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import os
import posixpath
import re
import shlex
from dataclasses import dataclass

# The daemon's WorkingDirectory (systemd unit). Relative paths in a command resolve against it.
DAEMON_CWD = "/opt/warden"


def canonical_path(path: str, cwd: str = DAEMON_CWD) -> str:
    """Absolute, normalised POSIX path — always posixpath, so the result is the same on any OS.

    This is what the read/write guards match against: '//etc/shadow', '/etc/./shadow' and
    '../../etc/shadow' all collapse to '/etc/shadow' so none of them can slip past a '^/etc/...'
    pattern. Symlinks are resolved separately by the callers that touch a real filesystem.
    """
    p = (path or "").strip()
    if not p:
        return ""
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
REBOOT_BINS = {"shutdown", "poweroff", "halt", "reboot", "kexec"}
REBOOT_SYSTEMCTL = {"reboot", "poweroff", "halt", "kexec", "soft-reboot", "emergency", "rescue"}
_SHELLS = {"bash", "sh", "dash", "zsh", "ksh"}

_DENY_RE = [(re.compile(p), r) for p, r in DENY]
_IP_RE = re.compile(r"(?<![\w.:])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\w.])|(?<![\w:])[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}(?:/\d{1,3})?(?![\w:])")
_BLOCK_WORDS = re.compile(r"\b(?:deny|drop|reject|block|ban[46]?|blackhole|unreachable|prohibit|add\s+element)\b", re.I)


_CRITICAL_UNITS = {
    "ssh", "sshd", "ssh.service", "sshd.service", "ssh.socket", "warden", "warden.service",
    "systemd-journald", "systemd-journald.service", "systemd-journald.socket", "dbus", "dbus.service", "dbus.socket",
}
_SYSTEMCTL_WRITE = {
    "stop", "disable", "mask", "kill", "edit", "set-property", "set-environment", "unset-environment",
    "link", "revert", "freeze", "clean",
}
# shell redirections into any of these change the system's or Warden's own configuration
_PROTECTED_WRITE = (
    "/proc/sysrq-trigger", "/etc/warden/", "/opt/warden/", "/etc/passwd", "/etc/shadow", "/etc/gshadow",
    "/etc/group", "/etc/sudoers", "/etc/systemd/system/warden.service",
)
_SYS_DIR_SET = {
    "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib32", "/lib64", "/opt",
    "/proc", "/root", "/sbin", "/srv", "/sys", "/usr", "/var",
}


def _token_deny(cmd: str) -> str | None:
    """Structural checks on the parsed command. Quoting, flag order and wrappers cannot hide these,
    which the regex denylist alone could not say (`rm -rf "/"`, `systemctl stop "ssh"`, `kill -s INT 1`)."""
    segs = _segments(cmd)
    if segs is None:
        return None  # unparsable: the regex denylist still applies
    dynamic = _reads_runtime_paths(segs)
    if dynamic:
        return dynamic
    # With $(…), `…` or $VAR the real arguments are only known at run time, so a secret path
    # mentioned anywhere in the command (`f=/etc/shadow; cat $f`) has to count against every segment.
    if re.search(r"\$[({A-Za-z_]|`", cmd):
        # strip the substitution punctuation itself: `cat `echo /etc/shadow`` tokenises the path
        # as "/etc/shadow`", which would not match any rule
        every = [_unquote(t).strip("`$()") for seg in segs for t in seg]
        hidden = names_secret("", every)
        if hidden:
            return f"reading {hidden} (credentials/private keys must never be sent to the LLM)"
    for raw in segs:
        for target in _redirect_targets(raw):
            p = canonical_path(target)
            if any(p == w.rstrip("/") or p.startswith(w) for w in _PROTECTED_WRITE):
                return f"writing {target} would change the system's or Warden's own configuration"
        for i, t in enumerate(raw):
            if posixpath.basename(_unquote(t)) == "env" and any(
                _unquote(x).startswith(("-S", "--split-string")) for x in raw[i + 1:]
            ):
                return "env -S hides the real command"
        seg = list(raw)
        while seg and posixpath.basename(_unquote(seg[0])) in _EXEC_WRAPPERS:
            seg = seg[1:]
        toks = _strip_wrappers(seg)
        if not toks:
            continue
        binary = posixpath.basename(_unquote(toks[0]))
        args = [_unquote(t) for t in toks[1:]]
        positional = [a for a in args if not a.startswith("-")]
        if binary in ("rm", "shred", "dd") and (_recursive(args) or binary != "rm"):
            if any(canonical_path(a) in _SYS_DIR_SET for a in positional):
                return "recursive delete of a system directory"
            if any("$" in a for a in positional):
                # `X=/; rm -rf $X` — the target is only known at run time, so it cannot be cleared
                return f"the target of '{binary}' is built from a variable and cannot be checked"
        secret = names_secret(binary, args)
        if secret:
            return f"reading {secret} (credentials/private keys must never be sent to the LLM)"
        if binary == "systemctl" and positional:
            units = [u for u in positional[1:] if u in _CRITICAL_UNITS or u.rsplit(".", 1)[0] in _CRITICAL_UNITS]
            if positional[0] in _SYSTEMCTL_WRITE and units:
                return "stopping or reconfiguring SSH, journald, dbus or Warden itself"
            # restarting sshd after a config change is legitimate; restarting Warden is not
            if positional[0] in ("restart", "try-restart", "reload-or-restart", "force-reload") and any(
                u.rsplit(".", 1)[0] == "warden" for u in units
            ):
                return "restarting Warden itself (it would abandon the run in progress)"
        if binary == "kill" and "1" in positional:
            return "killing PID 1"
        if binary == "nft" and positional and "warden" in positional:
            # `delete element … ban4 { ip }` is an unban — de-escalating, so allowed. Flushing a
            # set, or deleting the table/chain/rule, wipes the protection and is not.
            if positional[0] in ("flush", "destroy") or (
                positional[0] == "delete" and len(positional) > 1 and positional[1] != "element"
            ):
                return "removing Warden's own firewall rules"
    return None


def check_command(cmd: str, allow_reboot: bool = False, protected=None) -> Verdict:
    """Denylist check. `protected` is an optional callable(ip)->bool for never-ban addresses."""
    if not cmd or not cmd.strip():
        return Verdict(False, "empty command")
    if "\x00" in cmd:
        return Verdict(False, "NUL byte in command")
    for rx, reason in _DENY_RE:
        if rx.search(cmd):
            return Verdict(False, reason)
    structural = _token_deny(cmd)
    if structural:
        return Verdict(False, structural)
    if not allow_reboot and _is_reboot(cmd):
        return Verdict(False, "reboot/shutdown is disabled (WARDEN_ALLOW_REBOOT=false); recommend it to the operator instead")
    if protected and _BLOCK_WORDS.search(cmd):
        for m in _IP_RE.finditer(cmd):
            try:
                ip = str(ipaddress.ip_network(m.group(0), strict=False).network_address)
            except ValueError:
                continue
            if protected(ip):
                return Verdict(False, f"{m.group(0)} is a protected address (allowlist/trusted/own) and must not be blocked")
    return Verdict(True)


# ── read-only classification ───────────────────────────────────────────────
READ_ONLY_BINS = {
    "cat", "tac", "head", "tail", "less", "more", "grep", "egrep", "fgrep", "zgrep", "zcat", "bzcat", "xzcat", "zless",
    "sort", "uniq", "wc", "cut", "tr", "column", "nl", "rev", "comm", "diff", "cmp", "paste", "join", "fold", "fmt", "expand",
    "ls", "dir", "tree", "stat", "file", "readlink", "realpath", "basename", "dirname", "namei", "du", "df", "findmnt",
    "lsblk", "blkid", "free", "uptime", "w", "who", "whoami", "users", "last", "lastb", "lastlog", "id", "groups", "getent",
    "ps", "pgrep", "pstree", "top", "ss", "netstat", "lsof", "uname", "arch", "nproc", "lscpu", "lspci", "lsusb", "lsmod",
    "modinfo", "dmidecode", "vmstat", "iostat", "mpstat", "pidstat", "sar", "date", "cal", "md5sum", "sha1sum", "sha256sum",
    "sha512sum", "b2sum", "cksum", "strings", "od", "xxd", "hexdump", "jq", "base64", "seq", "which", "whereis", "type",
    "command", "printenv", "locale", "getfacl", "lsattr", "getcap", "aa-status", "apparmor_status", "debsums", "chkrootkit",
    "ausearch", "aureport", "utmpdump", "systemd-analyze", "systemd-detect-virt", "systemd-cgls", "lsns", "ldd", "test", "[",
    "echo", "printf", "true", "false", "sleep", "dig", "host", "nslookup", "tracepath", "traceroute", "awk", "gawk", "mawk",
    "sed", "find", "journalctl", "dmesg", "ip", "nft", "iptables", "ip6tables", "iptables-save", "ip6tables-save", "ufw",
    "sysctl", "systemctl", "apt", "apt-cache", "apt-get", "dpkg", "dpkg-query", "docker", "hostnamectl", "timedatectl",
    "loginctl", "resolvectl", "networkctl", "smartctl", "lynis", "crontab", "faillock", "passwd", "chage", "openssl", "curl",
    "sshd", "nginx", "apache2ctl", "visudo", "fail2ban-client", "certbot", "snap", "conntrack", "ethtool", "ping", "tcpdump",
    "needrestart", "rkhunter", "hostname", "env", "timeout", "nice", "ionice", "sudo", "update-alternatives", "mokutil",
    "unattended-upgrade", "pro", "ubuntu-security-status", "landscape-sysinfo", "lsb_release", "cloud-init", "zpool", "zfs",
    "mdadm", "pvs", "vgs", "lvs", "swapon", "numfmt", "xargs",
}

_FIRST_ARG_ONLY = {
    "systemctl": {"status", "show", "list-units", "list-unit-files", "list-timers", "list-sockets", "list-dependencies",
                  "is-active", "is-enabled", "is-failed", "is-system-running", "cat", "get-default", "list-jobs", "list-machines"},
    "apt": {"list", "show", "policy", "search", "changelog", "depends", "rdepends"},
    "dpkg": {"-l", "-L", "-s", "-S", "-p", "-V", "--verify", "--get-selections", "--list", "--status", "--listfiles",
             "--search", "--audit", "-C", "--print-architecture", "--compare-versions"},
    "nft": {"list"},
    "ufw": {"status", "show", "app", "version"},
    "docker": {"ps", "inspect", "logs", "images", "stats", "info", "version", "top", "port", "diff", "compose", "container", "network", "volume", "system"},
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
    "cloud-init": {"status", "query", "analyze"},
    "zpool": {"status", "list", "iostat"},
    "zfs": {"list", "get"},
    "mdadm": {"--detail", "-D", "--examine", "-E", "--query", "-Q"},
}
_ANY_ARG_DENY = {
    "journalctl": ("--vacuum", "--rotate", "--flush", "--sync", "--relinquish-var", "--setup-keys", "--update-catalog"),
    "sed": ("-i", "--in-place"),
    "find": ("-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls"),
    "sysctl": ("-w", "--write", "-p", "--load", "--system"),
    "dmesg": ("-C", "-c", "--clear", "--read-clear", "-n", "--console-level", "-D", "-E", "--console-off", "--console-on"),
    "ip": ("add", "del", "delete", "set", "flush", "change", "replace", "append", "prepend", "exec", "save", "restore",
           "-b", "-batch", "--batch", "-force"),
    "iptables": ("-A", "-I", "-D", "-F", "-X", "-P", "-N", "-R", "-Z", "-E", "--append", "--insert", "--delete", "--flush",
                 "--policy", "--new-chain", "--replace", "--zero", "--delete-chain", "--rename-chain"),
    "smartctl": ("-s", "-t", "--test", "--set", "-o", "-S", "-X", "--abort"),
    "curl": ("-o", "-O", "--output", "--remote-name", "-T", "--upload-file", "-d", "--data", "--data-raw", "--data-binary",
             "--data-urlencode", "-F", "--form", "-X", "--request", "-K", "--config", "-c", "--cookie-jar"),
    "tcpdump": ("-w", "-W", "-z"),
    "ethtool": ("-s", "-K", "-G", "-A", "-C", "-L", "-E", "-f", "--change", "--set", "--flash", "-r", "--reset"),
    "rkhunter": ("--update", "--propupd", "--versioncheck"),
    "openssl": ("-out", "genrsa", "genpkey", "req"),
    "hostname": ("-F", "--file", "-b"),
    "docker": ("rm", "rmi", "kill", "stop", "restart", "exec", "run", "up", "down", "prune", "pull", "push", "create",
               "start", "pause", "unpause", "update", "cp", "build", "buildx", "connect", "disconnect", "scale",
               "commit", "save", "load", "import", "export", "tag", "login", "logout", "attach", "rename", "swarm",
               "deploy", "init", "apply", "wait"),
    "lynis": ("update", "upload", "--upload", "configure"),
    "apt-get": ("clean", "autoclean", "update", "source", "download"),  # others need -s (see _REQUIRES_ANY)
    "xargs": (),
    "sshd": (),
    "nginx": ("-s",),
    "apache2ctl": ("start", "stop", "restart", "graceful", "graceful-stop"),
    "needrestart": ("-r", "a", "-ra"),
    "zpool": (), "zfs": (), "mdadm": (),
}
for _b in ("ip6tables",):
    _ANY_ARG_DENY[_b] = _ANY_ARG_DENY["iptables"]
_REQUIRES_ANY = {
    "apt-get": ("-s", "--simulate", "--just-print", "--dry-run", "--recon", "--no-act"),
    "sshd": ("-T", "-t", "-V"),
    "nginx": ("-t", "-T", "-v", "-V"),
    "apache2ctl": ("-t", "-S", "-M", "configtest", "-V", "-v"),
    "iptables": ("-L", "-S", "--list", "--list-rules", "-C", "--check"),
    "ip6tables": ("-L", "-S", "--list", "--list-rules", "-C", "--check"),
    "needrestart": ("-b",),
    "tcpdump": ("-c",),
}
_WRAPPERS = {"sudo", "nice", "ionice", "env", "timeout", "command"}
_SEP_TOKENS = {"|", "||", "&&", ";", "&", "(", ")", ";;", "|&"}
# No content readers here: xargs gets its paths on stdin, where no guard can see them (see
# _reads_runtime_paths). Only consumers that report metadata about a file are safe.
_SAFE_XARGS_TARGETS = {"ls", "stat", "sha256sum", "md5sum", "sha1sum", "sha512sum", "file", "wc", "dpkg",
                       "readlink", "realpath", "getcap", "lsattr", "du", "basename", "dirname", "echo"}
# xargs options that consume the next argument — without this the value looks like the target command
_XARGS_VALUE_OPTS = {"-I", "-i", "-E", "-e", "-n", "-L", "-l", "-P", "-s", "-d", "-a",
                     "--replace", "--eof", "--max-args", "--max-lines", "--max-procs", "--max-chars",
                     "--delimiter", "--arg-file", "--process-slot-var"}


def _xargs_target(args: list[str]) -> str:
    """The command xargs would actually run, skipping options and their values."""
    i = 0
    while i < len(args):
        a = args[i]
        if not a.startswith("-"):
            return a
        i += 2 if a in _XARGS_VALUE_OPTS else 1
    return ""


def _unquote(tok: str) -> str:
    if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in "\"'":
        return tok[1:-1]
    return tok


def _tokens(cmd: str) -> list[str] | None:
    try:
        lex = shlex.shlex(cmd, posix=False, punctuation_chars=";&|<>()")
        lex.whitespace_split = True
        lex.commenters = ""
        return list(lex)
    except ValueError:
        return None


def _segments(cmd: str) -> list[list[str]] | None:
    """Split into simple commands on unquoted ; & | && || ( ) and newlines (redirections left in place)."""
    toks = _tokens(cmd.replace("\n", " ; "))
    if toks is None:
        return None
    segs: list[list[str]] = [[]]
    for t in toks:
        if t in _SEP_TOKENS:
            segs.append([])
        else:
            segs[-1].append(t)
    return [s for s in segs if s]


def _is_reboot(cmd: str, depth: int = 0) -> bool:
    segs = _segments(cmd)
    if segs is None:  # unparsable: be conservative
        return re.search(r"(?<![\w.-])(?:shutdown|poweroff|halt|reboot)(?![\w.-])", cmd) is not None
    for seg in segs:
        while seg and posixpath.basename(_unquote(seg[0])) in _EXEC_WRAPPERS:
            seg = seg[1:]
        toks = _strip_wrappers(seg)
        if not toks:
            continue
        binary = posixpath.basename(_unquote(toks[0]))
        args = [_unquote(t) for t in toks[1:]]
        if binary in REBOOT_BINS:
            return True
        if binary == "systemctl":
            verbs = [a for a in args if not a.startswith("-")]
            # `systemctl reboot`, and `systemctl start|isolate reboot.target`. Only the verb and
            # its units count: `systemctl status emergency.target` is a read, not a reboot.
            if verbs and verbs[0] in REBOOT_SYSTEMCTL:
                return True
            if verbs and verbs[0] in ("start", "isolate", "switch-root", "default") and any(
                a.rsplit(".", 1)[0] in REBOOT_SYSTEMCTL for a in verbs[1:]
            ):
                return True
        if binary in ("init", "telinit") and any(a in ("0", "6") for a in args):
            return True
        if binary in _SHELLS and "-c" in args and depth < 3:
            inner = args[args.index("-c") + 1] if args.index("-c") + 1 < len(args) else ""
            if _is_reboot(inner, depth + 1):
                return True
    return False


def _strip_wrappers(seg: list[str], assignments: list[str] | None = None) -> list[str]:
    toks = [t for t in seg if t]
    # strip env assignments and wrappers
    while toks:
        head = _unquote(toks[0])
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", head):
            if assignments is not None:
                assignments.append(head)
            toks = toks[1:]
            continue
        base = posixpath.basename(head)
        if base in _WRAPPERS and len(toks) > 1:
            toks = toks[1:]
            if base == "timeout":
                while toks and (_unquote(toks[0]).startswith("-") or re.match(r"^\d+[smhd]?$", _unquote(toks[0]))):
                    toks = toks[1:]
            elif base in ("nice", "ionice", "sudo", "env"):
                while toks and _unquote(toks[0]).startswith("-"):
                    toks = toks[1:]
                    if base in ("nice", "ionice") and toks and re.match(r"^-?\d+$", _unquote(toks[0])):
                        toks = toks[1:]
            continue
        break
    return toks


# ── secret paths named on a command line ───────────────────────────────────
# Commands that only report a file's existence, name or size may mention a secret path; anything
# that could read or copy its contents may not, whatever the autonomy mode.
_METADATA_BINS = {
    "ls", "dir", "stat", "file", "namei", "readlink", "realpath", "basename", "dirname", "find",
    "test", "[", "getfacl", "lsattr", "getcap", "du", "df", "tree", "which", "whereis", "type",
    "command", "echo", "printf", "wc", "sha256sum", "sha512sum", "md5sum", "b2sum", "sha1sum", "cksum",
    "chmod", "chown", "chgrp",  # change a secret's permissions without revealing its contents
}
_EXEC_WRAPPERS = {"exec", "nohup", "setsid", "stdbuf", "eval"}
# concrete files used to test whether a '*' / '?' pattern could name a secret
_SECRET_LITERALS = (
    "/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/warden/warden.env", "/root/.pgpass",
    "/root/.my.cnf", "/root/.netrc", "/root/.aws/credentials", "/root/.ssh/id_rsa", "/root/.ssh/id_ed25519",
    "/etc/ssh/ssh_host_rsa_key", "/etc/ssh/ssh_host_ed25519_key", "/etc/ssl/private/server.key",
)
# environment assignments that cannot change what a binary does
_SAFE_ASSIGNMENTS = re.compile(r"^(?:LC_[A-Z_]+|LANG|LANGUAGE|TZ|COLUMNS|LINES|TERM|NO_COLOR|GREP_COLORS|POSIXLY_CORRECT)=")
_SYSTEM_BIN_DIRS = ("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/local/bin/", "/usr/local/sbin/", "/snap/bin/")


def _deglob(tok: str) -> list[str]:
    """Literal forms the shell could expand a token into — enough to see through `/etc/shado[w]`,
    `/etc/warden/*` and `/etc/{shadow,}`. `util.run` uses bash, so brace expansion applies too."""
    out = [tok]
    # brace alternatives first: /etc/{shadow,} -> /etc/shadow, /etc/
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


def _recursive(args: list[str]) -> bool:
    return any(a == "--recursive" or re.match(r"^-[A-Za-z]*[rR][A-Za-z]*$", a) for a in args)


def names_secret(binary: str, args: list[str]) -> str | None:
    """-> the argument naming a secret path, or None. Path-based, so it sees through any verb."""
    if binary in _METADATA_BINS:
        return None
    recursive = _recursive(args)
    for a in args:
        if not a or "://" in a:  # a URL is not a local path (https://…/nginx_signing.key)
            continue
        # A path can hide inside an option value or an assignment: curl -d@/root/.pgpass,
        # --file=/etc/shadow, f=/etc/shadow. A plain flag that holds no path names nothing.
        embedded = re.search(r"[@=](\.{0,2}/\S+)", a)
        if a.startswith("-") and not embedded:
            continue
        for piece in ([a] if not a.startswith("-") else []) + ([embedded.group(1)] if embedded else []):
            if ("*" in piece or "?" in piece) and any(
                fnmatch.fnmatchcase(lit, canonical_path(piece)) for lit in _SECRET_LITERALS
            ):
                return a
            for cand in _deglob(piece):
                p = canonical_path(cand)
                if not p or p.startswith(_READABLE_EXCEPTIONS):
                    continue
                if is_secret_path(p):
                    return a
                here = p.rstrip("/") + "/"
                if any(here.startswith(d) for d in _SECRET_DIRS):
                    return a
                if recursive and any(d.startswith(here) for d in _SECRET_DIRS):
                    return a
    return None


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


# Binaries that print, copy or transmit a file's *contents*. `names_secret` can only police paths
# that appear as arguments, so these must never be handed path names chosen at run time.
_CONTENT_READERS = {
    "cat", "tac", "head", "tail", "less", "more", "grep", "egrep", "fgrep", "zgrep", "zcat", "bzcat",
    "xzcat", "zless", "strings", "od", "xxd", "hexdump", "base64", "cut", "sort", "uniq", "nl", "rev",
    "paste", "join", "fold", "fmt", "expand", "column", "awk", "gawk", "mawk", "sed", "jq", "tee",
    "cp", "scp", "rsync", "curl", "wget", "dd", "python", "python3", "perl", "ruby", "php", "node",
    "nc", "ncat", "socat", "mail", "sendmail", "tar", "zip", "gzip", "install", "diff", "cmp", "comm",
}
_FIND_EXEC = ("-exec", "-execdir", "-ok", "-okdir")


def _reads_runtime_paths(segs: list[list[str]]) -> str | None:
    """`find /etc/warden -type f | xargs cat` and `find … -exec cat {} +` name no secret in any
    argument, yet read whatever the search turned up. Only consumers that cannot reveal a file's
    contents may be handed path names that way."""
    for raw in segs:
        toks = _strip_wrappers(list(raw))
        if not toks:
            continue
        binary = posixpath.basename(_unquote(toks[0]))
        args = [_unquote(t) for t in toks[1:]]
        target = ""
        if binary == "xargs":
            target = posixpath.basename(_xargs_target(args))
        elif binary == "find":
            for i, a in enumerate(args):
                if a in _FIND_EXEC and i + 1 < len(args):
                    target = posixpath.basename(args[i + 1])
                    break
        if target and target in _CONTENT_READERS:
            return (f"'{binary} … {target}' would read files chosen at run time, whose paths cannot "
                    f"be checked against the credential list; name the files explicitly instead")
    return None


def _redirect_targets(seg: list[str]) -> list[str]:
    """Files a segment redirects output into. `2>&1` and friends duplicate a descriptor, not a file."""
    out = []
    for i, t in enumerate(seg):
        if not (set(t) <= set("<>&0123456789") and ">" in t) or i + 1 >= len(seg):
            continue
        nxt = _unquote(seg[i + 1])
        if nxt and not nxt.startswith("&") and not nxt.isdigit():
            out.append(nxt)
    return out


def _segment_ok(seg: list[str]) -> tuple[bool, str]:
    assigns: list[str] = []
    toks = _strip_wrappers(seg, assigns)
    for a in assigns:
        if not _SAFE_ASSIGNMENTS.match(a):
            return False, f"environment assignment '{a.split('=')[0]}=' can change what the command does"
    if not toks:
        return True, ""
    head = _unquote(toks[0])
    binary = posixpath.basename(head)
    args = [_unquote(t) for t in toks[1:]]
    if "/" in head and not head.startswith(_SYSTEM_BIN_DIRS):
        return False, f"'{head}' is not a binary from a system directory"
    if binary not in READ_ONLY_BINS:
        return False, f"'{binary}' is not on the read-only list"
    secret = names_secret(binary, args)
    if secret:
        return False, f"'{secret}' is a credential/private-key path and must never be read"
    if binary in _FIRST_ARG_ONLY:
        positional = [a for a in args if not a.startswith("-")] if binary not in ("dpkg", "crontab", "passwd", "chage", "conntrack", "update-alternatives", "visudo", "mdadm") else args[:1]
        if binary == "systemctl" and not positional:
            pass  # bare `systemctl --failed` etc.
        elif binary in ("dpkg", "crontab", "passwd", "chage", "conntrack", "update-alternatives", "visudo", "mdadm"):
            if not args or args[0] not in _FIRST_ARG_ONLY[binary]:
                return False, f"'{binary} {args[0] if args else ''}' is not read-only"
        elif not positional or positional[0] not in _FIRST_ARG_ONLY[binary]:
            if not (binary == "ufw" and not positional):
                return False, f"'{binary} {positional[0] if positional else ''}' is not read-only"
    deny = _ANY_ARG_DENY.get(binary)
    if deny:
        for a in args:
            for d in deny:
                if a == d or (d.startswith("--") and a.startswith(d + "=")) or (d.startswith("--") and a.startswith(d) and d in ("--vacuum",)):
                    return False, f"'{binary} {a}' modifies state"
                if binary == "sed" and d == "-i" and re.match(r"^-[a-zA-Z]*i", a):
                    return False, "sed -i modifies files"
    if binary in _REQUIRES_ANY and not any(a in _REQUIRES_ANY[binary] for a in args):
        return False, f"'{binary}' only allowed with {'/'.join(_REQUIRES_ANY[binary])}"
    if binary in ("awk", "gawk", "mawk"):
        prog = " ".join(args)
        if re.search(r"system\s*\(|>\s*\"|>>|\|\s*\"|\|&|getline\s*<|fflush\s*\(\s*\"", prog):
            return False, "awk program performs I/O or runs commands"
        # `"cmd" | getline`, `print … > file`, and ENVIRON leak or run things
        if re.search(r"\|\s*&?\s*getline|\b(?:print|printf)\b[^;}\n]*>|\bclose\s*\(|\bENVIRON\b", prog):
            return False, "awk program performs I/O or runs commands"
    if binary == "sed":
        for sc in _sed_scripts(args):
            # w/W write a file, r/R read one, e executes a shell command. Strip the addresses and
            # the s///,y/// text first so a `/error/p` regex cannot be mistaken for a command.
            if re.search(r"[wWeRr]", _sed_commands(sc)):
                return False, "sed script writes files or executes"
        if any(a in ("-f", "--file") or a.startswith("--file=") for a in args):
            return False, "sed -f scripts are not allowed in read-only mode"
    if binary == "hostname" and any(not a.startswith("-") for a in args):
        return False, "hostname <name> changes the hostname"
    if binary == "sysctl" and (any("=" in a for a in args) or any(a.startswith(("-p", "--load", "-f", "--system")) for a in args)):
        return False, "sysctl writes or loads settings"
    if binary == "dmesg" and any(re.match(r"^-[a-zA-Z]*[CcDEn]", a) for a in args):
        return False, "dmesg clears or reconfigures the kernel log"
    if binary == "ss" and any(re.match(r"^-[a-zA-Z]*K", a) or a == "--kill" for a in args):
        return False, "ss -K closes live sockets"
    if binary == "curl" and any(
        re.match(r"^-[a-zA-Z]*[oOTdFXKcDJ]", a) or a.startswith(("--libcurl", "--trace", "--etag-save", "--create-dirs", "--remote-header-name", "--dump-header"))
        for a in args
    ):
        return False, "this curl invocation writes a file or sends a body"
    if binary == "xargs":
        rest = _xargs_target(args)
        if not rest or posixpath.basename(rest) not in _SAFE_XARGS_TARGETS:
            return False, "xargs only allowed with simple read-only targets"
    if binary == "top" and "-b" not in args and not any(a.startswith("-b") for a in args):
        return False, "top requires -b (batch mode)"
    if binary == "ping" and not any(a.startswith("-c") for a in args):
        return False, "ping requires -c"
    if binary == "find":
        # find with -newer etc is fine; output files are already denied
        pass
    return True, ""


def is_read_only(cmd: str) -> Verdict:
    if not cmd or not cmd.strip():
        return Verdict(False, "empty command")
    if "`" in cmd or "$(" in cmd or "<(" in cmd or ">(" in cmd:
        return Verdict(False, "command substitution is not allowed in read-only mode")
    if "\n" in cmd.strip():
        return Verdict(False, "multi-line commands are not allowed in read-only mode")
    toks = _tokens(cmd)
    if toks is None:
        return Verdict(False, "could not parse command (unbalanced quotes?)")
    for t in toks:
        # `f=/etc/shad; cat ${f}ow` must not hide a path from the secret check. Single-quoted text
        # is literal to the shell, so awk/sed programs using $1 are unaffected.
        if len(t) >= 2 and t[0] == "'" and t[-1] == "'":
            continue
        if re.search(r"\$[A-Za-z_{(]", t):
            return Verdict(False, "variable expansion is not allowed in read-only mode")
    segments: list[list[str]] = [[]]
    i = 0
    while i < len(toks):
        t = toks[i]
        if t in _SEP_TOKENS:
            segments.append([])
        elif set(t) <= set("<>&|") and ">" in t:
            nxt = toks[i + 1] if i + 1 < len(toks) else ""
            if nxt in ("/dev/null", "1", "2", "&1", "&2") or t in (">&", "&>") and nxt in ("1", "2"):
                # strip a trailing fd digit that belongs to the redirect (e.g. `2>`)
                if segments[-1] and segments[-1][-1] in ("1", "2"):
                    segments[-1].pop()
                i += 2
                continue
            return Verdict(False, "output redirection to a file is not read-only")
        elif t == "<" or t == "<<<":
            i += 2  # input redirect: skip the source
            continue
        elif t.startswith("<<"):
            return Verdict(False, "heredocs are not allowed in read-only mode")
        else:
            segments[-1].append(t)
        i += 1
    for seg in segments:
        ok, why = _segment_ok(seg)
        if not ok:
            return Verdict(False, why)
    return Verdict(True)


# ── file policy ────────────────────────────────────────────────────────────
_SECRET_PATHS = [
    r"^/etc/warden/", r"warden\.env$", r"^/etc/g?shadow-?$", r"^/etc/ssh/ssh_host_\w+_key$", r"/id_(?:rsa|ed25519|ecdsa|dsa)$",
    r"^/etc/letsencrypt/(?:live|archive)/.*privkey\d*\.pem$", r"^/etc/ssl/private/", r"\.key$", r"^/root/\.gnupg/",
    r"/\.aws/credentials$", r"/\.docker/config\.json$", r"^/var/lib/warden/", r"^/proc/\d+/environ$",
    r"(?:^|/)\.env(?:\.(?!example$|sample$|template$|dist$)[\w-]+)?$", r"/\.pgpass$", r"/\.my\.cnf$", r"/\.netrc$",
    r"/\.gnupg/", r"/\.ssh/id_\w+$", r"/\.subversion/auth/", r"/credentials\.json$",
]
# Directories whose *contents* are secret: naming one (or recursing into an ancestor of one) with a
# command that reads file contents is refused outright. Let's Encrypt's live/archive are NOT here:
# only privkey*.pem in them is secret (_SECRET_PATHS covers it) and the agent has to be able to
# read cert.pem/fullchain.pem to check expiry.
_SECRET_DIRS = ("/etc/warden/", "/etc/ssl/private/", "/root/.gnupg/", "/var/lib/warden/")
# Readable despite matching a rule above: the agent's own notes, and public package-signing keys
# (which end in .key but are not credentials).
_READABLE_EXCEPTIONS = (
    "/var/lib/warden/notes/", "/etc/apt/keyrings/", "/usr/share/keyrings/", "/etc/apt/trusted.gpg.d/",
)
_NO_WRITE = [
    r"^/proc/", r"^/sys/", r"^/dev/", r"^/boot/", r"^/etc/g?shadow-?$", r"^/etc/passwd-?$", r"^/etc/group-?$",
    r"warden\.env$", r"^/etc/warden(?:/|$)", r"^/opt/warden/", r"^/var/lib/warden/(?!notes/)",
    r"^/etc/systemd/system/warden\.service", r"^/usr/(?:bin|sbin|lib)/", r"^/(?:bin|sbin|lib|lib64)/",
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
    return any(re.search(rx, p) for rx in _SECRET_PATHS) or p.rstrip("/") + "/" in _SECRET_DIRS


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
