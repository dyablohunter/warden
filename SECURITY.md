# Security policy

Warden runs as root and acts on LLM output, so security reports are the most valuable contributions we get.

## Reporting a vulnerability

Please report privately via **GitHub → Security → [Report a vulnerability](https://github.com/dyablohunter/warden/security/advisories/new)**.
Do not open a public issue.

Include:
- what an attacker controls (a log line, an HTTP path or user agent, a username, a file on disk…)
- what Warden ends up doing (the command run, the file written, the ban or unban, the data sent to the LLM)
- the version or commit, and a minimal reproduction if possible

We aim to acknowledge reports within a few days and to fix confirmed issues before disclosing them.

## In scope

- **Read-only classifier bypasses:** a command that `safety.is_read_only` (or `safe_unattended`) wrongly allows. This allowlist is the security boundary for `observe`/`contain` mode and for everything that runs without LLM review in any mode (collectors, command triggers, `test_trigger`), so any way past it is a vulnerability.
- **Prompt injection that leads to action:** attacker-controlled data (logs, HTTP requests, usernames, process names) that makes the agent run commands, unban IPs, change configs, or email or exfiltrate data. A command that slips past the `full`-mode denylist (`safety.check_command`) is in scope when attacker-controlled data can lead the agent to run it.
- **Ban forgery:** a log line, user name, database name or protocol string that makes the sentinel ban an IP of the attacker's choosing instead of the attacker's own.
- **Secret exposure:** ways for the agent to read the Warden env file, private keys, password hashes or application `.env` files and send them to the LLM provider.
- **Endpoint pin bypasses:** any way to make Warden send a request — above all one carrying the API key — to a host other than the configured provider's, or over anything but verified https (see `warden/net.py`). Redirects, proxy environment variables, a tampered `LLM_BASE_URL` and shell writes to `/etc/warden/` are all meant to be closed off.
- **Self-DoS:** ways to get Warden to ban protected addresses (the operator, Cloudflare, its own IPs) or to lock the operator out.
- **Resource exhaustion:** inputs that make Warden's storage, memory or LLM spend grow without bound.

## Out of scope

- Attacks that require root on the host already.
- A hand-crafted `full`-mode denylist bypass with no attacker-controlled path to it. In `full` autonomy the agent is root, and the denylist is a guardrail against mistakes and naive injection, not a sandbox (see [CLAUDE.md](CLAUDE.md#full-autonomy-is-not-a-sandbox)). These are still useful: please open a normal issue so the guardrail can be tightened.
- The LLM giving a wrong *opinion* in a report. Please file those as normal issues; they're still very welcome.
