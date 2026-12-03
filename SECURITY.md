# Security Policy

MOIRÉ is privacy and security software. Vulnerability reports are welcome
and are treated with priority.

## Reporting a vulnerability

Send reports to **moire.security@proton.me**. Please do not open a public
issue for a vulnerability before it is fixed.

A useful report contains:

- the affected version (release tag or commit) and platform (Tails, Linux
  desktop, Raspberry Pi node);
- a description of the issue and its impact;
- steps to reproduce, or a proof of concept;
- any suggested fix.

Encrypt your report end to end if you can: Proton Mail to Proton Mail is
encrypted automatically; from another provider, ask for a PGP key in a first,
non-sensitive message.

## What to expect

- Acknowledgement within 7 days.
- An initial assessment within 14 days.
- Coordinated disclosure: we agree on a publication date with you, normally
  once a fix is released and no later than 90 days after the report, unless
  the issue is actively exploited.
- Credit in the release notes, if you want it.

Reporting and publishing security research is explicitly permitted by the
license (LICENSE, section 3), whether or not your use of MOIRÉ is commercial.

## Scope

In scope:

- the Key Mesh ratchet, header encryption, envelopes and file packets
  (`internal/moireproto/`);
- Cwtch integration, invitations, sub-profiles, file transfer, cover traffic,
  duress and Burn Identity (`cwtch/`);
- the bridge protocol, the headless node and its control socket
  (`bridge/`, `cmd/`);
- data-directory safety, panic, duress guard and erasure (`privacy/`);
- Tor integration and control-port handling (`internal/tor/`);
- the launchers, the onion-grater profile, the systemd unit and the Tor-only
  firewall (`packaging/`);
- the Flutter UI (`ui/`);
- the published release archives.

Out of scope (please report these upstream):

- vulnerabilities in Tor, Tails, Cwtch, Flutter, SQLCipher or the operating
  system, unless MOIRÉ uses them incorrectly;
- the known limitations documented in `AUDIT-FINAL.txt` (section 8) and
  `specifications/threat-model.md`, such as best-effort zeroization in Go,
  best-effort erasure on flash storage, and traffic analysis by a global
  passive adversary — unless you show they are worse than documented.

## Supported versions

| Version | Supported |
| --- | --- |
| v4.0-release (Stage 4) | Yes |
| v3.1-verified and older | No — contacts must be invited again under Stage 4 |

## Audit status

MOIRÉ has been self-audited (`AUDIT-FINAL.txt`) but has not yet been
audited by an independent third party.
