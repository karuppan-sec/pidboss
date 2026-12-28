# PIDboss server

Collects alerts from agents, shows them in a web portal and passes on orders, such as to
stop a program, isolate a machine or show what runs on it. One program, one
data folder, no other software needed.

## Run

```sh
cargo build --release
```

```sh
target/release/edr-server --data data --agents 100.64.0.1:8420 --portal 100.64.0.1:8421 --rules collection
```

`collection` holds copies of this project's `rules` and `rules-trial` folders. The
server reads them when it starts, so restart it after updating them. Without
`--rules`, machines keep running the rules they were installed with.

On first start it writes a setup code to `data/setup-code`. The portal asks for it
before you choose the password, so nobody else on the network can claim the
server. To add a machine, choose Machines, then Add a machine, in the portal. The steps from the
download to the first alert are in [INSTALL.md](../INSTALL.md).

## Managing rules

| Page | What it is for |
|---|---|
| All rules | Search every rule, see how often it fired, and set it to on, watch only or off, or change its level |
| ATT&CK matrix | The same rules by what they look for: every tactic and technique with how many rules are on and off. A click on a technique lists its rules, by sub-technique, and any of them can be switched there |
| Suggestions | Rules that need a decision: noisy ones, trial rules that proved quiet, exceptions nobody needs |
| Exceptions | Matches known to be harmless, with the reason, an optional end, and how often each was used |
| Dismissed alerts | What was called a false alarm, by rule and program. Can be reopened |
| History | Every change, with undo |

- **Watch only** records matches under the rule without an alert, at most 200 per rule.
  It is the safe way to try a rule out.
- An exception is best made from an alert. Before saving, the page shows which stored
  alerts it would have hidden and how an attacker could misuse it.
- A rule in the matrix knows some ways of doing a technique, not every way, so a
  technique with rules is not a technique that is always caught.
- Rules are placed by the technique numbers their authors gave them. Numbers that MITRE
  has retired lead to the present ones. Where an author named none, `attack/placed.json`
  holds our own reading, and the rule says so. A few that only record that something
  happened have no technique.
- Machines with a sensor from before this feature keep their own rules. The server then
  applies levels, watch only, off and exceptions to the alerts they send.

The names in `attack/attack.json` are from [MITRE ATT&CK](https://attack.mitre.org) 20.2.
© The MITRE Corporation. This work is reproduced and distributed with the permission of
The MITRE Corporation.

### Your own rules

**Upload rules** on the Rules page takes files in the [Sigma](https://sigmahq.io) format,
or pasted text. It says which rules can be used and what is wrong with the others. New
rules start in watch only unless you choose otherwise. They are kept in the database,
apart from the collection, so an update leaves them alone. Uploading a rule with the same
id replaces your earlier version. A rule without an id gets one.

## Orders to machines

Agents keep a request open and get an order within a moment. An order that nobody fetches
expires after an hour, one to isolate or reconnect after 7 days. An order goes to one
machine, once. The Response page lists every order with its outcome.

A command typed for a machine waits two minutes for it and is never sent twice, because it
may have done something already. What it answered is kept with the order. Commands other
than `run` only look; `run` must be allowed on the machine itself.

## Security

- Agents connect over TLS and accept only this server's own certificate, which
  they receive with the enrollment code. A code works once, for one hour.
- The portal speaks plain HTTP, so it only starts on `127.0.0.1` or a Tailscale
  address, where traffic is already encrypted.
- Keys, codes and sessions are stored as hashes; the password with Argon2.
- Alerts contain text chosen by attackers. The page shows it only as text, and its
  content policy forbids any script but its own.
- `data/key.pem` and `data/edr.db` are private. Anyone who can read them can pose as the
  server or read every alert.

Losing `data/certificate.pem` or `data/key.pem` means enrolling every machine again.

## Backups

`scripts/backup-server.py` keeps encrypted copies of the server's data on a Windows PC
that reaches the server over SSH. It needs Python 3.12 or later and Git for Windows. The
server encrypts each copy before sending it, so antivirus finds nothing to object to. Put
the script in a folder of its own, run `setup <ssh host>` once, then `run` daily, for
example from Task Scheduler. It checks each copy by opening it and keeps the last 14.
`restore <file>` unpacks one into a new folder on the server.

Only the Windows account that ran `setup` can open the copies. If that account and the
server are both lost, so are the backups.
