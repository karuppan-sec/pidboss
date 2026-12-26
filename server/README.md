# PIDboss server

Collects alerts from agents, shows them in a web portal and passes on orders to stop
a program, quarantine a file or isolate a machine. One program, one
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
server. To add a machine, choose Machines, then Add a machine, in the portal.

## Managing rules

| Page | What it is for |
|---|---|
| All rules | Search every rule, see how often it fired, and set it to on, watch only or off, or change its level |
| Suggestions | Rules that need a decision: noisy ones, trial rules that proved quiet, exceptions nobody needs |
| Exceptions | Matches known to be harmless, with the reason, an optional end, and how often each was used |
| Dismissed alerts | What was called a false alarm, by rule and program. Can be reopened |
| History | Every change, with undo |

- **Watch only** records matches under the rule without an alert, at most 200 per rule.
  It is the safe way to try a rule out.
- An exception is best made from an alert. Before saving, the page shows which stored
  alerts it would have hidden and how an attacker could misuse it.
- Machines with a sensor from before this feature keep their own rules. The server then
  applies levels, watch only, off and exceptions to the alerts they send.

## Orders to machines

Agents keep a request open and get an order within a moment. An order that nobody fetches
expires after an hour, one to isolate or reconnect after 7 days. An order goes to one
machine, once. The Response page lists every order with its outcome.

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
