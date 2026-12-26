# PIDboss server

Collects alerts from agents and shows them in a web portal. One program, one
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
