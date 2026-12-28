# Rule credits

`rules/core` was written for this project and is under its Apache License 2.0.

`rules/sigmahq` and `rules-trial` are copies of detection rules from
the [SigmaHQ repository](https://github.com/SigmaHQ/sigma), commit
`7e5653f48a85fd2e12f79f2ead7451776e49dce0` (2026-12-22). They are licensed under
the [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License),
whose text is in `rules/LICENSE-DRL.md`.

The license lets you use, change and sell products with these rules, provided
that:

- each rule keeps its `author` field, this link and this license notice;
- **every alert a rule produces names the rule's author.** The engine does this
  in the `author` field, and any future console or export must keep it.

`rules/exceptions.yml` and `rules/demoted.txt` hold this project's own tuning,
kept apart from the public rules. On 2026-12-26 and 27 we also corrected 92 rules in
`rules/sigmahq` that matched ordinary work or asked for a field that does not exist. Each of these says under `changed` what we
changed and why. All others are unmodified.

24 rules in `rules/core` follow the idea of a public rule or query that did not fit as it
was. Each names its author and links it. The names of the drivers in
`vulnerable_driver_installed.yml` are from a SigmaHQ rule, so the Detection Rule License
covers that list.

## Community rules

`community/` here and in `rules-trial/` holds rules from other public collections,
fetched on 2026-12-25. `rulelab adopt` took them over: it skips rules we already
have and, for process starts, renames fields to Sysmon's names. Rules without an
identifier were given one.

| Folder | Source | License |
|---|---|---|
| `hayabusa` | github.com/Yamato-Security/hayabusa-rules | Detection Rule License 1.1 |
| `mdecrevoisier` | github.com/mdecrevoisier/SIGMA-detection-rules | CC0 1.0 |
| `tsale` | github.com/tsale/Sigma_rules, by Kostas (@Kostastsale), some with The DFIR Report | GPL-3.0 |
| `joesecurity` | github.com/joesecurity/sigma-rules, by Joe Security | GPL-3.0 |
| `splunk` | github.com/splunk/security_content, commit `f6a6e42` | Apache-2.0 |
| `microsoft` | github.com/Azure/Azure-Sentinel, commit `930df48` | MIT |

`splunk` and `microsoft` were not written as Sigma. `rulelab convert` translated
them from Splunk's and Microsoft's own query languages, so they are changed copies.
We also corrected 205 of them that matched ordinary work or could not match at all. Each of these says under
`changed` what was wrong with the original.
Each rule links its original first under `references`, keeps its author, and the
license text is in its folder. `rules-trial/community/reasons.tsv` says why each of
the others is not active.

One `mdecrevoisier` rule lost a comment that quoted a complete attack, because
Microsoft Defender quarantined the file for it. To see which files Defender would
object to, without letting it touch them:

```powershell
& "C:\Program Files\Windows Defender\MpCmdRun.exe" -Scan -ScanType 3 -File <full path of rules> -DisableRemediation
```

The folders `tsale` and `joesecurity` are under the GPL-3.0, not this project's Apache
License. Each holds the license text. Their rules are copies that `rulelab adopt` changed
on 2026-12-25 as described above. On 2026-12-26 and 27 we also corrected two rules in
`joesecurity`, and seven in `mdecrevoisier` and one in `hayabusa`, which say so under `changed`. Passing them on, changed or not, means keeping their
authors, that text and the GPL-3.0. They are separate files that the program only reads,
so they can be left out without changing it.

A community rule is active only if it is medium level or higher, stayed silent on
every set of clean logs, caught at least one recorded attack, and does not
repeat what another active rule says. Converted rules that match ordinary work, such
as any use of one Windows tool, stay in trial even if they passed. We switched on 24 more
after correcting them, because each then caught a recorded attack that nothing else did.
