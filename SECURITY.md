# Security policy

## Scope

`pe-triage` parses untrusted executables. The parser is the attack surface: it
reads attacker-controlled offsets, sizes and strings out of files that exist
specifically to be hostile.

Security-relevant bugs in this project are therefore things like:

- A read outside the input buffer, or a crash other than `PeParseError`
- An unbounded loop or allocation driven by a header field
- A path where malformed input causes the process to hang
- Any execution of parsed content

A heuristic that misses a packed sample, or flags a clean one, is a correctness
issue rather than a vulnerability. Open a normal issue for those.

## Reporting

Report suspected vulnerabilities through GitHub's private advisory form:

<https://github.com/codeAi55/pe-triage/security/advisories/new>

Please do not open a public issue for an out-of-bounds read or a hang until it
has been fixed.

Include the input that triggers it where you can. A minimal synthesised PE is
more useful than a real sample, and avoids sending malware around; the helpers in
`tests/builder.py` can usually produce one.

## Expectations

This is a personal project maintained by one person, not a funded product. I will
acknowledge a report when I see it and fix what I can reproduce. I cannot promise
a response time, and there is no bounty.

## Supported versions

Only the latest release on `main` receives fixes.
