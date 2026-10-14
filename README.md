# cspmap

Pull the third-party domains a site trusts out of its CSP header.

## Features

- parses CSP & CSP-Report-Only, hosts grouped per directive
- flags unsafe-inline/eval, wildcards, http:/data: sources
- flags missing object-src / base-uri / frame-ancestors hardening
- `--fail-on-warn` exit code for CI gating
- optional DNS resolution; standard library only (no requests/tldextract)

## Usage

```
    python cspmap.py https://github.com
    python cspmap.py example.com -r -j
    python cspmap.py x -p "default-src 'self'; script-src *"
    python cspmap.py example.com --fail-on-warn
```

Run `python cspmap.py -h` for all options.

## Requirements

Python 3.9+ and the standard library only (no third-party packages).
Running the tests needs `pytest` (`pip install pytest`).

## Tests

```
    python -m pytest -q
```

CI runs the suite on Python 3.9, 3.11 and 3.13 for every push and pull request.

## Scope / ethics

This is a security tool. Only use it against systems you own or are explicitly
authorised to test.

## Credits & license

Reworked from [0xbharath/domains-from-csp](https://github.com/0xbharath/domains-from-csp) by Bharath,
used under the MIT License. The original license text is kept in `LICENSE`.
This reworked version is a substantial rewrite; significant new code is
Copyright (c) 2026 and released under the same MIT License.
