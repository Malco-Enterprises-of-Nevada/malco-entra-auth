# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub:
[Report a vulnerability](https://github.com/Malco-Enterprises-of-Nevada/malco-entra-auth/security/advisories/new)
(also on the **Security** tab). Please don't open a public issue or pull request
for one. The report stays private between you and the maintainers.

A useful report includes:

- the package version (or commit) affected
- steps or a minimal Express app that reproduces it
- what an attacker gains, e.g. signing in as someone else or bypassing the domain guard

Anything that breaks one of the guarantees in the README's security contract
(state check, session regeneration, guest/domain guard, `returnTo` sanitizing,
single-use state, and so on) counts as a vulnerability.

## Supported versions

Fixes are released as a new version of
[`malco-entra-auth`](https://www.npmjs.com/package/malco-entra-auth) from `main`.
Older versions don't get backports, so upgrade to the latest release.
