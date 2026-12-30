# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.8.x   | ✅ Current |
| < 0.8   | ❌         |

## Reporting a Vulnerability

If you discover a security vulnerability in TrueID, **please do not open a public issue.**

Report it privately through [GitHub Security Advisories](https://github.com/TadeuszWolfGang/TrueIDv2/security/advisories).
Click **Report a vulnerability** and submit the report to the repository maintainers.
You must be signed in to GitHub to use this private reporting channel.

### What to include

- Description of the vulnerability and its potential impact
- Steps to reproduce (proof of concept if possible)
- Affected version(s)
- Any suggested fix or mitigation

Use synthetic records. Do not send live identities, raw agent queues,
private keys, tokens or passwords.

### Release or signing incident

For an unexpected signer, changed package, suspicious workflow or policy
violation, stop using the affected download. Include the release URL, tag,
variant, SHA-256, observation time in UTC and redacted verification output.
The [Code signing policy](docs/CODE_SIGNING.md) states the expected unsigned
status and verification steps. See the [Privacy policy](docs/PRIVACY.md)
before sharing diagnostics or handling retained data.

Maintainers should pause releases, restrict affected credentials, preserve
evidence (source and run IDs, hashes, approvals and audit records), investigate
the root cause and notify affected operators. Cooperate with the SignPath
Foundation on complaints and any required withdrawal or revocation. For
suspected violations involving an actual Foundation signature, also follow
the [Foundation reporting procedure](https://signpath.org/terms.html#signpath-foundation-certificate-promises).
Identify affected artifacts publicly once safe and publish fixes under a
new version. Preserve the audit trail and never replace bytes under an
existing tag. Use the [agent rollback procedure](docs/WINDOWS_AGENT.md#installation-and-rollback)
only with a verified, unaffected version.

### Response timeline

- **Acknowledgement**: within 48 hours
- **Initial assessment**: within 5 business days
- **Fix or mitigation**: best effort, typically within 30 days for critical issues

### Disclosure

We follow coordinated disclosure. We will credit reporters in the release notes
unless they prefer to remain anonymous.

## Security Best Practices for Deployment

- Never expose the engine admin API (port `8080`) outside your internal network.
- Set `TRUEID_DEV_MODE=false` in production.
- Use TLS termination (reverse proxy or native certs) for the web dashboard.
- Use the [separate rotation procedures](docs/KEY_ROTATION.md) for JWT signing, engine authentication and stored credentials. Retain each data key separately for as long as its backups exist.
- Restrict RADIUS shared secrets to known NAS devices.
- Review the [Deployment Guide](docs/DEPLOYMENT.md) for hardening recommendations.
