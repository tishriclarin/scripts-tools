# iPhone 18+ non-interactive security audit (iSH)

This toolset extends the existing supervised iPhone configuration profiles with an independent, **read-only** security audit for iSH. It never installs an MDM profile, changes iOS settings, claims root access, or prompts for security answers.

## Quick start (iSH Alpine Linux)

```sh
apk add bash jq diffutils
bash iphone-security/iphone-security-audit.sh --profile default
bash iphone-security/iphone-security-audit.sh --profile mid
bash iphone-security/iphone-security-audit.sh --profile high
bash iphone-security/iphone-security-audit.sh --profile ultra
```

Optional: `--settings /path/to/authorized-export.json` to import a native observation export; otherwise model/iOS build and privileged configuration remain **unknown**. Reports and history are saved under `./iPhone-Security-History` by default; override with `IPHONE_SECURITY_HOME`. Latest report is automatically copied through iSH `/dev/clipboard` when supported.

```sh
bash iphone-security/iphone-security-audit.sh --status
bash iphone-security/iphone-security-audit.sh --compare
bash iphone-security/iphone-security-audit.sh --copy-all
```

### Profiles

| Profile | Meaning |
| --- | --- |
| **Default** | No security setting changes; read-only baseline and monitoring. |
| **Mid** | Compare against balanced preferences such as 2FA, Stolen Device Protection, App Store distribution, six-digit passcode. |
| **High** | Compare against alphanumeric passcode, Lockdown Mode, installation restrictions and requested TLS 1.3 policy. |
| **Ultra** | Compare against strongest proposed requirements; unknown required controls are never counted as passing. |

**Policies are intentions, not actual device state or enforced configuration.** Some controls require supervision/MDM or user action, and some network-wide guarantees cannot be enforced on stock iOS. Never treat an external JSON value as independent attestation. The available iSH sandbox does not expose the iPhone's model, iOS version, apps, profiles, VPN, native DNS/certificates, or permission lists. The native export schema expects `{"observations":{"lockdown_mode":{"status":"verified","value":true}}}`; provenance and trust of that export are the operator's responsibility.

Do not publish personal device exports or diagnostic histories to GitHub. Existing supervised configuration profiles and external pairing bridges in this directory are separate components; their installation may be disruptive and must not be triggered by this auditor.
