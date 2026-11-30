# WIF Bunker

**Easy-to-set-up, hardware-backed Google Cloud service account credentials — with no key files on disk.**

> [!WARNING]
> **Beta Software** — WIF Bunker is under active development and has not yet been proven in production environments. It is suitable for development, testing, and non-critical workloads. Bug reports and field testing feedback are welcome via [Issues](https://github.com/jay0lee/wif-bunker/issues).

Google Cloud strongly recommends [avoiding downloaded service account key files](https://cloud.google.com/iam/docs/best-practices-for-managing-service-account-keys) because anyone who copies a JSON key file can use it from anywhere. On servers, workstations, or admin machines outside Google Cloud, replacing those key files usually meant standing up an external identity provider or wrestling with complex auth plumbing.

**WIF Bunker makes it simple.** It ties a Google Cloud service account directly to a hardware security chip you already have — like your computer's built-in TPM, a Mac's Secure Enclave, or a plugged-in YubiKey. Your private key never leaves the hardware, and your existing Google Cloud tools (`gcloud`, Python/Go/Node/Java apps, Terraform, GAM) keep working out of the box.

## Why Use WIF Bunker?

- **No stealable key files:** Even if someone copies every file off your machine, they cannot use your service account without physical access to your hardware.
- **No identity server to run:** You don't need Okta, Entra ID, or a public web server. Setup registers your hardware's public key directly with Google Cloud.
- **No surprise certificate expirations:** Unlike X.509 certificate federation (which enforces a 390-day maximum cert lifetime), your hardware's public key never expires on Google Cloud — rotate keys whenever you choose.
- **Works with your existing tools:** Generates a standard Google Cloud [Application Default Credentials](https://cloud.google.com/docs/authentication/application-default-credentials) (`adc.json`) file — no custom SDK patches or code rewrites.
- **Fast and unobtrusive:** Signs with your hardware key **once per hour** and caches the short-lived credential automatically, so scripts and apps stay snappy.
- **Cross-platform:** Pre-built binaries and installers for Linux (x64 & ARM64), macOS (Apple Silicon), and Windows (x64 & ARM64).

## Supported Hardware

WIF Bunker works with a hardware key you create once beforehand (it never resets or overwrites your hardware). Signing is handled through [jay0lee/dpop-signers](https://github.com/jay0lee/dpop-signers):

| Hardware | `--signer` value | One-Time Key Setup Guide |
|---|---|---|
| Linux TPM chip (TPM 2.0) | `linux-tpm` | [Linux TPM guide](https://github.com/jay0lee/dpop-signers/tree/main/linux-tpm) |
| Windows TPM / Certificate Store | `windows-certstore` | [Windows Certificate Store guide](https://github.com/jay0lee/dpop-signers/tree/main/windows-certstore) |
| Mac Secure Enclave (Apple Silicon) | `macos-secureenclave` | [macOS Secure Enclave guide](https://github.com/jay0lee/dpop-signers/tree/main/macos-secureenclave) |
| YubiKey 5 (PIV slot `9c`, `9a`, `9d`, or `9e`) | `yubikey` | [YubiKey guide](https://github.com/jay0lee/dpop-signers/tree/main/yubikey) |
| Smart card or HSM (PKCS#11) | `pkcs11` | [PKCS#11 guide](https://github.com/jay0lee/dpop-signers/tree/main/pkcs11) |
| FIDO2 security key (`previewSign`) | `fido2-previewsign` | [FIDO2 guide](https://github.com/jay0lee/dpop-signers/tree/main/fido2-previewsign) |
| Local key file *(testing / dev only)* | `software` | Standard P-256 (`ES256`) or RSA (`RS256`) PEM file |

## Quick Start

### 1. Install WIF Bunker

**Linux / macOS:**

```bash
bash <(curl -s -S -L https://raw.githubusercontent.com/jay0lee/wif-bunker/main/packaging/install.sh)
```

**Windows:**

Download and run the installer for your architecture (`windows-x86_64-setup.exe` or `windows-arm64-setup.exe`) from [Releases](https://github.com/jay0lee/wif-bunker/releases).

**From source (Python 3.10+):**

```bash
# On Linux, install system libraries for TPM and smart card support first:
# sudo apt install libpcsclite-dev libtss2-dev swig pkg-config

pip install git+https://github.com/jay0lee/wif-bunker.git
```

### 2. Connect your hardware to Google Cloud

Make sure you already have a Google Cloud project and service account (the same service account you would otherwise download a JSON key file for). WIF Bunker never creates projects or modifies project-wide IAM policies — it only configures Workload Identity Federation and grants your hardware key permission to impersonate that service account.

Run `wif-bunker setup` with no arguments for guided setup:

```bash
wif-bunker setup
```

WIF Bunker automatically detects hardware keys on your machine (Linux TPM, Mac Secure Enclave, Windows Certificate Store, or a plugged-in YubiKey). If you haven't created a hardware key yet, `wif-bunker setup` prints the exact one-time command for your OS right in the terminal.

Next, choose how you want to configure the Google Cloud side (interactively, or up front via `--gcp-mode`):
- **Automatic (`--gcp-mode auto`, default):** Signs you in via browser (or `--use-adc`), lists your accessible projects and service accounts, creates/updates the WIF pool, OIDC provider, and `roles/iam.workloadIdentityUser` binding, writes `bunker.json` + `adc.json`, and verifies live authentication.
- **Guided `gcloud` CLI (`--gcp-mode gcloud`):** Writes `jwks.json`, `bunker.json`, and `adc.json` locally (no third-party OAuth app needed), prints the exact copy-pasteable `gcloud` commands for your terminal or Cloud Shell, and verifies live authentication once you press Enter.
- **Guided Cloud Console (`--gcp-mode console`):** Writes `jwks.json`, `bunker.json`, and `adc.json` locally, prints direct `console.cloud.google.com` links with the exact values to paste/upload, and verifies live authentication once you press Enter.

<details>
<summary>Non-interactive / scripted examples</summary>

Every interactive prompt can be answered up front via CLI flags (`--signer`, `--gcp-mode`, `--service-account` / `--no-service-account`, `--project`, `--project-number`, `--skip-verify`). `--project` is inferred automatically from `--service-account`.

```bash
# Automatic GCP setup — Linux TPM (example handle 0x81000001)
wif-bunker setup \
  --gcp-mode auto \
  --signer linux-tpm --tpm-handle 0x81000001 \
  --service-account my-sa@my-project.iam.gserviceaccount.com

# Automatic GCP setup — YubiKey (slot 9c), Windows Cert Store, or macOS Secure Enclave
wif-bunker setup --signer yubikey --yubikey-slot 9c \
  --service-account my-sa@my-project.iam.gserviceaccount.com

wif-bunker setup --signer windows-certstore --windows-subject "WIF Bunker" \
  --service-account my-sa@my-project.iam.gserviceaccount.com

wif-bunker setup --signer macos-secureenclave --macos-label "wif-bunker" \
  --service-account my-sa@my-project.iam.gserviceaccount.com

# Guided gcloud or Cloud Console setup (writes jwks.json + bunker.json + adc.json locally)
wif-bunker setup \
  --gcp-mode gcloud \
  --signer windows-certstore --windows-subject "WIF Bunker" \
  --service-account my-sa@my-project.iam.gserviceaccount.com \
  --project-number 123456789012
```
</details>

<details>
<summary>Locked-down GCP environments (minimum IAM roles &amp; admin/Terraform pre-provisioning)</summary>

**If you use `--gcp-mode gcloud` or `--gcp-mode console`**, WIF Bunker makes **zero** Google Cloud admin API calls and requires no third-party OAuth app approval — you perform the steps directly in Google's own Cloud Console or `gcloud` / Cloud Shell.

**If you run automatic setup (`--gcp-mode auto`)**, you do **not** need Project Owner or Editor. The minimum IAM roles are:
- `roles/iam.workloadIdentityPoolAdmin` on the project hosting the WIF pool (plus `resourcemanager.projects.get`, or pass `--project-number` to skip project lookup)
- `roles/iam.serviceAccountAdmin` on the target service account (for `iam.serviceAccounts.setIamPolicy`)
- Enabled APIs on the project: `iam.googleapis.com`, `sts.googleapis.com`, and `iamcredentials.googleapis.com`

**If an administrator or Terraform provisions GCP resources separately:**
1. Export your hardware key's public JWKS file and hand `jwks.json` to your admin:
   ```bash
   wif-bunker jwk -o jwks.json
   ```
2. Once your admin creates the WIF pool, OIDC provider (mapping `google.subject = assertion.sub`), and `roles/iam.workloadIdentityUser` binding, generate your local `bunker.json` and `adc.json` silently with `--skip-gcp` (`--gcp-mode skip`):
   ```bash
   wif-bunker setup --skip-gcp \
     --project-number 123456789012 \
     --service-account my-sa@my-project.iam.gserviceaccount.com \
     --use-pool my-wif-pool \
     --use-provider my-oidc-provider \
     --subject my-workstation
   ```
</details>

### 3. Use your credentials

Apply the environment variables in your current shell, or persist them permanently for future shells, scripts, and scheduled tasks:

```bash
# Current shell only (macOS / Linux):
eval "$(wif-bunker env)"

# Current shell only (Windows PowerShell):
wif-bunker env | Invoke-Expression

# Persist permanently (Windows User env vars or ~/.zshrc / ~/.bashrc):
wif-bunker env --persist
```

*(Run `wif-bunker env --persist --unset` to remove persisted variables, or `wif-bunker status` anytime to inspect active credentials and test live Google Cloud authentication.)*

Any tool or library that supports Google Cloud Application Default Credentials now authenticates using your hardware key automatically:

```python
import google.auth

credentials, project = google.auth.default()
```

### Rotating to a new hardware key

Need to replace a YubiKey or rotate a TPM key? Re-run `wif-bunker setup` pointing at your existing pool, provider, and service account to update the public key in place:

```bash
wif-bunker setup \
  --signer linux-tpm --tpm-handle 0x81000001 \
  --use-pool bunker-wif-pool \
  --use-provider my-oidc-provider \
  --service-account my-sa@my-project.iam.gserviceaccount.com \
  --subject my-host
```

## Two Ways to Run

WIF Bunker supports two ways for your apps to get short-lived Google Cloud tokens. Most people can stick with the default.

### Default: On-demand mode (no background service)

Ready to use immediately after `wif-bunker setup`. Whenever an app needs credentials, Google's auth library runs `wif-bunker sign-jwt`, which asks your hardware to sign a proof once per hour and caches it in `.wif-bunker-jwt-cache.json`.

- **Best for:** Everyday CLI use, cron jobs, scripts, and Windows machines where running a local web server may trigger firewall or antivirus prompts.
- **Customization:** Pass `--jwt-lifetime` or `--executable-cache-file` to `setup` (or `--no-adc` if you only want `bunker.json`).

### Optional: Local caching agent (`wif-bunker agent`)

If you run shell scripts that spawn hundreds of separate short-lived processes per minute (or prefer RAM-only token caching with no cached JWT file on disk), you can run WIF Bunker's backup local agent:

```bash
wif-bunker agent --config bunker.json
```

The agent listens on `127.0.0.1` (authenticated with a private per-session secret), writes a **separate** `adc-agent.json` file (leaving your default `adc.json` untouched), and keeps the final Google Cloud access token cached **in memory only**. Point clients at `GOOGLE_APPLICATION_CREDENTIALS=/path/to/adc-agent.json` (`GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES` is not required while using the agent).

## How It Works

Under the hood, WIF Bunker uses standard Google Cloud features with no custom servers or modified Google libraries:

```mermaid
flowchart LR
    App["Your App or CLI\n(Python, gcloud, GAM, Terraform)"]
    ADC["Google Auth Library\n(reads adc.json)"]
    Bunker["WIF Bunker\n+ Hardware Key\n(TPM / YubiKey / Secure Enclave)"]
    GCP["Google Cloud\n(Workload Identity Federation\n+ Service Account)"]

    App -->|"Needs access token"| ADC
    ADC -->|"1. Request signed proof\n(once per hour)"| Bunker
    Bunker -->|"2. Short-lived signed token\n(private key stays in hardware)"| ADC
    ADC -->|"3. Exchange proof for\n1-hour Google access token"| GCP
    GCP -->|"4. Temporary Google\nCloud access token"| App
```

Here are the moving parts and Google's documentation if you'd like to dig deeper:

1. **Google Cloud [Workload Identity Federation](https://cloud.google.com/iam/docs/workload-identity-federation):** Instead of storing a service account private key on your machine, you tell Google Cloud to trust your hardware's *public* key by uploading it as a static key set on an [OIDC provider](https://cloud.google.com/iam/docs/workload-identity-federation-with-other-providers). Because the public key is uploaded directly to Google, Google never needs to reach back out to any external identity server.
2. **Hardware proof (`bunker.json`):** When credentials are needed, WIF Bunker asks your hardware chip to sign a small, short-lived identity token (`JWT`). Your `bunker.json` file only stores your Google Cloud resource names, the public key, and the pointer to your hardware slot/handle — never a private key.
3. **[Application Default Credentials](https://cloud.google.com/docs/authentication/application-default-credentials) (`adc.json`):** `adc.json` is a standard [Google Cloud external account configuration file](https://cloud.google.com/iam/docs/workload-identity-federation-with-other-clouds) that tells Google's client libraries how to get that signed proof (either by running `wif-bunker sign-jwt` on demand, or by calling `wif-bunker agent` on `127.0.0.1`).
4. **Short-lived [Service Account Impersonation](https://cloud.google.com/iam/docs/impersonating-service-accounts):** Google's Security Token Service verifies the hardware signature against the pinned public key and issues a temporary 1-hour access token for your service account.

## Command Reference

| Command | What it does |
|---|---|
| `wif-bunker setup` | Link a hardware key to Google Cloud and save `bunker.json` and `adc.json` |
| `wif-bunker env` | Print, `eval`, or `--persist` the environment variables needed for your config |
| `wif-bunker jwk` | Export your hardware key's public JWKS JSON (for admins or Terraform) |
| `wif-bunker status` | Check active shell ADC, print missing env vars, and test live Google Cloud auth |
| `wif-bunker agent` | Run the optional backup localhost token-caching agent (writes `adc-agent.json`) |
| `wif-bunker version` | Show installed version, available hardware signers, and system diagnostics |

Run `wif-bunker <command> --help` to see all flags for any command.

## Security & Trust

- **Private keys stay in hardware:** Neither `bunker.json` nor `adc.json` contains private key material.
- **No external identity provider to secure or host:** Google validates signatures directly against the public key uploaded during `setup`.
- **Memory-only agent cache:** When using `wif-bunker agent`, Google access tokens are cached only in RAM and the localhost endpoint requires a per-session 256-bit secret stored with `0600` permissions.
- **Signed releases:** Official binaries are signed and notarized (macOS), code-signed (Windows), and published with GitHub SLSA build provenance (`gh attestation verify`).

> **Looking for the older X.509 / mTLS engine (`hardmTLS`)?** It has been preserved in its own standalone repository at [jay0lee/hardmtls](https://github.com/jay0lee/hardmtls).

## License

Apache License 2.0 — see [LICENSE](LICENSE) for details.
