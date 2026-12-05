# Farewell Claimer

[![CI](https://github.com/farewell-world/farewell-claimer/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/farewell-world/farewell-claimer/actions/workflows/ci.yml?query=branch%3Amain)

<p align="center"> <img src="assets/farewell-logo.png" alt="Farewell Logo" width="600"/> </p>

A command-line tool for Farewell message claimers to send emails to recipients and generate zk-email proofs for claiming rewards on the Farewell smart contract.

## Overview

When someone passes away and their Farewell messages are released, claimers need to:
1. Email each recipient the encrypted message and its **delivery package**, the line `Farewell-Package: v1:<sender>:<index>:<s>:<keccak256(C)>:<enc>:<kdf>` that carries the on-chain key share `s`
2. Prove with zk-email that a DKIM-signed email to each committed recipient carried that package
3. Submit the proofs to the smart contract to claim any attached rewards

This tool automates steps 1 and 2. The claimer never decrypts the message: only the recipient holds `s'`.

**Full Guide**: See [docs/claimer-guide.md](docs/claimer-guide.md) for step-by-step instructions.

## Features

- **Interactive CLI** with colorful, user-friendly interface
- **Gmail OAuth 2.0** - No password needed! Just authorize via browser (recommended)
- **Multiple email providers** - Gmail, Outlook, Yahoo, iCloud, Zoho, or custom SMTP
- **Batch sending** - Send to multiple recipients in one session
- **Delivery package check** - Rebuilds the package line from the claim package and refuses mismatches
- **Proof generation** - `--prove` turns DKIM-signed `.eml` files into a `delivery-proof.json` for `proveDelivery` (circuit v3, via `tools/prove_zkemail.mjs`)
- **Connection testing** - Validates SMTP credentials before sending

## Installation

### Requirements

- Python 3.8+
- Node.js 22+ for the prover (`tools/`)

### Quick Start (Recommended)

Create a virtual environment and install dependencies:

```bash
# Create virtual environment
python3 -m venv .venv

# Activate it
source .venv/bin/activate  # Linux/macOS
# or: .venv\Scripts\activate  # Windows

# Install dependencies
pip install -r requirements.txt
```

### Alternative: Install with pipx

If you just want to run the tool without setting up a dev environment:

```bash
pipx install colorama
python3 farewell_claimer.py
```

### Why a virtual environment?

Modern Linux distributions (Ubuntu 23.04+, Debian 12+, Fedora 38+) use PEP 668 to prevent system-wide pip installations, which protects your system Python. Using a virtual environment is the recommended approach.

## Usage

### 1. Send the delivery emails

1. Claim a message on the [Farewell UI](https://farewell.world) and download the claim package JSON
2. Run the tool with it:

```bash
python farewell_claimer.py claim-package.json
```

3. Choose an email provider; the tool sends one plain-text email per recipient. Each email contains a short explanation, the ciphertext (`Farewell-Ciphertext:` block) and, as its last line, the delivery package. The `To:` header is the bare recipient address.

### 2. Prove delivery

The provider adds the DKIM signature when it sends, so the copy saved by the tool cannot be proven. Download the DKIM-signed copy of each email as `.eml` ("Show original" / "Download message" on the received email, or on the provider's Sent copy if it carries a `DKIM-Signature` header), then:

```bash
export FAREWELL_PROVER_CMD="node tools/prove_zkemail.mjs"
python farewell_claimer.py claim-package.json --prove signed_1.eml signed_2.eml
```

Each `.eml` is matched to its recipient by its `To:` header. The tool checks that the body carries this message's package line, runs the prover, and writes `delivery-proof.json`. Without `FAREWELL_PROVER_CMD`, the proof is a placeholder that the contract rejects.

Prover setup:

```bash
cd tools && npm install
# Circuit artifacts built from the v3 circuit (farewell-core circuits/build.sh + setup.sh):
#   tools/artifacts/farewell_delivery.wasm
#   tools/artifacts/farewell_delivery_final.zkey
# Install rapidsnark (or set FAREWELL_USE_SNARKJS=1 and have ~20 GB RAM)
npm test   # set FAREWELL_CIRCUIT_WASM=<v3 wasm> to also run the witness test
```

### Claim package format

The claim package (version 3) is exported by the Farewell UI after claiming:

```json
{
  "type": "farewell-claim-package",
  "version": 3,
  "owner": "0x...",
  "messageIndex": 0,
  "recipients": ["alice@example.com"],
  "skShare": "0x...",
  "encryptedPayload": "0x...",
  "contentHash": "0x...",
  "deliveryPackage": "Farewell-Package: v1:...",
  "deliveryCommitment": "0x...",
  "cryptoScheme": "AES-128-GCM",
  "subject": "Farewell Message Delivery",
  "senderName": "Alice"
}
```

`skShare` may be hex or decimal. The tool rebuilds the package line from `owner`, `messageIndex`, `skShare`, `encryptedPayload` and `cryptoScheme` (`""`/`"AES-128-GCM"` gives `01:00`, `"AES-128-GCM;SHAKE128"` gives `01:01`) and stops if `deliveryPackage` differs. `deliveryCommitment` (the on-chain `Poseidon6` commitment) is checked by the prover. `senderName` is optional and only used in the email text. See [docs/proof-structure.md](docs/proof-structure.md).

### Email Provider Setup

#### Gmail with OAuth 2.0 (Recommended)

The easiest and most secure option - no password required!

**One-time setup:**
1. Go to [Google Cloud Console](https://console.cloud.google.com/)
2. Create a new project (or select existing)
3. Enable the **Gmail API**:
   - Go to "APIs & Services" → "Library"
   - Search for "Gmail API" and enable it
4. Create OAuth credentials:
   - Go to "APIs & Services" → "Credentials"
   - Click "Create Credentials" → "OAuth client ID"
   - Select "Desktop app" as application type
   - Download the JSON file
5. Save the file as `credentials.json` in the farewell-claimer directory

**Usage:**
- Run the tool and select "Gmail (OAuth 2.0)"
- A browser window opens for you to sign in
- Grant permission to send emails
- Done! Token is saved for future use

#### Gmail with App Password (Alternative)
- Enable 2-Factor Authentication
- Generate an [App Password](https://support.google.com/accounts/answer/185833)
- Use the App Password instead of your regular password

#### Outlook/Hotmail
- Use your regular credentials
- May need to enable "Less secure apps" in account settings

#### Yahoo
- Generate an [App Password](https://help.yahoo.com/kb/generate-third-party-passwords-sln15241.html)

#### iCloud
- Generate an [App-Specific Password](https://support.apple.com/en-us/HT204397)

### Output Files

```
farewell_proofs_YYYYMMDD_HHMMSS/
├── sent_1_user_at_example_com.eml     # Copy of what was sent (no DKIM signature)
├── proof_0_user_at_example_com.json   # Per-recipient proof (--prove)
└── delivery-proof.json                # DeliveryProofJson for the Farewell UI (--prove)
```

### Claiming Rewards

1. In the [Farewell UI](https://farewell.world) Claim tab, upload `delivery-proof.json` and submit the proofs (`proveDelivery` on the Farewell core contract, Sepolia `0x2e54f11aA462750bF0fAAe78eeB986b838B44ffF`)
2. Once every recipient is proven, claim the reward

## Development

### Setup

```bash
# Create and activate virtual environment
python3 -m venv .venv
source .venv/bin/activate  # Linux/macOS

# Install dev dependencies
pip install -r requirements-dev.txt
```

### Running Tests

```bash
# Make sure venv is activated
source .venv/bin/activate

# Run tests
pytest

# Run with coverage
pytest --cov=farewell_claimer --cov-report=term-missing

# Run specific test file
pytest tests/test_email.py -v
```

### Project Structure

```
farewell-claimer/
├── farewell_claimer.py      # Main CLI application (single file)
├── docs/
│   ├── claimer-guide.md     # Step-by-step user guide
│   └── proof-structure.md   # Delivery package, circuit and proof format
├── tools/
│   ├── prove_zkemail.mjs    # Groth16 prover (FAREWELL_PROVER_CMD)
│   └── test/                # Prover tests (node --test)
├── tests/
│   ├── conftest.py          # Test fixtures
│   ├── vectors.py           # Delivery package vectors shared with farewell-core
│   ├── test_smtp.py         # SMTP configuration tests
│   ├── test_email.py        # Email creation/sending tests
│   ├── test_proof.py        # Proof generation tests
│   └── test_ui.py           # UI helper tests
├── requirements.txt         # Runtime dependencies
├── requirements-dev.txt     # Development dependencies
├── pytest.ini              # Pytest configuration
└── README.md
```

## Security Considerations

- **OAuth Credentials**: Never commit `credentials.json` or `token.json` - they are in `.gitignore`
- **App Passwords**: If using SMTP, use app-specific passwords instead of your main account password
- **Email and Proof Files**: The `.eml` files contain the ciphertext and the key share `s`; with `s'` they decrypt the message. Keep them secure.

## How It Works

### Email Sending

1. Connects to your SMTP server with TLS (or the Gmail API)
2. Builds a single-part `text/plain` email: explanation, ciphertext, then the package line as the last line. ASCII bodies are sent as 7bit; non-ASCII prose uses quoted-printable, never base64
3. Sends it with the bare, lowercase recipient address as the only `To:` value

### Proof Generation

The v3 delivery circuit proves that a DKIM-signed email from a trusted provider key
- has the committed recipient as its exact `To:` value (salted Poseidon hash, public signal 0),
- was signed by a key whose hash is in the on-chain registry (signal 1),
- carries in its body the package line whose Poseidon commitment the sender stored (signal 2), and
- belongs to this sender (signal 3).

Because the package contains `s`, a valid proof shows that `s` was delivered.

## Troubleshooting

### Authentication Failed
- Verify your email and password
- For Gmail/Outlook/Yahoo, use an App Password instead of your regular password
- Check that 2FA is enabled if required

### Connection Timeout
- Check your internet connection
- Verify the SMTP server and port are correct
- Some networks block outgoing SMTP traffic

### Email Not Delivered
- Check the recipient's spam folder
- Verify the recipient email address is correct
- Some email providers have rate limits

## Disclaimer

This is a personal project by the author, who is employed by [Zama](https://www.zama.ai/). Farewell is **not** an official Zama product, and Zama bears no responsibility for its development, maintenance, or use. All views and code are the author's own.

## License

BSD 3-Clause License - see [LICENSE](LICENSE) for details.

## Related Projects

- [Farewell Protocol](https://farewell.world) - Main application
- [Farewell Core](https://github.com/farewell-world/farewell-core) - Smart contracts

## Support the Project

If you find Farewell interesting or useful, consider sending a donation on Ethereum or any EVM-compatible chain:

**`0x10fcc6f07a84bBaCd26e2827122be09830243da5`**

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.
