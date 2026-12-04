# CLAUDE.md - Farewell Claimer

## Project Overview

Farewell Claimer is a Python CLI tool that helps claimers send farewell messages to recipients and generate zk-email proofs for claiming rewards on the Farewell smart contract.

**Status**: Functional proof-of-concept. Works with the Farewell protocol on Sepolia testnet.

**Live Demo**: https://farewell.world

**License**: BSD 3-Clause

## Repository Structure

```
farewell-claimer/
├── farewell_claimer.py      # Main CLI application (single file)
├── tests/
│   ├── __init__.py
│   ├── conftest.py          # Test fixtures
│   ├── test_smtp.py         # SMTP configuration tests
│   ├── test_email.py        # Email creation/sending tests
│   ├── test_proof.py        # Delivery package, proof and --prove tests
│   ├── test_ui.py           # UI helper tests
│   └── vectors.py           # Delivery package vectors (farewell-core reference)
├── tools/
│   ├── prove_zkemail.mjs    # Groth16 prover for circuit v3 (FAREWELL_PROVER_CMD)
│   ├── package.json
│   └── test/                # node --test suite for the prover
├── docs/
│   ├── claimer-guide.md     # Step-by-step user guide
│   └── proof-structure.md   # Delivery proof format & verification spec
├── assets/
│   └── farewell-logo.png    # Project logo
├── requirements.txt         # Runtime dependencies
├── requirements-dev.txt     # Development dependencies
├── pytest.ini              # Pytest configuration
└── README.md
```

## Quick Start

```bash
# Create virtual environment (recommended for PEP 668 compliance)
python3 -m venv .venv
source .venv/bin/activate  # Linux/macOS

# Install dependencies
pip install -r requirements.txt

# Send the delivery emails for a claim package from the Farewell UI
python farewell_claimer.py claim.json

# Prove delivery from the DKIM-signed copies
FAREWELL_PROVER_CMD="node tools/prove_zkemail.mjs" python farewell_claimer.py claim.json --prove signed.eml
```

## Key Technologies

- **Language**: Python 3.8+
- **Email**: SMTP/STARTTLS, Gmail OAuth 2.0 via API
- **Dependencies**: colorama, google-auth-oauthlib, google-api-python-client, eth-utils (keccak256); prover: Node 22, snarkjs, @zk-email/helpers, poseidon-lite
- **Testing**: pytest

## Application Architecture

### Single-File Design

The entire application is in `farewell_claimer.py` for easy distribution and portability. Key components:

1. **Data Classes**
   - `SMTPConfig` - Email server configuration

2. **SMTP Providers**
   - Gmail (OAuth 2.0 - recommended)
   - Gmail (App Password)
   - Outlook/Hotmail
   - Yahoo
   - iCloud
   - Zoho
   - Custom SMTP

3. **Core Functions**
   - `build_delivery_package()` / `parse_delivery_package()` - The 174-byte `Farewell-Package: v1:` line (circuit v3)
   - `create_farewell_email()` - Single-part text/plain email ending with the package line
   - `send_email()` / `send_email_gmail_api()` - Send via SMTP or Gmail API
   - `prove_flow()` - `--prove`: DKIM-signed .eml files to `delivery-proof.json`
   - `generate_proof_data()` - Calls `FAREWELL_PROVER_CMD` (tools/prove_zkemail.mjs)

### Gmail OAuth Flow

1. User places `credentials.json` (from Google Cloud Console) in working directory
2. On first run, browser opens for OAuth consent
3. Token saved to `token.json` for future use
4. Required scopes: `gmail.send`, `gmail.compose`, `gmail.metadata`

### Email Format

One `text/plain` part, no HTML alternative, no attachment. The package line is the last line, so the prover can precompute the SHA-256 of everything before it:

```
[explanation for the recipient]

Farewell-Ciphertext:
<hex(C), 64 chars per line>

Farewell-Package: v1:<sender>:<index>:<s>:<keccak256(C)>:<enc>:<kdf>
```

The `To:` header must be the bare, lowercase recipient address: the circuit hashes the signed `To:` value and compares it with the on-chain salted Poseidon commitment. ASCII bodies are sent 7bit; non-ASCII bodies use quoted-printable (never base64). The sender stored `deliveryCommitment = Poseidon6(PackBytes(line))` on-chain; see docs/proof-structure.md.

## CLI Interface

### Input Modes

```bash
python farewell_claimer.py claim.json                    # send the emails
python farewell_claimer.py claim.json --prove a.eml ...  # prove from DKIM-signed copies
```

Input is the claim package (version 3) from the Farewell UI Claim tab:
```json
{
  "type": "farewell-claim-package",
  "version": 3,
  "owner": "0x...",
  "messageIndex": 0,
  "recipients": ["alice@example.com"],
  "skShare": "0x... or decimal",
  "encryptedPayload": "0x...",
  "contentHash": "0x...",
  "deliveryPackage": "Farewell-Package: v1:...",
  "deliveryCommitment": "0x...",
  "cryptoScheme": "AES-128-GCM",
  "subject": "Farewell Message Delivery",
  "senderName": "Alice"
}
```
The claimer rebuilds the package line from `owner`, `messageIndex`, `skShare`, `encryptedPayload`, `cryptoScheme` and refuses a mismatching `deliveryPackage`. The prover checks `deliveryCommitment`. The claimer never decrypts.

### Output

```
farewell_proofs_YYYYMMDD_HHMMSS/
├── sent_1_user_at_example_com.eml     # copy of what was sent (no DKIM signature)
├── proof_0_user_at_example_com.json   # --prove
└── delivery-proof.json                # --prove
```

## Testing

```bash
# Activate virtual environment
source .venv/bin/activate

# Run all tests
pytest

# Run with coverage
pytest --cov=farewell_claimer --cov-report=term-missing

# Run specific test file
pytest tests/test_email.py -v
```

### Test Fixtures (`conftest.py`)

- `smtp_config` - Test SMTP configuration
- `mock_smtp` - Mocked SMTP connection
- `sample_eml_content` - Sample .eml for parsing tests
- `temp_output_dir` - Temporary directory for output files

## Key Functions Reference

### Email Creation

```python
def build_delivery_package(owner, message_index, sk_share: int, ciphertext_hex, crypto_scheme="") -> str
def create_farewell_email(sender_email, sender_name, recipient_email, subject,
                          message_body, ciphertext_hex, package_line) -> MIMEText
```

### Proof Generation & Validation

See [docs/proof-structure.md](docs/proof-structure.md) (synced with farewell-core).

```python
def generate_proof_data(eml_content, recipient_email, sender_address,
                        delivery_commitment, delivery_package=None) -> Dict
    # publicSignals: [recipientHash, dkimKeyHash, deliveryCommitment, senderAddress]
def prove_flow(message_file, eml_files, output_dir=None) -> Optional[str]
def build_delivery_proof(owner, message_index, recipient_proofs) -> Dict
def validate_delivery_proof(proof) -> Tuple[bool, str]
```

### Prover (tools/)

`tools/prove_zkemail.mjs` reads `{"recipient","senderAddress","deliveryCommitment","deliveryPackage"}` + the .eml on stdin and prints `{pA,pB,pC,publicSignals}`. Tests: `cd tools && npm install && npm test` (set `FAREWELL_CIRCUIT_WASM` to a v3 wasm to run the witness test).

## Development Guidelines

### Code Style
- Follow PEP 8
- Use type hints for function signatures
- Use dataclasses for structured data
- Colorama for terminal colors (cross-platform)

### Adding Email Providers

1. Add provider config to `SMTP_PROVIDERS` dict
2. Add option in `select_email_provider()` menu
3. Update README.md if special setup required

### Error Handling

- All SMTP operations wrapped in try/except
- User-friendly error messages with colorama formatting
- Connection testing before sending

## Cross-Project Compatibility: Farewell UI

**IMPORTANT**: `load_message_from_file()` / `_load_claim_package()` parse the claim package exported by the Farewell UI Claim tab, and `build_delivery_package()` must stay identical to farewell-core `test/helpers/deliveryPackage.ts` and the circuit (vectors in `tests/vectors.py`).

1. Detected by `type: "farewell-claim-package"`; only this format is accepted
2. Required: `recipients`, `owner`, `messageIndex`, `skShare`, `encryptedPayload`; `deliveryPackage` must match when present; `deliveryCommitment` is passed to the prover
3. The claimer does NOT decrypt; recipients use the farewell-decrypter with the received email
4. `recipients` order must follow the on-chain `recipientEmailHashes` order (it defines `recipientIndex`)

## Security Considerations

### Files to Protect
- `credentials.json` - OAuth client secrets (in .gitignore)
- `token.json` - OAuth access/refresh tokens (in .gitignore)
- `*.eml` files - Contain the ciphertext and the key share `s`

### App Passwords
When using SMTP (not OAuth), users should generate app-specific passwords rather than using their main account password.

## Workflow Integration

### Full Claiming Workflow

1. **Farewell UI**: Claim message, download the claim package JSON
2. **Claimer**: `python farewell_claimer.py claim.json` sends the emails
3. **Claimer**: Download the DKIM-signed copies, run `--prove` with `FAREWELL_PROVER_CMD` set
4. **Recipient**: Decrypts with farewell-decrypter (the email plus `s'` or the passphrase)
5. **Farewell UI**: Upload `delivery-proof.json`, submit proofs (`proveDelivery` on the core address, Sepolia `0x183e12Ed817b033a0a6Da4be88e41d09abd4192e`)
6. **Farewell UI**: Once all are proven, claim the reward

## Related Projects

- **Farewell UI**: https://farewell.world
- **Farewell Core**: https://github.com/farewell-world/farewell-core
- **Farewell Decrypter**: https://github.com/farewell-world/farewell-decrypter
- **zk-email**: https://prove.email

## Git Guidelines

- Use conventional commit messages (feat:, fix:, docs:, refactor:, etc.)
- Keep commits focused on a single logical change

## Maintenance Instructions

**IMPORTANT**: When making changes to this codebase:

1. **Update this CLAUDE.md** if CLI interface, functions, or architecture change
2. **Update README.md** if user-facing documentation changes
3. **Update docs/claimer-guide.md** if workflow changes
4. **Run tests** before committing: `pytest`
5. **Test with real email** (create test Gmail account for OAuth testing)
6. **Keep URL references** synchronized with https://farewell.world

### URL Consistency

The project URL appears in:
- `farewell_claimer.py` (email body text)
- `README.md`
- `docs/claimer-guide.md`

When updating the URL, search for all occurrences:
```bash
grep -r "farewell.world" .
```

Any AI agent working on this repository should ensure documentation stays synchronized with code changes.
