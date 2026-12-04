# Farewell Claimer Guide

This guide explains how to claim rewards from Farewell messages by proving email delivery using zk-email proofs.

## Overview

When someone passes away and their Farewell messages are released, claimers can:
1. Claim the message and download a claim package from the Farewell UI
2. Use this tool to email each recipient the ciphertext and the message's delivery package (which carries the on-chain key share `s`)
3. Prove delivery using zk-email
4. Claim any attached reward

```
 Farewell UI                    farewell-claimer                    Farewell UI
 ───────────                    ────────────────                    ───────────
 Mark deceased                  Load claim package JSON             Upload delivery-proof.json
 Claim & retrieve         ───>  Send email to each recipient  ───> Submit proofs on-chain
 Download claim package         --prove on DKIM-signed copies       Claim reward
```

The claimer never decrypts the message. Recipients decrypt it with their secret `s'` (or passphrase) and the email they receive.

## Prerequisites

- A claimed Farewell message (you must have called `claim()` on the contract)
- Access to an email account (Gmail recommended with OAuth 2.0)
- Python 3.8+ installed
- The [farewell-claimer](https://github.com/farewell-world/farewell-claimer) tool

## Step 1: Install the Claimer Tool

```bash
# Clone the repository
git clone https://github.com/farewell-world/farewell-claimer.git
cd farewell-claimer

# Create virtual environment
python3 -m venv .venv
source .venv/bin/activate  # Linux/macOS
# or: .venv\Scripts\activate  # Windows

# Install dependencies
pip install -r requirements.txt
```

## Step 2: Claim & Retrieve on the Farewell UI

1. Go to the [Farewell UI](https://farewell.world)
2. Navigate to the **Claim** tab
3. Enter the deceased user's address and message index
4. Click **Mark Deceased** (if not already done)
5. Click **Claim & Retrieve** — this calls `claim()` then `retrieve()` on the contract
6. You'll see the retrieved recipient email and sk share (the on-chain half of the decryption key)

## Step 3: Download the Claim Package

After claiming, click **Download Claim Package** to get a JSON file (version 3):

```json
{
  "type": "farewell-claim-package",
  "version": 3,
  "owner": "0x...",
  "messageIndex": 0,
  "recipients": ["recipient@example.com"],
  "skShare": "0x...",
  "encryptedPayload": "0x...",
  "deliveryPackage": "Farewell-Package: v1:...",
  "deliveryCommitment": "0x...",
  "cryptoScheme": "AES-128-GCM",
  "subject": "Farewell Message Delivery",
  "senderName": "Alice"
}
```

`deliveryPackage` is the line the email must carry; `deliveryCommitment` is its Poseidon commitment, stored on-chain by the sender. The tool rebuilds the line from the other fields and stops if they disagree.

## Step 4: Set Up Gmail OAuth (Recommended)

For the easiest experience, set up Gmail OAuth 2.0:

1. Go to [Google Cloud Console](https://console.cloud.google.com/)
2. Create a new project or select an existing one
3. Enable the **Gmail API**:
   - Navigate to "APIs & Services" > "Library"
   - Search for "Gmail API" and enable it
4. Create OAuth credentials:
   - Go to "APIs & Services" > "Credentials"
   - Click "Create Credentials" > "OAuth client ID"
   - Select "Desktop app" as application type
   - Download the JSON file
5. Save the file as `credentials.json` in the farewell-claimer directory

## Step 5: Send the Email

```bash
python farewell_claimer.py farewell-claim-*.json
```

The tool will:
1. Check the claim package and rebuild the delivery package line
2. Ask you to select an email provider (Gmail OAuth recommended)
3. Send one plain-text email per recipient: an explanation, the ciphertext, and the package line as the last line. The `To:` header is the bare recipient address; do not edit or forward the email
4. Save a copy of what was sent (`sent_*.eml`)

The saved copy has no DKIM signature (the provider adds it when sending), so it cannot be proven.

## Step 6: Prove Delivery

1. Download the DKIM-signed copy of each email as `.eml` ("Show original" then "Download original" in Gmail, on the received email or on your Sent copy if it shows a `DKIM-Signature` header)
2. Set up the prover once (`cd tools && npm install`, v3 circuit artifacts in `tools/artifacts/`, rapidsnark installed)
3. Generate the proofs:
   ```bash
   export FAREWELL_PROVER_CMD="node tools/prove_zkemail.mjs"
   python farewell_claimer.py farewell-claim-*.json --prove signed_1.eml signed_2.eml
   ```
4. In the **Submit Proof** section of the Claim tab, upload `delivery-proof.json` and click **Submit Delivery Proofs**. The proofs are verified on-chain by `proveDelivery`

## Step 7: Claim the Reward

Once all recipients have been proven:

1. The **Claim Reward** button becomes active
2. Click it to withdraw the attached reward (ETH, ERC-20 or ERC-7984)
3. The reward is transferred to your wallet

## Email Provider Options

### Gmail with OAuth 2.0 (Recommended)
- No password needed
- Most secure option
- Requires one-time setup (see Step 4)

### Gmail with App Password
- Enable 2-Factor Authentication
- Generate an [App Password](https://support.google.com/accounts/answer/185833)

### Other Providers
- **Outlook**: Use regular credentials
- **Yahoo**: Generate an [App Password](https://help.yahoo.com/kb/generate-third-party-passwords-sln15241.html)
- **iCloud**: Generate an [App-Specific Password](https://support.apple.com/en-us/HT204397)

## Troubleshooting

### "deliveryPackage does not match"
- The claim package fields were edited or come from different messages. Download the claim package again.

### "The email body does not contain this message's delivery package line"
- The `.eml` is not the delivery email of this message, or the provider rewrote the body. Use the DKIM-signed original.

### "Authentication Failed"
- For Gmail, use OAuth 2.0 or an App Password (not your regular password)
- Ensure 2FA is enabled on your account

### "Connection Timeout"
- Check your internet connection
- Some networks block SMTP traffic on port 587

### "Email Not Delivered"
- Check the recipient's spam folder
- Verify the email address is correct

## Security Notes

- **Never commit** `credentials.json` or `token.json` to git
- **Keep `.eml` files secure**: they contain the ciphertext and the key share `s`
- `s` together with `s'` decrypts the message; treat both as sensitive

## How ZK-Email Proofs Work

The proof system verifies:
1. The email was signed with a DKIM key whose hash is in the on-chain registry
2. The signed `To:` value is the committed recipient (salted Poseidon hash stored on-chain)
3. The signed body carries the package line whose commitment the sender stored, so it delivered `s`

It does not prove that the recipient read the email. See [proof-structure.md](./proof-structure.md).

## Related Documentation

- [farewell-claimer README](https://github.com/farewell-world/farewell-claimer)
- [farewell-core Protocol](https://github.com/farewell-world/farewell-core)
- [zk.email Documentation](https://docs.zk.email/)
