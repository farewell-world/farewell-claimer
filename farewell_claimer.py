#!/usr/bin/env python3
"""
Farewell Claimer Helper Script
==============================

A user-friendly tool to help Farewell message claimers:
1. Send emails to recipients with the message's delivery package (Farewell-Package line)
2. Export sent emails as .eml files
3. Generate zk-email proofs for the Farewell smart contract

Requirements:
    pip install colorama google-auth-oauthlib google-api-python-client cryptography

Usage:
    python farewell_claimer.py                      # Interactive mode
    python farewell_claimer.py message.json         # Load from file
    python farewell_claimer.py -f message.json      # Load from file (explicit)

Author: Farewell Protocol
License: BSD 3-Clause
"""

import os
import sys
import json
import smtplib
import hashlib
import time
import base64
import argparse
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.application import MIMEApplication
from email.utils import formatdate, make_msgid
from datetime import datetime
from pathlib import Path
from typing import Optional, Dict, List, Tuple
from dataclasses import dataclass

try:
    from colorama import init, Fore, Back, Style
    init(autoreset=True)
except ImportError:
    print("Please install colorama: pip install colorama")
    sys.exit(1)

# Optional: Google OAuth support
GOOGLE_OAUTH_AVAILABLE = False
try:
    from google.auth.transport.requests import Request
    from google.oauth2.credentials import Credentials
    from google_auth_oauthlib.flow import InstalledAppFlow
    from googleapiclient.discovery import build
    from googleapiclient.errors import HttpError
    GOOGLE_OAUTH_AVAILABLE = True
except ImportError:
    pass  # OAuth is optional, will use password-based auth

# Optional: AES-GCM decryption for claim packages
AES_AVAILABLE = False
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    AES_AVAILABLE = True
except ImportError:
    pass  # AES decryption is optional, only needed for claim packages

# Ethereum-flavored keccak256 (NOT SHA3-256 — they differ in padding)
# Required so that publicSignals[0] matches on-chain m.recipientEmailHashes,
# which the Farewell site computes via ethers.keccak256(toUtf8Bytes(...)).
try:
    from eth_utils import keccak as _keccak  # type: ignore
except ImportError:  # pragma: no cover
    _keccak = None  # Will fail at proof time with a clear error


def keccak256_hex(data: bytes) -> str:
    """Keccak-256 of bytes, returned as 0x-prefixed hex string.

    Uses eth_utils.keccak if available. This is the same hash the Farewell
    site uses for on-chain email commitments, so proofs produced by the
    claimer line up with the commitments the contract stores.
    """
    if _keccak is None:
        raise RuntimeError(
            "eth-utils is required for keccak256 hashing. "
            "Install it with: pip install eth-utils"
        )
    return "0x" + _keccak(data).hex()


# ============ Delivery Package ============
#
# A rewarded message stores deliveryCommitment = Poseidon6(PackBytes(line)),
# where line is the fixed-width (174-byte) delivery package
#
#   Farewell-Package: v1:<sender>:<index>:<s>:<keccak256(C)>:<enc>:<kdf>
#
# The zk-email circuit proves that the DKIM-signed body contains this line.
# The claimer rebuilds it from the claim package; the Poseidon hash itself is
# checked by the prover (tools/prove_zkemail.mjs) before proving.

DELIVERY_PACKAGE_PREFIX = "Farewell-Package: v1:"
DELIVERY_PACKAGE_LENGTH = 174
ENC_AES_128_GCM = 0x01
KDF_RANDOM = 0x00
KDF_SHAKE128 = 0x01


def scheme_ids(crypto_scheme: str) -> Tuple[int, int]:
    """Map the on-chain cryptoScheme string to (enc, kdf) package codes."""
    parts = [p.strip().upper() for p in (crypto_scheme or "AES-128-GCM").split(";") if p.strip()]
    if not parts or parts[0] != "AES-128-GCM":
        raise ValueError(f"unsupported payload cipher in cryptoScheme {crypto_scheme!r}")
    if len(parts) == 1:
        return ENC_AES_128_GCM, KDF_RANDOM
    if len(parts) == 2 and parts[1] == "SHAKE128":
        return ENC_AES_128_GCM, KDF_SHAKE128
    raise ValueError(f"unsupported key derivation in cryptoScheme {crypto_scheme!r}")


def build_delivery_package(owner: str, message_index: int, sk_share, ciphertext_hex: str,
                           crypto_scheme: str = "") -> str:
    """Build the 174-byte delivery package line (lowercase hex, fixed width)."""
    sender = owner.lower().removeprefix("0x")
    if len(sender) != 40 or any(c not in "0123456789abcdef" for c in sender):
        raise ValueError("owner must be a 20-byte hex address")
    s = _parse_int(str(sk_share))
    if not (0 <= s < (1 << 128)):
        raise ValueError("skShare must be a 128-bit value")
    if not (0 <= int(message_index) < (1 << 32)):
        raise ValueError("messageIndex must fit in 32 bits")
    ct = bytes.fromhex(ciphertext_hex.removeprefix("0x"))
    ct_hash = keccak256_hex(ct)[2:]
    enc, kdf = scheme_ids(crypto_scheme)
    line = (
        f"{DELIVERY_PACKAGE_PREFIX}{sender}:{int(message_index):08x}:{s:032x}:"
        f"{ct_hash}:{enc:02x}:{kdf:02x}"
    )
    assert len(line) == DELIVERY_PACKAGE_LENGTH
    return line


def compose_delivery_body(message_body: str, delivery_package: str,
                          ciphertext_hex: Optional[str] = None) -> str:
    """Plain-text body: prose, then the ciphertext C, then the package line LAST.

    The prover precomputes the SHA-256 state of everything before the package
    line, so only the short tail enters the circuit (maxBodyLength = 1024).
    """
    lines = [message_body.rstrip(), ""]
    if ciphertext_hex:
        hex_ct = ciphertext_hex.lower().removeprefix("0x")
        lines.append("Farewell-Ciphertext:")
        lines.extend(hex_ct[i:i + 64] for i in range(0, len(hex_ct), 64))
        lines.append("")
    lines.append(delivery_package)
    lines.append("")
    return "\r\n".join(lines)

# ============ Configuration ============

@dataclass
class SMTPConfig:
    """SMTP server configuration."""
    host: str
    port: int
    use_tls: bool
    use_ssl: bool
    email: str
    password: str
    display_name: Optional[str] = None
    use_oauth: bool = False
    oauth_credentials: Optional[any] = None


# Gmail OAuth scopes - send permission + metadata for profile access
GMAIL_SCOPES = [
    'https://www.googleapis.com/auth/gmail.send',
    'https://www.googleapis.com/auth/gmail.metadata'
]
CREDENTIALS_FILE = 'credentials.json'
TOKEN_FILE = 'token.json'

# Pre-configured SMTP settings for popular providers
SMTP_PRESETS: Dict[str, Dict] = {
    "gmail_oauth": {
        "host": "gmail-api",
        "port": 0,
        "use_tls": False,
        "use_ssl": False,
        "use_oauth": True,
        "note": "Uses OAuth 2.0 - no password required! Opens browser for authorization.",
        "help_url": "https://console.cloud.google.com/"
    },
    "gmail": {
        "host": "smtp.gmail.com",
        "port": 587,
        "use_tls": True,
        "use_ssl": False,
        "note": "Requires an App Password (enable 2FA first)",
        "help_url": "https://support.google.com/accounts/answer/185833"
    },
    "outlook": {
        "host": "smtp-mail.outlook.com",
        "port": 587,
        "use_tls": True,
        "use_ssl": False,
        "note": "Use your regular Outlook/Hotmail credentials",
        "help_url": "https://support.microsoft.com/en-us/office/pop-imap-and-smtp-settings-for-outlook-com"
    },
    "yahoo": {
        "host": "smtp.mail.yahoo.com",
        "port": 587,
        "use_tls": True,
        "use_ssl": False,
        "note": "Generate an App Password in Yahoo Account settings",
        "help_url": "https://help.yahoo.com/kb/generate-third-party-passwords-sln15241.html"
    },
    "icloud": {
        "host": "smtp.mail.me.com",
        "port": 587,
        "use_tls": True,
        "use_ssl": False,
        "note": "Generate an app-specific password at appleid.apple.com",
        "help_url": "https://support.apple.com/en-us/HT204397"
    },
    "zoho": {
        "host": "smtp.zoho.com",
        "port": 587,
        "use_tls": True,
        "use_ssl": False,
        "note": "Use your Zoho Mail credentials",
        "help_url": "https://www.zoho.com/mail/help/zoho-smtp.html"
    },
    "protonmail": {
        "host": "smtp.protonmail.ch",
        "port": 587,
        "use_tls": True,
        "use_ssl": False,
        "note": "Requires ProtonMail Bridge - not fully supported yet",
        "help_url": "https://protonmail.com/bridge/"
    }
}

# ============ UI Helpers ============

def clear_screen():
    """Clear terminal screen."""
    os.system('cls' if os.name == 'nt' else 'clear')

def print_banner():
    """Print the Farewell banner with logo."""
    banner = f"""
{Fore.CYAN}                        ╭──────╮
                    ╭───╯      ╰───╮
                ╭───╯      {Fore.WHITE}│{Fore.CYAN}       ╰───╮
            ╭───╯          {Fore.WHITE}│{Fore.CYAN}           ╰───╮
          ╭─╯            {Fore.WHITE}╭─┴─╮{Fore.CYAN}             ╰─╮
        ╭─╯              {Fore.WHITE}│   │{Fore.CYAN}               ╰─╮
       ╭╯                {Fore.WHITE}│   │{Fore.CYAN}                 ╰╮
      ╭╯                 {Fore.WHITE}│   │{Fore.CYAN}                  ╰╮
      │                  {Fore.WHITE}╰───╯{Fore.CYAN}                   │
      │                                          │
      │      {Fore.WHITE}F A R E W E L L{Fore.CYAN}                    │
      │                                          │
      ╰╮                                        ╭╯
       ╰╮       {Fore.YELLOW}Claimer Helper{Fore.CYAN}                ╭╯
        ╰─╮   {Fore.YELLOW}ZK-Email Proof Generator{Fore.CYAN}     ╭─╯
          ╰─╮                              ╭─╯
            ╰───╮                      ╭───╯
                ╰───╮              ╭───╯
                    ╰───╮      ╭───╯
                        ╰──────╯
{Style.RESET_ALL}"""
    print(banner)

def print_section(title: str):
    """Print a section header."""
    print(f"\n{Fore.CYAN}{'─' * 60}")
    print(f"{Fore.CYAN}  {title}")
    print(f"{Fore.CYAN}{'─' * 60}{Style.RESET_ALL}\n")

def print_success(msg: str):
    """Print success message."""
    print(f"{Fore.GREEN}✓ {msg}{Style.RESET_ALL}")

def print_error(msg: str):
    """Print error message."""
    print(f"{Fore.RED}✗ {msg}{Style.RESET_ALL}")

def print_warning(msg: str):
    """Print warning message."""
    print(f"{Fore.YELLOW}⚠ {msg}{Style.RESET_ALL}")

def print_info(msg: str):
    """Print info message."""
    print(f"{Fore.BLUE}ℹ {msg}{Style.RESET_ALL}")

def prompt(msg: str, default: str = "") -> str:
    """Prompt user for input."""
    if default:
        result = input(f"{Fore.WHITE}{msg} [{Fore.CYAN}{default}{Fore.WHITE}]: {Style.RESET_ALL}")
        return result if result else default
    return input(f"{Fore.WHITE}{msg}: {Style.RESET_ALL}")

def prompt_password(msg: str) -> str:
    """Prompt user for password (hidden input)."""
    import getpass
    return getpass.getpass(f"{Fore.WHITE}{msg}: {Style.RESET_ALL}")

def select_option(options: List[str], title: str = "Select an option:") -> int:
    """Display numbered options and return selected index."""
    print(f"{Fore.WHITE}{title}{Style.RESET_ALL}")
    for i, opt in enumerate(options, 1):
        print(f"  {Fore.CYAN}{i}.{Style.RESET_ALL} {opt}")

    while True:
        try:
            choice = int(prompt("Enter your choice"))
            if 1 <= choice <= len(options):
                return choice - 1
            print_error(f"Please enter a number between 1 and {len(options)}")
        except ValueError:
            print_error("Please enter a valid number")

def confirm(msg: str, default: bool = True) -> bool:
    """Ask for confirmation."""
    suffix = "[Y/n]" if default else "[y/N]"
    result = prompt(f"{msg} {suffix}").lower()
    if not result:
        return default
    return result in ('y', 'yes')

# ============ Gmail OAuth ============

def setup_gmail_oauth() -> Optional[SMTPConfig]:
    """Setup Gmail with OAuth 2.0 authentication."""
    if not GOOGLE_OAUTH_AVAILABLE:
        print_error("Google OAuth libraries not installed!")
        print_info("Install with: pip install google-auth-oauthlib google-api-python-client")
        return None

    # Check for credentials.json
    if not Path(CREDENTIALS_FILE).exists():
        print_error(f"'{CREDENTIALS_FILE}' not found!")
        print_info("To set up Gmail OAuth:")
        print_info("  1. Go to https://console.cloud.google.com/")
        print_info("  2. Create a project (or select existing)")
        print_info("  3. Enable the Gmail API")
        print_info("  4. Create OAuth 2.0 credentials (Desktop app)")
        print_info(f"  5. Download and save as '{CREDENTIALS_FILE}' in this directory")
        return None

    creds = None

    # Load existing token if available
    if Path(TOKEN_FILE).exists():
        try:
            creds = Credentials.from_authorized_user_file(TOKEN_FILE, GMAIL_SCOPES)
            print_info("Found existing OAuth token.")
        except Exception:
            pass

    # If no valid credentials, do the OAuth flow
    if not creds or not creds.valid:
        if creds and creds.expired and creds.refresh_token:
            print_info("Refreshing expired token...")
            try:
                creds.refresh(Request())
            except Exception as e:
                print_warning(f"Could not refresh token: {e}")
                creds = None

        if not creds:
            print_info("Opening browser for Google authorization...")
            print_info("Please sign in and grant permission to send emails.")
            print()

            try:
                flow = InstalledAppFlow.from_client_secrets_file(CREDENTIALS_FILE, GMAIL_SCOPES)
                creds = flow.run_local_server(port=0)
            except Exception as e:
                print_error(f"OAuth flow failed: {e}")
                return None

        # Save the token for future use
        try:
            with open(TOKEN_FILE, 'w') as token:
                token.write(creds.to_json())
            print_success(f"Token saved to '{TOKEN_FILE}' for future use.")
        except Exception as e:
            print_warning(f"Could not save token: {e}")

    # Get the user's email address
    try:
        service = build('gmail', 'v1', credentials=creds)
        profile = service.users().getProfile(userId='me').execute()
        email = profile['emailAddress']
        print_success(f"Authenticated as: {email}")
    except Exception as e:
        print_error(f"Could not get user profile: {e}")
        return None

    display_name = prompt("Display name (optional)", email.split('@')[0])

    return SMTPConfig(
        host="gmail-api",
        port=0,
        use_tls=False,
        use_ssl=False,
        email=email,
        password="",
        display_name=display_name,
        use_oauth=True,
        oauth_credentials=creds
    )


def send_email_gmail_api(config: SMTPConfig, email_msg: MIMEMultipart, recipient: str) -> Tuple[bool, str]:
    """Send email using Gmail API (OAuth)."""
    if not GOOGLE_OAUTH_AVAILABLE:
        return False, "Google OAuth libraries not installed"

    try:
        service = build('gmail', 'v1', credentials=config.oauth_credentials)

        # Get raw message
        raw_msg = email_msg.as_string()

        # Encode for Gmail API
        encoded_message = base64.urlsafe_b64encode(raw_msg.encode('utf-8')).decode('utf-8')

        # Send via Gmail API
        message = {'raw': encoded_message}
        service.users().messages().send(userId='me', body=message).execute()

        return True, raw_msg
    except HttpError as e:
        return False, f"Gmail API error: {e}"
    except Exception as e:
        return False, str(e)


def test_gmail_oauth_connection(config: SMTPConfig) -> bool:
    """Test Gmail OAuth connection by checking profile."""
    print_info("Testing Gmail OAuth connection...")
    try:
        service = build('gmail', 'v1', credentials=config.oauth_credentials)
        profile = service.users().getProfile(userId='me').execute()
        print_success(f"Gmail OAuth connection successful! ({profile['emailAddress']})")
        return True
    except Exception as e:
        print_error(f"Gmail OAuth test failed: {e}")
        return False


# ============ SMTP Configuration ============

def setup_smtp() -> Optional[SMTPConfig]:
    """Interactive SMTP setup."""
    print_section("SMTP Configuration")

    # Build provider list dynamically
    providers = []
    provider_names = []

    # Gmail OAuth (recommended if available)
    if GOOGLE_OAUTH_AVAILABLE and Path(CREDENTIALS_FILE).exists():
        providers.append("gmail_oauth")
        provider_names.append(f"{Fore.GREEN}Gmail (OAuth 2.0){Style.RESET_ALL} - Recommended, no password needed!")
    elif GOOGLE_OAUTH_AVAILABLE:
        providers.append("gmail_oauth")
        provider_names.append(f"{Fore.GREEN}Gmail (OAuth 2.0){Style.RESET_ALL} - Requires credentials.json setup")

    # Standard providers
    providers.append("gmail")
    provider_names.append(f"{Fore.GREEN}Gmail (App Password){Style.RESET_ALL} - smtp.gmail.com")

    providers.extend(["outlook", "yahoo", "icloud", "zoho", "protonmail", "manual"])
    provider_names.extend([
        f"{Fore.BLUE}Outlook/Hotmail{Style.RESET_ALL} (smtp-mail.outlook.com)",
        f"{Fore.MAGENTA}Yahoo{Style.RESET_ALL} (smtp.mail.yahoo.com)",
        f"{Fore.CYAN}iCloud{Style.RESET_ALL} (smtp.mail.me.com)",
        f"{Fore.YELLOW}Zoho{Style.RESET_ALL} (smtp.zoho.com)",
        f"{Fore.WHITE}ProtonMail{Style.RESET_ALL} (requires Bridge)",
        f"{Fore.RED}Manual Configuration{Style.RESET_ALL} (custom SMTP server)"
    ])

    choice = select_option(provider_names, "Select your email provider:")
    provider = providers[choice]

    # Handle special cases
    if provider == "gmail_oauth":
        return setup_gmail_oauth()

    if provider == "manual":
        return setup_smtp_manual()

    preset = SMTP_PRESETS[provider]

    print()
    print_info(f"Selected: {provider.upper()}")
    print_info(f"Server: {preset['host']}:{preset['port']}")
    if preset.get('note'):
        print_warning(preset['note'])
        if preset.get('help_url'):
            print_info(f"Help: {preset['help_url']}")
    print()

    email = prompt("Your email address")
    password = prompt_password("Your password (or app password)")
    display_name = prompt("Display name (optional)", email.split('@')[0])

    return SMTPConfig(
        host=preset['host'],
        port=preset['port'],
        use_tls=preset['use_tls'],
        use_ssl=preset['use_ssl'],
        email=email,
        password=password,
        display_name=display_name
    )

def setup_smtp_manual() -> SMTPConfig:
    """Manual SMTP configuration."""
    print_section("Manual SMTP Configuration")

    host = prompt("SMTP server hostname")
    port = int(prompt("SMTP port", "587"))
    use_tls = confirm("Use STARTTLS?", True)
    use_ssl = confirm("Use SSL/TLS?", False) if not use_tls else False
    email = prompt("Your email address")
    password = prompt_password("Your password")
    display_name = prompt("Display name (optional)", email.split('@')[0])

    return SMTPConfig(
        host=host,
        port=port,
        use_tls=use_tls,
        use_ssl=use_ssl,
        email=email,
        password=password,
        display_name=display_name
    )

def test_smtp_connection(config: SMTPConfig) -> bool:
    """Test SMTP connection."""
    # Use Gmail OAuth test if applicable
    if config.use_oauth:
        return test_gmail_oauth_connection(config)

    print_info("Testing SMTP connection...")
    try:
        if config.use_ssl:
            server = smtplib.SMTP_SSL(config.host, config.port, timeout=30)
        else:
            server = smtplib.SMTP(config.host, config.port, timeout=30)

        server.ehlo()

        if config.use_tls and not config.use_ssl:
            server.starttls()
            server.ehlo()

        server.login(config.email, config.password)
        server.quit()

        print_success("SMTP connection successful!")
        return True
    except smtplib.SMTPAuthenticationError:
        print_error("Authentication failed. Check your email and password.")
        print_info("For Gmail/Outlook, you may need to use an App Password.")
        return False
    except Exception as e:
        print_error(f"Connection failed: {str(e)}")
        return False

# ============ Email Sending ============

def create_farewell_email(
    sender_email: str,
    sender_name: str,
    recipient_email: str,
    subject: str,
    message_body: str,
    delivery_package: str,
    ciphertext_hex: Optional[str] = None,
    attachment_json: Optional[str] = None,
    attachment_filename: Optional[str] = None
):
    """Create a delivery email whose text body ends with the delivery package line.

    The body is a single us-ascii (7bit) text/plain part so the package line
    appears verbatim in the DKIM-signed bytes (a base64 body would hide it from
    the circuit). An optional claim package JSON is attached BEFORE the text
    part, so the package line stays at the end of the MIME body, within the
    circuit's 1024-byte tail.
    """
    body = compose_delivery_body(message_body, delivery_package, ciphertext_hex)
    text_part = MIMEText(body, 'plain', 'us-ascii')

    if attachment_json:
        msg = MIMEMultipart('mixed')
        att = MIMEApplication(attachment_json.encode('utf-8'), _subtype='json')
        fname = attachment_filename or 'farewell-claim-package.json'
        att.add_header('Content-Disposition', 'attachment', filename=fname)
        msg.attach(att)
        msg.attach(text_part)
    else:
        msg = text_part

    # Headers
    msg['From'] = f"{sender_name} <{sender_email}>"
    msg['To'] = recipient_email
    msg['Subject'] = subject
    msg['Date'] = formatdate(localtime=True)
    msg['Message-ID'] = make_msgid(domain=sender_email.split('@')[1])

    return msg

def send_email(config: SMTPConfig, email_msg: MIMEMultipart, recipient: str) -> Tuple[bool, str]:
    """Send an email and return (success, raw_message)."""
    # Use Gmail API if OAuth is configured
    if config.use_oauth:
        return send_email_gmail_api(config, email_msg, recipient)

    try:
        if config.use_ssl:
            server = smtplib.SMTP_SSL(config.host, config.port, timeout=30)
        else:
            server = smtplib.SMTP(config.host, config.port, timeout=30)

        server.ehlo()

        if config.use_tls and not config.use_ssl:
            server.starttls()
            server.ehlo()

        server.login(config.email, config.password)

        raw_msg = email_msg.as_string()
        server.sendmail(config.email, recipient, raw_msg)
        server.quit()

        return True, raw_msg
    except Exception as e:
        return False, str(e)

def save_eml(raw_message: str, filename: str, output_dir: str = "proofs") -> str:
    """Save email as .eml file."""
    Path(output_dir).mkdir(exist_ok=True)
    filepath = Path(output_dir) / filename
    with open(filepath, 'w', encoding='utf-8') as f:
        f.write(raw_message)
    return str(filepath)

# ============ Proof Generation ============

# DKIM public-key Poseidon hashes — PoseidonLarge(121,17) of the RSA modulus,
# matching the circuit's ev.pubkeyHash output. Generated by
# farewell-core/scripts/fetch-dkim-keys.ts from live DNS lookups.
# Keyed by (domain, selector) tuple.
KNOWN_DKIM_PUBKEY_HASHES: Dict[Tuple[str, str], str] = {
    ("gmail.com",      "20230601"):    "0x0ea9c777dc7110e5a9e89b13f0cfc540e3845ba120b2b6dc24024d61488d4788",
    ("outlook.com",    "selector1"):   "0x05600a9308de2b1f42919b35d70ccc19f3b0add15c1f394a0dc161868b6cc71a",
    ("outlook.com",    "selector2"):   "0x1910d3119d6b6a03b216846d3e86a3e9fa9b3cac2c0efade8731bd60c6f592ba",
    ("yahoo.com",      "s2048"):       "0x0ab563b6afca637f6a74620d5bb89433e74d705766145b1637ae0642cf97bcd4",
    ("icloud.com",     "1a1hai"):      "0x2dd9fd991d7c5fabe0f1829f236cc7d907a8d232f6091aa7bdb996d14c1f9570",
    ("hotmail.com",    "selector1"):   "0x05600a9308de2b1f42919b35d70ccc19f3b0add15c1f394a0dc161868b6cc71a",
    ("protonmail.com", "protonmail3"): "0x2c1a832b04c5f0eb822f05c10cdb67f6a2fc0896d33a7458005039c748aaf54c",
    ("proton.me",      "protonmail3"): "0x2f9deb1f2a29987d62c1fba25907c34338ec5df8d35d400aa8e57fe4ca721c86",
}

ZERO_HASH_HEX = "0x" + "0" * 64


def extract_dkim_domain_and_selector(eml_content: str) -> Tuple[Optional[str], Optional[str]]:
    """Pull the DKIM-Signature d= (domain) and s= (selector) tags out of an .eml.

    Returns (domain, selector). Either may be None if the header is missing.
    Matches the site's ``extractDkimPubkeyHash`` parsing in zkemail.ts.
    """
    import re

    # DKIM-Signature headers span multiple folded lines. Reassemble.
    lines = eml_content.splitlines()
    header_lines: List[str] = []
    capturing = False
    for line in lines:
        if not line:
            if capturing:
                break
            continue
        if line.startswith(" ") or line.startswith("\t"):
            if capturing:
                header_lines.append(line.strip())
            continue
        if capturing:
            break
        if line.lower().startswith("dkim-signature:"):
            header_lines.append(line.split(":", 1)[1].strip())
            capturing = True

    if not header_lines:
        return None, None

    dkim_header = " ".join(header_lines)
    d_match = re.search(r"\bd=([^;\s]+)", dkim_header)
    s_match = re.search(r"\bs=([^;\s]+)", dkim_header)
    return (
        d_match.group(1).lower() if d_match else None,
        s_match.group(1) if s_match else None,
    )


def compute_dkim_pubkey_hash(domain: Optional[str], selector: Optional[str]) -> str:
    """Return the DKIM pubkey Poseidon hash for the on-chain trusted-key check.

    Looks up (domain, selector) in the known hashes table. Returns the
    all-zero hash if the pair isn't known — the on-chain check will reject it,
    and the CLI flags a warning. The real prover (FAREWELL_PROVER_CMD) computes
    the hash directly from the RSA modulus, so this table is only used for
    standalone mode.
    """
    if domain and selector and (domain, selector) in KNOWN_DKIM_PUBKEY_HASHES:
        return KNOWN_DKIM_PUBKEY_HASHES[(domain, selector)]
    return ZERO_HASH_HEX


def find_delivery_package(eml_content: str) -> int:
    """Find the offset of 'Farewell-Package: v1:' in the text/plain body.

    Returns the offset in the decoded text body, or -1 if not found. The
    external prover recomputes the exact offset in the circuit's decoded body.
    """
    import email
    msg = email.message_from_string(eml_content)
    body = ""
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == 'text/plain':
                payload = part.get_payload(decode=True)
                if payload:
                    body = payload.decode('utf-8', errors='replace')
                    break
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            body = payload.decode('utf-8', errors='replace')

    return body.find(DELIVERY_PACKAGE_PREFIX)


def run_external_prover(
    prover_cmd: str,
    eml_content: str,
    recipient_email: str,
    delivery_commitment: str,
    sender_address: str,
    public_signals: List[str],
) -> Dict:
    """Shell out to a user-supplied Groth16 prover.

    The command receives the .eml file on stdin and a JSON blob describing
    the expected public signals on the first line of stdin. It must print a
    JSON object with pA/pB/pC fields to stdout. This is the extension point
    for real zk-email circuit integration (e.g. snarkjs, prove.email CLI,
    Rust prover). Fail loudly on any non-zero exit or malformed output —
    we'd rather stop the user than ship a broken proof.
    """
    import subprocess

    package_start = find_delivery_package(eml_content)

    payload = {
        "recipient": recipient_email,
        "deliveryCommitment": delivery_commitment,
        "senderAddress": sender_address,
        "packageStart": package_start,
        "publicSignals": public_signals,
    }
    try:
        proc = subprocess.run(
            prover_cmd,
            shell=True,
            input=json.dumps(payload) + "\n" + eml_content,
            capture_output=True,
            text=True,
            timeout=120,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"external prover timed out after 120s: {exc}") from exc

    if proc.returncode != 0:
        raise RuntimeError(
            f"external prover exited {proc.returncode}\nstderr: {proc.stderr.strip()}"
        )
    try:
        result = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"external prover output is not JSON: {proc.stdout!r}"
        ) from exc
    for key in ("pA", "pB", "pC"):
        if key not in result:
            raise RuntimeError(f"external prover output missing '{key}' field")
    return result


def generate_proof_data(eml_content: str, recipient_email: str, delivery_commitment: str, sender_address: str) -> Dict:
    """Generate the Groth16 delivery proof that Farewell.proveDelivery expects.

    Public signals (see farewell-core/docs/proof-structure.md):
      [0] recipient email commitment — Poseidon(PackBytes(recipient), senderAddress),
          matching the circuit and the site's on-chain commitment
      [1] DKIM public-key hash — PoseidonLarge(121,17) of the RSA modulus
      [2] delivery commitment — Poseidon6(PackBytes(package line)) of the
          delivery package in the email body; must equal m.deliveryCommitment

    When ``FAREWELL_PROVER_CMD`` is set, the external prover (prove_zkemail.mjs)
    computes the real Groth16 proof and correct publicSignals from the circuit.
    In standalone mode, publicSignals use placeholder hashes and Groth16 points
    are zeros — the proof will not pass on-chain verification.
    """
    recipient_normalized = recipient_email.lower().strip()

    # Standalone mode: placeholder hash (real proofs require external prover with circuit)
    recipient_hash = "0x" + "00" * 32

    dkim_domain, dkim_selector = extract_dkim_domain_and_selector(eml_content)
    dkim_pubkey_hash = compute_dkim_pubkey_hash(dkim_domain, dkim_selector)

    public_signals = [recipient_hash, dkim_pubkey_hash, delivery_commitment]

    prover_cmd = os.environ.get("FAREWELL_PROVER_CMD", "").strip()
    if prover_cmd:
        external = run_external_prover(
            prover_cmd, eml_content, recipient_normalized, delivery_commitment, sender_address, public_signals
        )
        return {
            "pA": external["pA"],
            "pB": external["pB"],
            "pC": external["pC"],
            "publicSignals": external.get("publicSignals", public_signals),
        }

    # Placeholder Groth16 points — will NOT satisfy any deployed verifier.
    # The CLI surfaces a warning banner when we fall into this branch.
    return {
        "pA": ["0x0", "0x0"],
        "pB": [["0x0", "0x0"], ["0x0", "0x0"]],
        "pC": ["0x0", "0x0"],
        "publicSignals": public_signals,
    }


def build_delivery_proof(
    owner: str,
    message_index: int,
    recipient_proofs: List[Dict],
) -> Dict:
    """
    Build the DeliveryProofJson envelope that the Farewell UI expects.

    Args:
        owner: The deceased user's address.
        message_index: The message index on-chain.
        recipient_proofs: List of dicts with recipientIndex, proof, and email.

    Returns:
        Dict matching the DeliveryProofJson interface (type "farewell-delivery-proof").
    """
    return {
        "version": 1,
        "type": "farewell-delivery-proof",
        "owner": owner,
        "messageIndex": message_index,
        "recipients": recipient_proofs,
        "metadata": {
            "generatedAt": datetime.now().isoformat(),
            "toolVersion": "farewell-claimer",
        },
    }


def validate_delivery_proof(proof: Dict) -> Tuple[bool, str]:
    """
    Validate a DeliveryProofJson structure for completeness and format.

    Returns (True, "") if valid, or (False, error_message) if invalid.
    """
    if not isinstance(proof, dict):
        return False, "Proof must be a JSON object"

    if proof.get("type") != "farewell-delivery-proof":
        return False, 'Missing or wrong "type" (expected "farewell-delivery-proof")'

    if "owner" not in proof or not proof["owner"]:
        return False, 'Missing "owner" field'

    if "messageIndex" not in proof:
        return False, 'Missing "messageIndex" field'

    recipients = proof.get("recipients")
    if not isinstance(recipients, list) or len(recipients) == 0:
        return False, '"recipients" must be a non-empty array'

    for i, r in enumerate(recipients):
        if "recipientIndex" not in r:
            return False, f'recipients[{i}] missing "recipientIndex"'

        p = r.get("proof")
        if not isinstance(p, dict):
            return False, f'recipients[{i}] missing "proof" object'

        for field in ("pA", "pB", "pC", "publicSignals"):
            if field not in p:
                return False, f'recipients[{i}].proof missing "{field}"'

        if not isinstance(p["pA"], list) or len(p["pA"]) != 2:
            return False, f'recipients[{i}].proof.pA must be a 2-element array'

        if (not isinstance(p["pB"], list) or len(p["pB"]) != 2
                or not all(isinstance(row, list) and len(row) == 2 for row in p["pB"])):
            return False, f'recipients[{i}].proof.pB must be a 2x2 array'

        if not isinstance(p["pC"], list) or len(p["pC"]) != 2:
            return False, f'recipients[{i}].proof.pC must be a 2-element array'

        signals = p["publicSignals"]
        if not isinstance(signals, list) or len(signals) < 3:
            return False, f'recipients[{i}].proof.publicSignals must have at least 3 elements'

    return True, ""

def save_proof(proof: Dict, filename: str, output_dir: str = "proofs") -> str:
    """Save proof as JSON file."""
    Path(output_dir).mkdir(exist_ok=True)
    filepath = Path(output_dir) / filename
    with open(filepath, 'w') as f:
        json.dump(proof, f, indent=2)
    return str(filepath)

# ============ AES-GCM Decryption (for claim packages) ============

def _parse_int(value: str) -> int:
    """Parse an integer from hex (0x-prefixed or a-f digits) or decimal string."""
    if value.startswith('0x') or value.startswith('0X'):
        return int(value, 16)
    if value.isdigit():
        return int(value, 10)
    return int(value, 16)


def decrypt_aes_gcm_packed(encrypted_hex: str, sk_share_str: str, s_prime_str: str) -> Optional[str]:
    """
    Decrypt AES-128-GCM packed payload using skShare XOR s'.

    Packed format (from lib/aes.ts): 0x + IV(12 bytes) + ciphertext(with GCM tag)
    Key derivation: sk = skShare XOR s' (128-bit), converted to 16-byte big-endian.

    skShare may be decimal (from BigInt.toString()) or hex (with/without 0x prefix).
    """
    if not AES_AVAILABLE:
        print_error("AES decryption requires the 'cryptography' package.")
        print_info("Install it with: pip install cryptography")
        return None

    # Strip 0x prefix for encrypted payload (always hex)
    encrypted = encrypted_hex[2:] if encrypted_hex.startswith('0x') else encrypted_hex

    # Compute sk = skShare XOR s' (as 128-bit integers)
    # skShare may be decimal or hex; s' is typically hex
    sk_int = _parse_int(sk_share_str.strip()) ^ _parse_int(s_prime_str.strip())

    # Convert to 16-byte key (big-endian, matching lib/aes.ts bigintToKey16)
    key = sk_int.to_bytes(16, byteorder='big')

    # Parse packed payload: first 12 bytes = IV, rest = ciphertext + GCM tag
    data = bytes.fromhex(encrypted)
    if len(data) < 28:  # 12 (IV) + 16 (min GCM tag)
        print_error("Encrypted payload too short (missing IV or GCM tag)")
        return None

    iv = data[:12]
    ciphertext_and_tag = data[12:]

    try:
        aesgcm = AESGCM(key)
        plaintext = aesgcm.decrypt(iv, ciphertext_and_tag, None)
        return plaintext.decode('utf-8')
    except Exception as e:
        print_error(f"AES-GCM decryption failed: {e}")
        print_info("This usually means the s' value is incorrect.")
        return None


def _load_claim_package(data: Dict, filepath: str) -> Optional[Dict]:
    """
    Handle the claim package format from Farewell UI (type: farewell-claim-package).

    The claimer does not decrypt the message — only the recipient can do that
    using their off-chain secret (s'). The claimer rebuilds the delivery
    package line from (owner, messageIndex, skShare, encryptedPayload,
    cryptoScheme), emails it, and proves delivery against deliveryCommitment.
    """
    # Validate required fields
    required = ['recipients', 'owner', 'skShare', 'encryptedPayload']
    for field in required:
        if field not in data:
            print_error(f"Claim package missing '{field}' field")
            return None

    recipients = data['recipients']
    if isinstance(recipients, str):
        recipients = [r.strip() for r in recipients.split(',') if r.strip()]

    try:
        delivery_package = build_delivery_package(
            data['owner'], int(data.get('messageIndex', 0)), data['skShare'],
            data['encryptedPayload'], data.get('cryptoScheme', ''),
        )
    except (ValueError, RuntimeError) as e:
        print_error(f"Cannot build delivery package: {e}")
        return None
    if data.get('deliveryPackage') and data['deliveryPackage'] != delivery_package:
        print_error("Claim package 'deliveryPackage' does not match its skShare/encryptedPayload/owner/index")
        return None

    delivery_commitment = data.get('deliveryCommitment', '')
    if delivery_commitment and not delivery_commitment.startswith('0x'):
        delivery_commitment = '0x' + delivery_commitment

    owner = data.get('owner', 'someone')
    sender_name = data.get('senderName', '')
    display_owner = sender_name or owner
    crypto_scheme = data.get('cryptoScheme', '')
    passphrase_hint = data.get('passphraseHint', '')

    # Build the instruction message based on crypto scheme
    if crypto_scheme and ';' in crypto_scheme:
        # Passphrase mode (e.g., "AES-128-GCM;SHAKE128")
        secret_instructions = (
            f"  2. The passphrase that {display_owner} shared with you\n"
        )
        if passphrase_hint:
            secret_instructions += f"\n  Hint for your passphrase: {passphrase_hint}\n"
    else:
        # Raw hex mode (e.g., "AES-128-GCM" or empty)
        secret_instructions = (
            f"  2. The off-chain secret (s') that {display_owner} shared with you\n"
        )

    message = (
        f"You have received a Farewell message from {display_owner}.\n"
        f"\n"
        f"To read the message, you will need:\n"
        f"  1. The ciphertext and the Farewell-Package line below (or the attached claim package JSON)\n"
        f"{secret_instructions}"
        f"\n"
        f"Decrypt your message at: https://farewell.world/decrypt/\n"
        f"Or use the CLI tool: https://github.com/farewell-world/farewell-decrypter"
    )

    result = {
        "recipients": recipients,
        "delivery_package": delivery_package,
        "delivery_commitment": delivery_commitment,
        "ciphertext_hex": data['encryptedPayload'],
        "message": message,
        "subject": data.get('subject', 'Farewell Message Delivery'),
        "owner": data.get('owner', ''),
        "message_index": data.get('messageIndex', 0),
        "claim_package_json": json.dumps(data, indent=2),
        "claim_package_filename": Path(filepath).name,
        "crypto_scheme": crypto_scheme,
        "passphrase_hint": passphrase_hint,
        "sender_name": sender_name,
    }

    print_success(f"Loaded claim package from: {filepath}")
    print_info(f"  Recipients: {len(result['recipients'])}")
    print_info(f"  Delivery commitment: {(delivery_commitment or '(missing)')[:20]}...")
    if not delivery_commitment:
        print_warning("No deliveryCommitment in the claim package; proofs cannot be checked before submission.")
    if crypto_scheme:
        print_info(f"  Crypto scheme: {crypto_scheme}")
    if passphrase_hint:
        print_info(f"  Passphrase hint: {passphrase_hint}")

    return result


# ============ Main Flow ============

def load_message_from_file(filepath: str) -> Optional[Dict]:
    """
    Load message data from a JSON file exported from Farewell UI.

    Supports two formats:

    1. Claim package (from Claim tab - requires s' to decrypt):
    {
        "type": "farewell-claim-package",
        "recipients": ["email@example.com"],
        "skShare": "0x...",
        "encryptedPayload": "0x...",
        "owner": "0x...",
        "messageIndex": 0,
        "cryptoScheme": "AES-128-GCM",
        "deliveryPackage": "Farewell-Package: v1:...",
        "deliveryCommitment": "0x...",
        "subject": "..."
    }

    2. Direct format (package line already built):
    {
        "recipients": ["email1@example.com"],
        "deliveryPackage": "Farewell-Package: v1:...",
        "deliveryCommitment": "0x...",
        "message": "Text shown above the package line",
        "subject": "Optional custom subject"
    }
    """
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            data = json.load(f)
    except FileNotFoundError:
        print_error(f"File not found: {filepath}")
        return None
    except json.JSONDecodeError as e:
        print_error(f"Invalid JSON file: {e}")
        return None

    # Detect claim package format (exported from Farewell UI Claim tab)
    if data.get('type') == 'farewell-claim-package':
        return _load_claim_package(data, filepath)

    # Validate required fields (legacy/direct format)
    if 'recipients' not in data:
        print_error("Missing 'recipients' field in JSON")
        return None
    if 'deliveryPackage' not in data:
        print_error("Missing 'deliveryPackage' field in JSON")
        return None
    if 'message' not in data:
        print_error("Missing 'message' field in JSON")
        return None

    # Normalize field names (support both camelCase and snake_case)
    recipients = data['recipients']
    if isinstance(recipients, str):
        recipients = [r.strip() for r in recipients.split(',') if r.strip()]

    delivery_package = data['deliveryPackage']
    if not (delivery_package.startswith(DELIVERY_PACKAGE_PREFIX) and len(delivery_package) == DELIVERY_PACKAGE_LENGTH):
        print_error("'deliveryPackage' is not a 174-byte 'Farewell-Package: v1:' line")
        return None

    result = {
        "recipients": recipients,
        "delivery_package": delivery_package,
        "delivery_commitment": data.get('deliveryCommitment', ''),
        "ciphertext_hex": data.get('encryptedPayload'),
        "message": data['message'],
        "subject": data.get('subject', 'Farewell Message Delivery'),
        "owner": data.get('owner', ''),
        "message_index": data.get('messageIndex', 0),
    }

    print_success(f"Loaded message data from: {filepath}")
    print_info(f"  Recipients: {len(result['recipients'])}")
    print_info(f"  Delivery commitment: {(result['delivery_commitment'] or '(missing)')[:20]}...")

    return result


def get_message_info() -> Dict:
    """Get Farewell message information from user (interactive mode)."""
    print_section("Message Information")

    print_info("Enter the information from the decrypted Farewell message:")
    print()

    recipients = prompt("Recipient email(s) (comma-separated for multiple)").split(',')
    recipients = [r.strip() for r in recipients if r.strip()]

    owner = prompt("Message owner address (0x...)")
    message_index = int(prompt("Message index", "0"))
    sk_share = prompt("On-chain key share s (skShare, decimal or 0x hex)")
    ciphertext_hex = prompt("Encrypted payload C (0x hex, from retrieve())")
    crypto_scheme = prompt("Crypto scheme", "AES-128-GCM")
    delivery_commitment = prompt("Delivery commitment (from getMessageRewardInfo, 0x...)")
    delivery_package = build_delivery_package(owner, message_index, sk_share, ciphertext_hex, crypto_scheme)

    message_content = []
    print_info("Enter the message content (end with an empty line):")
    while True:
        line = input()
        if not line:
            break
        message_content.append(line)

    return {
        "recipients": recipients,
        "delivery_package": delivery_package,
        "delivery_commitment": delivery_commitment,
        "ciphertext_hex": ciphertext_hex,
        "message": "\n".join(message_content),
        "subject": "Farewell Message Delivery",
        "owner": owner,
        "message_index": message_index,
    }

def main_flow(message_file: Optional[str] = None):
    """Main application flow."""
    clear_screen()
    print_banner()

    # Load message from file if provided
    msg_info = None
    if message_file:
        print_section("Loading Message Data")
        msg_info = load_message_from_file(message_file)
        if msg_info is None:
            return
        print()

    print(f"""
{Fore.WHITE}Welcome to the Farewell Claimer Helper!{Style.RESET_ALL}

This tool will help you:
  {Fore.GREEN}1.{Style.RESET_ALL} Configure your email sending
  {Fore.GREEN}2.{Style.RESET_ALL} Send the Farewell message to recipients
  {Fore.GREEN}3.{Style.RESET_ALL} Generate zk-email proofs for the blockchain

{Fore.YELLOW}Press Enter to continue...{Style.RESET_ALL}
""")
    input()

    # Step 1: SMTP Configuration
    smtp_config = setup_smtp()

    if smtp_config is None:
        print_error("SMTP configuration failed.")
        return

    if not test_smtp_connection(smtp_config):
        if not confirm("Connection failed. Try again?"):
            print_error("Aborting.")
            return
        smtp_config = setup_smtp()
        if smtp_config is None or not test_smtp_connection(smtp_config):
            print_error("Could not connect to SMTP server. Please check your settings.")
            return

    # Step 2: Get Message Information (if not loaded from file)
    if msg_info is None:
        msg_info = get_message_info()

    if not msg_info['recipients']:
        print_error("No recipients specified!")
        return

    # Summary
    print_section("Summary")
    print(f"  {Fore.WHITE}From:{Style.RESET_ALL} {smtp_config.email}")
    print(f"  {Fore.WHITE}Recipients:{Style.RESET_ALL} {', '.join(msg_info['recipients'])}")
    print(f"  {Fore.WHITE}Delivery package:{Style.RESET_ALL} {msg_info['delivery_package']}")
    print(f"  {Fore.WHITE}Delivery commitment:{Style.RESET_ALL} {msg_info.get('delivery_commitment') or '(missing)'}")
    print(f"  {Fore.WHITE}Message Preview:{Style.RESET_ALL}")
    for line in msg_info['message'].split('\n')[:3]:
        print(f"    {Fore.CYAN}{line[:60]}{'...' if len(line) > 60 else ''}{Style.RESET_ALL}")
    print()

    if not confirm("Proceed with sending?"):
        print_info("Aborted by user.")
        return

    # Step 3: Send emails and generate proofs
    print_section("Sending Emails & Generating Proofs")

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    proofs_dir = f"farewell_proofs_{timestamp}"

    results = []
    recipient_proofs = []
    for i, recipient in enumerate(msg_info['recipients'], 1):
        print(f"\n{Fore.CYAN}[{i}/{len(msg_info['recipients'])}]{Style.RESET_ALL} Processing: {recipient}")

        # Create email
        subject = msg_info.get('subject', 'Farewell Message Delivery')
        email_msg = create_farewell_email(
            sender_email=smtp_config.email,
            sender_name=smtp_config.display_name or smtp_config.email,
            recipient_email=recipient,
            subject=subject,
            message_body=msg_info['message'],
            delivery_package=msg_info['delivery_package'],
            ciphertext_hex=msg_info.get('ciphertext_hex'),
            attachment_json=msg_info.get('claim_package_json'),
            attachment_filename=msg_info.get('claim_package_filename'),
        )

        # Send email
        print_info(f"Sending email to {recipient}...")
        success, raw_msg = send_email(smtp_config, email_msg, recipient)

        if not success:
            print_error(f"Failed to send: {raw_msg}")
            results.append({"recipient": recipient, "success": False, "error": raw_msg})
            continue

        print_success("Email sent!")

        # Save .eml file
        eml_filename = f"recipient_{i}_{recipient.replace('@', '_at_')}.eml"
        eml_path = save_eml(raw_msg, eml_filename, proofs_dir)
        print_success(f"Saved .eml: {eml_path}")

        # Generate per-recipient proof
        print_info("Generating proof...")
        dkim_domain, dkim_selector = extract_dkim_domain_and_selector(raw_msg)
        if dkim_domain:
            print_info(f"DKIM: domain={dkim_domain} selector={dkim_selector or '?'}")
        else:
            print_error("DKIM-Signature header missing — publicSignals[1] will be zero.")
        try:
            proof = generate_proof_data(raw_msg, recipient, msg_info.get('delivery_commitment', ''), msg_info.get('owner', ''))
        except RuntimeError as e:
            print_error(f"Proof generation failed: {e}")
            results.append({"recipient": recipient, "success": False, "error": str(e)})
            continue

        prover_cmd = os.environ.get("FAREWELL_PROVER_CMD", "").strip()
        if not prover_cmd:
            # Placeholder Groth16 points — flagged loudly so the user knows.
            print_warning(
                "Groth16 proof is a placeholder (pA/pB/pC = 0). "
                "Set FAREWELL_PROVER_CMD to a real prover (e.g. a snarkjs "
                "wrapper) to produce a proof that the on-chain verifier will "
                "accept. See docs/proof-structure.md for the expected "
                "circuit signals."
            )

        recipient_proofs.append({
            "recipientIndex": i - 1,
            "proof": proof,
            "email": recipient,
        })

        results.append({
            "recipient": recipient,
            "success": True,
            "eml_path": eml_path,
        })

        # Small delay between emails
        if i < len(msg_info['recipients']):
            time.sleep(1)

    # Save combined delivery proof JSON (matches Farewell UI DeliveryProofJson)
    delivery_proof_path = None
    if recipient_proofs:
        delivery_proof = build_delivery_proof(
            owner=msg_info.get('owner', ''),
            message_index=msg_info.get('message_index', 0),
            recipient_proofs=recipient_proofs,
        )
        delivery_proof_path = save_proof(delivery_proof, "delivery-proof.json", proofs_dir)
        print()
        print_success(f"Saved delivery proof: {delivery_proof_path}")

    # Final Summary
    print_section("Results")

    successful = [r for r in results if r['success']]
    failed = [r for r in results if not r['success']]

    if successful:
        print_success(f"{len(successful)} email(s) sent successfully!")
        print()
        print(f"{Fore.WHITE}Generated files in: {Fore.CYAN}{proofs_dir}/{Style.RESET_ALL}")
        print()
        for r in successful:
            print(f"  {Fore.GREEN}✓{Style.RESET_ALL} {r['recipient']}")
            print(f"    .eml:   {r['eml_path']}")
        if delivery_proof_path:
            print()
            print(f"  {Fore.WHITE}Delivery proof:{Style.RESET_ALL} {delivery_proof_path}")

    if failed:
        print()
        print_error(f"{len(failed)} email(s) failed:")
        for r in failed:
            print(f"  {Fore.RED}✗{Style.RESET_ALL} {r['recipient']}: {r.get('error', 'Unknown error')}")

    # Instructions
    print_section("Next Steps")
    print(f"""
{Fore.WHITE}To claim your reward on Farewell:{Style.RESET_ALL}

  1. Go to the Farewell claim page
  2. For each recipient, upload the corresponding .eml file
  3. Click "Prove Delivery" for each recipient
  4. Once all recipients are proven, click "Claim Reward"

{Fore.YELLOW}Note:{Style.RESET_ALL} The proof files (.json) can also be used to manually
submit proofs if the UI upload doesn't work.

{Fore.GREEN}Thank you for using Farewell!{Style.RESET_ALL}
""")

def parse_args():
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description='Farewell Claimer - Send emails and generate zk-email proofs',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s                       Interactive mode
  %(prog)s message.json          Load message data from JSON file
  %(prog)s -f message.json       Same as above (explicit flag)

Supports two JSON formats:

  Claim package (from Farewell UI Claim tab, requires s' to decrypt):
  {
    "type": "farewell-claim-package",
    "recipients": ["alice@example.com"],
    "skShare": "0x...",
    "encryptedPayload": "0x...",
    "owner": "0x...", "messageIndex": 0,
    "deliveryCommitment": "0x..."
  }

  Direct format (package line already built):
  {
    "recipients": ["alice@example.com"],
    "deliveryPackage": "Farewell-Package: v1:...",
    "deliveryCommitment": "0x...",
    "message": "Text shown above the package line"
  }

Export the claim package JSON from the Farewell UI after claiming a message.
"""
    )
    parser.add_argument(
        'file',
        nargs='?',
        help='JSON file with message data (exported from Farewell UI)'
    )
    parser.add_argument(
        '-f', '--file',
        dest='file_flag',
        help='JSON file with message data (alternative to positional argument)'
    )
    return parser.parse_args()


def main():
    """Entry point."""
    args = parse_args()

    # Determine message file (positional arg takes precedence)
    message_file = args.file or args.file_flag

    try:
        main_flow(message_file)
    except KeyboardInterrupt:
        print(f"\n\n{Fore.YELLOW}Interrupted by user.{Style.RESET_ALL}")
        sys.exit(0)
    except Exception as e:
        print_error(f"An unexpected error occurred: {str(e)}")
        import traceback
        traceback.print_exc()
        sys.exit(1)

if __name__ == "__main__":
    main()
