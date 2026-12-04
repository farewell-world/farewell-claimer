#!/usr/bin/env python3
"""
Farewell Claimer Helper Script
==============================

A user-friendly tool to help Farewell message claimers:
1. Email each recipient the ciphertext and the message's delivery package
   (the "Farewell-Package: v1:..." line that carries the on-chain share s)
2. Export sent emails as .eml files
3. Generate zk-email proofs from the DKIM-signed copies, for
   FarewellExtension.proveDelivery

Requirements:
    pip install -r requirements.txt

Usage:
    python farewell_claimer.py claim.json                    # Send emails
    python farewell_claimer.py -f claim.json                 # Same (explicit)
    python farewell_claimer.py claim.json --prove a.eml ...  # Prove delivery

Author: Farewell Protocol
License: BSD 3-Clause
"""

import os
import sys
import json
import smtplib
import time
import base64
import argparse
from email.mime.text import MIMEText
from email.charset import Charset, QP
from email.message import Message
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

# Ethereum-flavored keccak256 (NOT SHA3-256; they differ in padding).
# The delivery package carries keccak256(C) of the stored ciphertext C.
try:
    from eth_utils import keccak as _keccak  # type: ignore
except ImportError:  # pragma: no cover
    _keccak = None  # Will fail at proof time with a clear error


def keccak256_hex(data: bytes) -> str:
    """Keccak-256 of bytes, returned as 0x-prefixed hex string.

    Same semantics as ethers.keccak256, which the Farewell client uses for the
    ciphertext digest inside the delivery package.
    """
    if _keccak is None:
        raise RuntimeError(
            "eth-utils is required for keccak256 hashing. "
            "Install it with: pip install eth-utils"
        )
    return "0x" + _keccak(data).hex()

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


def send_email_gmail_api(config: SMTPConfig, email_msg: Message, recipient: str) -> Tuple[bool, str]:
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

# ============ Delivery Package ============
#
# The delivery package is the fixed-width line the claimer must email to each
# recipient. It matches farewell-core circuits/farewell_delivery.circom (v3)
# and test/helpers/deliveryPackage.ts:
#
#   Farewell-Package: v1:<sender>:<index>:<s>:<ctHash>:<enc>:<kdf>
#
#   sender  40 hex  message owner's address (no 0x)
#   index    8 hex  message index (uint32)
#   s       32 hex  on-chain key share s (128-bit, big-endian)
#   ctHash  64 hex  keccak256 of the stored ciphertext C (m.payload)
#   enc      2 hex  01 = AES-128-GCM
#   kdf      2 hex  00 = random s', 01 = SHAKE128(passphrase)
#
# The sender stored deliveryCommitment = Poseidon6(PackBytes(line)) on-chain.
# The prover (tools/prove_zkemail.mjs) checks the Poseidon commitment; here we
# check that the line is the one determined by the claim package fields.

DELIVERY_PACKAGE_PREFIX = "Farewell-Package: v1:"
DELIVERY_PACKAGE_LENGTH = 174
ENC_AES_128_GCM = 0x01
KDF_RANDOM = 0x00
KDF_SHAKE128 = 0x01

_HEX_DIGITS = set("0123456789abcdef")


def _strip_0x(value: str) -> str:
    value = value.strip()
    return value[2:] if value[:2].lower() == "0x" else value


def scheme_codes(crypto_scheme: str) -> Tuple[int, int]:
    """Map the on-chain cryptoScheme string to the package (enc, kdf) codes."""
    scheme = (crypto_scheme or "").strip()
    if scheme in ("", "AES-128-GCM"):
        return ENC_AES_128_GCM, KDF_RANDOM
    if scheme == "AES-128-GCM;SHAKE128":
        return ENC_AES_128_GCM, KDF_SHAKE128
    raise ValueError(f"unsupported cryptoScheme {crypto_scheme!r}")


def _hex_field(value: int, width: int) -> str:
    if value < 0 or value >= 1 << (4 * width):
        raise ValueError(f"value does not fit in {width} hex chars")
    return format(value, "x").zfill(width)


def build_delivery_package(
    owner: str,
    message_index: int,
    sk_share: int,
    ciphertext_hex: str,
    crypto_scheme: str = "",
) -> str:
    """Build the 174-byte delivery package line for one message."""
    sender = _strip_0x(owner).lower()
    if len(sender) != 40 or not set(sender) <= _HEX_DIGITS:
        raise ValueError(f"invalid owner address {owner!r}")
    ciphertext = bytes.fromhex(_strip_0x(ciphertext_hex))
    ct_hash = _strip_0x(keccak256_hex(ciphertext))
    enc, kdf = scheme_codes(crypto_scheme)
    line = DELIVERY_PACKAGE_PREFIX + ":".join([
        sender,
        _hex_field(int(message_index), 8),
        _hex_field(int(sk_share), 32),
        ct_hash,
        _hex_field(enc, 2),
        _hex_field(kdf, 2),
    ])
    if len(line) != DELIVERY_PACKAGE_LENGTH:
        raise ValueError(f"bad package length {len(line)}")
    return line


def parse_delivery_package(line: str) -> Dict:
    """Parse and validate a delivery package line."""
    line = line.strip()
    if len(line) != DELIVERY_PACKAGE_LENGTH or not line.startswith(DELIVERY_PACKAGE_PREFIX):
        raise ValueError("not a Farewell-Package v1 line")
    fields = line[len(DELIVERY_PACKAGE_PREFIX):].split(":")
    widths = [40, 8, 32, 64, 2, 2]
    if len(fields) != len(widths):
        raise ValueError("delivery package must have 6 fields")
    for field, width in zip(fields, widths):
        if len(field) != width or not set(field) <= _HEX_DIGITS:
            raise ValueError("delivery package fields must be fixed-width lowercase hex")
    sender, index, s, ct_hash, enc, kdf = fields
    return {
        "owner": "0x" + sender,
        "message_index": int(index, 16),
        "sk_share": int(s, 16),
        "ct_hash": "0x" + ct_hash,
        "enc": int(enc, 16),
        "kdf": int(kdf, 16),
    }


def _normalize_commitment(value) -> Optional[str]:
    """Return a 0x-prefixed 32-byte hex commitment, or None if absent."""
    if value is None or value == "":
        return None
    if isinstance(value, int):
        n = value
    else:
        text = str(value).strip()
        n = int(text, 16) if text[:2].lower() == "0x" else int(text, 10)
    return "0x" + format(n, "x").zfill(64)


# ============ Email Sending ============

def build_delivery_body(message_body: str, ciphertext_hex: str, package_line: str) -> str:
    """Plain-text delivery body: prose, the ciphertext, then the package line.

    The package line must be the last content of the body: the prover
    precomputes the SHA-256 state of everything before it, and only the tail
    (at most 1024 bytes) enters the circuit.
    """
    ct = _strip_0x(ciphertext_hex).lower()
    wrapped = "\n".join(ct[i:i + 64] for i in range(0, len(ct), 64))
    return (
        f"{message_body.rstrip()}\n"
        f"\n"
        f"Farewell-Ciphertext:\n"
        f"{wrapped}\n"
        f"\n"
        f"{package_line}\n"
    )


def create_farewell_email(
    sender_email: str,
    sender_name: str,
    recipient_email: str,
    subject: str,
    message_body: str,
    ciphertext_hex: str,
    package_line: str,
) -> MIMEText:
    """Create the single-part text/plain delivery email.

    One text part only (no HTML alternative, no attachment), so the package
    line stays at the end of the DKIM-signed body. The To: header carries
    exactly the bare, lowercase recipient address, because the circuit hashes
    the signed To: value and compares it with the on-chain commitment.
    """
    body = build_delivery_body(message_body, ciphertext_hex, package_line)
    if body.isascii():
        msg = MIMEText(body, 'plain', 'us-ascii')  # 7bit, no re-wrapping
    else:
        cs = Charset('utf-8')
        cs.body_encoding = QP  # keep the package line readable (no base64)
        msg = MIMEText(body, 'plain', cs)

    msg['From'] = f"{sender_name} <{sender_email}>"
    msg['To'] = recipient_email.strip().lower()
    msg['Subject'] = subject
    msg['Date'] = formatdate(localtime=True)
    msg['Message-ID'] = make_msgid(domain=sender_email.split('@')[1])

    return msg

def send_email(config: SMTPConfig, email_msg: Message, recipient: str) -> Tuple[bool, str]:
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



def _text_bodies(eml_content: str) -> List[str]:
    """Decoded text/plain bodies of an .eml (transfer encoding removed)."""
    import email
    msg = email.message_from_string(eml_content)
    bodies = []
    for part in msg.walk():
        if part.get_content_maintype() == 'multipart':
            continue
        if part.get_content_type() != 'text/plain':
            continue
        payload = part.get_payload(decode=True)
        if payload:
            charset = part.get_content_charset() or 'utf-8'
            bodies.append(payload.decode(charset, errors='replace'))
    return bodies


def find_delivery_package(eml_content: str) -> Optional[str]:
    """Return the 'Farewell-Package: v1:' line from the decoded text body, or None."""
    for body in _text_bodies(eml_content):
        idx = body.find(DELIVERY_PACKAGE_PREFIX)
        if idx != -1:
            return body[idx:idx + DELIVERY_PACKAGE_LENGTH]
    return None


def get_to_address(eml_content: str) -> Optional[str]:
    """The bare To: address of an .eml, lowercased (None if absent)."""
    import email
    from email.utils import getaddresses
    msg = email.message_from_string(eml_content)
    addresses = [addr for _, addr in getaddresses(msg.get_all('To', [])) if addr]
    if len(addresses) != 1:
        return None
    return addresses[0].strip().lower()


def run_external_prover(
    prover_cmd: str,
    eml_content: str,
    recipient_email: str,
    sender_address: str,
    delivery_commitment: Optional[str],
    delivery_package: Optional[str] = None,
) -> Dict:
    """Shell out to a user-supplied Groth16 prover.

    The command receives one JSON header line on stdin
    {"recipient", "senderAddress", "deliveryCommitment", "deliveryPackage"},
    followed by the raw DKIM-signed .eml. It must print a JSON object with
    pA/pB/pC/publicSignals to stdout. The reference implementation is
    tools/prove_zkemail.mjs. Fail loudly on any non-zero exit or malformed
    output; we would rather stop the user than ship a broken proof.
    """
    import subprocess

    payload = {
        "recipient": recipient_email,
        "senderAddress": sender_address,
        "deliveryCommitment": delivery_commitment,
        "deliveryPackage": delivery_package,
    }
    try:
        proc = subprocess.run(
            prover_cmd,
            shell=True,
            input=json.dumps(payload) + "\n" + eml_content,
            capture_output=True,
            text=True,
            timeout=1800,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"external prover timed out: {exc}") from exc

    if proc.returncode != 0:
        raise RuntimeError(
            f"external prover exited {proc.returncode}\nstderr: {proc.stderr.strip()}"
        )
    try:
        result = json.loads(proc.stdout.strip().splitlines()[-1])
    except (json.JSONDecodeError, IndexError) as exc:
        raise RuntimeError(
            f"external prover output is not JSON: {proc.stdout!r}"
        ) from exc
    for key in ("pA", "pB", "pC", "publicSignals"):
        if key not in result:
            raise RuntimeError(f"external prover output missing '{key}' field")
    if not isinstance(result["publicSignals"], list) or len(result["publicSignals"]) < 4:
        raise RuntimeError("external prover output must have 4 publicSignals")
    return result


def generate_proof_data(
    eml_content: str,
    recipient_email: str,
    sender_address: str,
    delivery_commitment: Optional[str],
    delivery_package: Optional[str] = None,
) -> Dict:
    """Generate the Groth16 delivery proof that proveDelivery expects.

    Public signals (farewell-core docs/proof-structure.md, circuit v3):
      [0] recipientHash = Poseidon(PackBytes(To: value), senderAddress)
      [1] dkimKeyHash   = PoseidonLarge(121,17) of the DKIM RSA modulus
      [2] deliveryCommitment = Poseidon6(PackBytes(package line))
      [3] senderAddress (the message owner)

    When ``FAREWELL_PROVER_CMD`` is set, the external prover computes the real
    proof and signals from the DKIM-signed .eml. Without it, Groth16 points
    are zeros and [0] is a placeholder: the result will not verify on-chain.
    """
    recipient_normalized = recipient_email.lower().strip()

    prover_cmd = os.environ.get("FAREWELL_PROVER_CMD", "").strip()
    if prover_cmd:
        external = run_external_prover(
            prover_cmd, eml_content, recipient_normalized, sender_address,
            delivery_commitment, delivery_package,
        )
        return {
            "pA": external["pA"],
            "pB": external["pB"],
            "pC": external["pC"],
            "publicSignals": external["publicSignals"],
        }

    dkim_domain, dkim_selector = extract_dkim_domain_and_selector(eml_content)
    sender_signal = "0x" + format(int(sender_address, 16), "x").zfill(64) if sender_address else ZERO_HASH_HEX
    public_signals = [
        ZERO_HASH_HEX,  # recipient hash: computed in-circuit by the real prover
        compute_dkim_pubkey_hash(dkim_domain, dkim_selector),
        delivery_commitment or ZERO_HASH_HEX,
        sender_signal,
    ]
    # Placeholder Groth16 points: will NOT satisfy any deployed verifier.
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
        if not isinstance(signals, list) or len(signals) < 4:
            return False, f'recipients[{i}].proof.publicSignals must have at least 4 elements'

    return True, ""

def save_proof(proof: Dict, filename: str, output_dir: str = "proofs") -> str:
    """Save proof as JSON file."""
    Path(output_dir).mkdir(exist_ok=True)
    filepath = Path(output_dir) / filename
    with open(filepath, 'w') as f:
        json.dump(proof, f, indent=2)
    return str(filepath)

# ============ Parsing helpers ============

def _parse_int(value: str) -> int:
    """Parse an integer from hex (0x-prefixed or a-f digits) or decimal string."""
    if value.startswith('0x') or value.startswith('0X'):
        return int(value, 16)
    if value.isdigit():
        return int(value, 10)
    return int(value, 16)


# ============ Claim Package ============

def _split_recipients(recipients) -> List[str]:
    """Flatten a recipients field (list or comma-separated string) to addresses."""
    if isinstance(recipients, str):
        recipients = [recipients]
    out: List[str] = []
    for entry in recipients or []:
        out.extend(r.strip() for r in str(entry).split(',') if r.strip())
    return out


def _load_claim_package(data: Dict, filepath: str) -> Optional[Dict]:
    """
    Parse a claim package (type: farewell-claim-package, version 3).

    The claimer does not decrypt the message; only the recipient can, with
    s'. It needs the recipients, the ciphertext C (encryptedPayload), the
    on-chain share s (skShare) and the message identifier to build the
    delivery package line, which must equal the package's deliveryPackage
    when present. deliveryCommitment is passed to the prover, which checks
    that the emailed line hashes to it.
    """
    required = ['recipients', 'owner', 'messageIndex', 'skShare', 'encryptedPayload']
    for field in required:
        if field not in data or data[field] in (None, ""):
            print_error(f"Claim package missing '{field}' field")
            return None

    recipients = _split_recipients(data['recipients'])
    if not recipients:
        print_error("Claim package has no recipients")
        return None

    owner = data['owner']
    crypto_scheme = data.get('cryptoScheme', '') or ''
    try:
        message_index = int(data['messageIndex'])
        sk_share = _parse_int(str(data['skShare']).strip())
        package_line = build_delivery_package(
            owner, message_index, sk_share, data['encryptedPayload'], crypto_scheme
        )
        commitment = _normalize_commitment(data.get('deliveryCommitment'))
    except (ValueError, RuntimeError) as e:
        print_error(f"Invalid claim package: {e}")
        return None

    provided = (data.get('deliveryPackage') or '').strip()
    if provided and provided != package_line:
        print_error("Claim package 'deliveryPackage' does not match its owner, "
                    "messageIndex, skShare, encryptedPayload and cryptoScheme fields")
        return None

    sender_name = data.get('senderName', '')
    display_owner = sender_name or owner
    passphrase_hint = data.get('passphraseHint', '')
    _, kdf = scheme_codes(crypto_scheme)

    if kdf == KDF_SHAKE128:
        secret_instructions = f"  - the passphrase that {display_owner} shared with you\n"
        if passphrase_hint:
            secret_instructions += f"    (hint: {passphrase_hint})\n"
    else:
        secret_instructions = f"  - the secret (s') that {display_owner} shared with you\n"

    message = (
        f"You have received a Farewell message from {display_owner}.\n"
        f"\n"
        f"The message is encrypted. This email carries the ciphertext and the\n"
        f"on-chain half of its key (the Farewell-Package line below). To read it\n"
        f"you need:\n"
        f"  - this email (save it as a .eml file, or copy its text)\n"
        f"{secret_instructions}"
        f"\n"
        f"Decrypt it with the Farewell decrypter:\n"
        f"https://github.com/farewell-world/farewell-decrypter\n"
        f"\n"
        f"Please keep the last line of this email unchanged; it is used to\n"
        f"prove on-chain that this message was delivered."
    )

    result = {
        "recipients": recipients,
        "message": message,
        "subject": data.get('subject') or 'Farewell Message Delivery',
        "owner": owner,
        "message_index": message_index,
        "encrypted_payload": data['encryptedPayload'],
        "delivery_package": package_line,
        "delivery_commitment": commitment,
        "crypto_scheme": crypto_scheme,
        "passphrase_hint": passphrase_hint,
        "sender_name": sender_name,
    }

    print_success(f"Loaded claim package from: {filepath}")
    print_info(f"  Recipients: {len(recipients)}")
    print_info(f"  Owner: {owner}  message #{message_index}")
    if commitment:
        print_info(f"  Delivery commitment: {commitment[:20]}...")
    else:
        print_warning("Claim package has no deliveryCommitment; the prover will "
                      "compute it from the package line (check it against the chain).")
    if crypto_scheme:
        print_info(f"  Crypto scheme: {crypto_scheme}")

    return result


def load_message_from_file(filepath: str) -> Optional[Dict]:
    """
    Load a claim package JSON exported from the Farewell UI (Claim tab):

    {
        "type": "farewell-claim-package",
        "version": 3,
        "owner": "0x...",
        "messageIndex": 0,
        "recipients": ["alice@example.com"],
        "skShare": "0x...",
        "encryptedPayload": "0x...",
        "deliveryPackage": "Farewell-Package: v1:...",
        "deliveryCommitment": "0x...",
        "cryptoScheme": "AES-128-GCM",
        "subject": "..."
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

    if not isinstance(data, dict) or data.get('type') != 'farewell-claim-package':
        print_error("Not a Farewell claim package (expected type 'farewell-claim-package'). "
                    "Download it from the Claim tab after claiming the message.")
        return None
    return _load_claim_package(data, filepath)


# ============ Main Flow ============

def main_flow(message_file: Optional[str] = None):
    """Send the delivery email to every recipient."""
    clear_screen()
    print_banner()

    if not message_file:
        message_file = prompt("Path to the claim package JSON (from the Claim tab)")
    print_section("Loading Claim Package")
    msg_info = load_message_from_file(message_file)
    if msg_info is None:
        return
    print()

    print(f"""
{Fore.WHITE}Welcome to the Farewell Claimer Helper!{Style.RESET_ALL}

This tool will help you:
  {Fore.GREEN}1.{Style.RESET_ALL} Configure your email sending
  {Fore.GREEN}2.{Style.RESET_ALL} Send the Farewell message to recipients
  {Fore.GREEN}3.{Style.RESET_ALL} Prove delivery (run again with --prove on the DKIM-signed copies)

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

    # Summary
    print_section("Summary")
    print(f"  {Fore.WHITE}From:{Style.RESET_ALL} {smtp_config.email}")
    print(f"  {Fore.WHITE}Recipients:{Style.RESET_ALL} {', '.join(msg_info['recipients'])}")
    print(f"  {Fore.WHITE}Package:{Style.RESET_ALL} {msg_info['delivery_package'][:60]}...")
    print()

    if not confirm("Proceed with sending?"):
        print_info("Aborted by user.")
        return

    # Step 2: Send emails
    print_section("Sending Emails")

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    proofs_dir = f"farewell_proofs_{timestamp}"

    results = []
    for i, recipient in enumerate(msg_info['recipients'], 1):
        print(f"\n{Fore.CYAN}[{i}/{len(msg_info['recipients'])}]{Style.RESET_ALL} Processing: {recipient}")

        email_msg = create_farewell_email(
            sender_email=smtp_config.email,
            sender_name=smtp_config.display_name or smtp_config.email,
            recipient_email=recipient,
            subject=msg_info['subject'],
            message_body=msg_info['message'],
            ciphertext_hex=msg_info['encrypted_payload'],
            package_line=msg_info['delivery_package'],
        )

        print_info(f"Sending email to {recipient}...")
        success, raw_msg = send_email(smtp_config, email_msg, recipient)

        if not success:
            print_error(f"Failed to send: {raw_msg}")
            results.append({"recipient": recipient, "success": False, "error": raw_msg})
            continue

        print_success("Email sent!")

        # The copy we built has no DKIM-Signature (the provider adds it on the
        # way out); keep it as a record of what was sent.
        eml_filename = f"sent_{i}_{recipient.replace('@', '_at_')}.eml"
        eml_path = save_eml(raw_msg, eml_filename, proofs_dir)
        print_success(f"Saved sent copy: {eml_path}")
        results.append({"recipient": recipient, "success": True, "eml_path": eml_path})

        if i < len(msg_info['recipients']):
            time.sleep(1)

    print_section("Results")
    successful = [r for r in results if r['success']]
    failed = [r for r in results if not r['success']]
    if successful:
        print_success(f"{len(successful)} email(s) sent successfully!")
        for r in successful:
            print(f"  {Fore.GREEN}✓{Style.RESET_ALL} {r['recipient']}")
    if failed:
        print_error(f"{len(failed)} email(s) failed:")
        for r in failed:
            print(f"  {Fore.RED}✗{Style.RESET_ALL} {r['recipient']}: {r.get('error', 'Unknown error')}")

    print_section("Next Steps")
    print(f"""
{Fore.WHITE}To prove delivery and claim the reward:{Style.RESET_ALL}

  1. Get the DKIM-signed copy of each email as a .eml file. The provider
     adds the DKIM signature when it sends, so the copy saved here cannot be
     used. Use "Show original" / "Download message" on the received email
     (or on the provider's Sent copy, if it carries a DKIM-Signature header).
  2. Generate the proofs (set FAREWELL_PROVER_CMD, see README):
       python farewell_claimer.py {message_file} --prove signed_1.eml ...
  3. Upload delivery-proof.json in the Claim tab and submit the proofs.
  4. Once every recipient is proven, claim the reward.
""")


def prove_flow(message_file: str, eml_files: List[str], output_dir: Optional[str] = None) -> Optional[str]:
    """Generate delivery proofs from DKIM-signed .eml files.

    Each .eml is matched to its recipient by its To: header; the recipient
    index is the position in the claim package's recipients list, which must
    follow the on-chain recipientEmailHashes order. Returns the path of the
    written delivery-proof.json, or None on failure.
    """
    print_section("Loading Claim Package")
    msg_info = load_message_from_file(message_file)
    if msg_info is None:
        return None

    recipients = [r.strip().lower() for r in msg_info['recipients']]
    prover_cmd = os.environ.get("FAREWELL_PROVER_CMD", "").strip()
    if not prover_cmd:
        print_warning(
            "FAREWELL_PROVER_CMD is not set: the proof will be a placeholder "
            "(pA/pB/pC = 0) that the on-chain verifier rejects. See README."
        )

    out_dir = output_dir or f"farewell_proofs_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    recipient_proofs: List[Dict] = []
    ok = True
    for path in eml_files:
        print_section(f"Proving {path}")
        try:
            eml_content = Path(path).read_text(encoding='utf-8', errors='replace')
        except OSError as e:
            print_error(f"Cannot read {path}: {e}")
            ok = False
            continue

        to_addr = get_to_address(eml_content)
        if to_addr is None:
            print_error("The To: header must contain exactly one address.")
            ok = False
            continue
        if to_addr not in recipients:
            print_error(f"To: {to_addr} is not a recipient of this message.")
            ok = False
            continue
        recipient_index = recipients.index(to_addr)

        dkim_domain, dkim_selector = extract_dkim_domain_and_selector(eml_content)
        if not dkim_domain:
            print_error("No DKIM-Signature header: use the DKIM-signed copy of the email.")
            ok = False
            continue
        print_info(f"DKIM: domain={dkim_domain} selector={dkim_selector or '?'}")

        found = find_delivery_package(eml_content)
        if found != msg_info['delivery_package']:
            print_error("The email body does not contain this message's delivery package line.")
            ok = False
            continue

        try:
            proof = generate_proof_data(
                eml_content, to_addr, msg_info['owner'],
                msg_info['delivery_commitment'], msg_info['delivery_package'],
            )
        except RuntimeError as e:
            print_error(f"Proof generation failed: {e}")
            ok = False
            continue

        save_proof(proof, f"proof_{recipient_index}_{to_addr.replace('@', '_at_')}.json", out_dir)
        recipient_proofs.append({"recipientIndex": recipient_index, "email": to_addr, "proof": proof})
        print_success(f"Proof generated for recipient #{recipient_index} ({to_addr})")

    if not recipient_proofs:
        print_error("No proofs generated.")
        return None

    recipient_proofs.sort(key=lambda r: r["recipientIndex"])
    delivery_proof = build_delivery_proof(msg_info['owner'], msg_info['message_index'], recipient_proofs)
    path = save_proof(delivery_proof, "delivery-proof.json", out_dir)
    print()
    print_success(f"Saved delivery proof: {path}")
    proven = {r["recipientIndex"] for r in recipient_proofs}
    missing = [r for i, r in enumerate(recipients) if i not in proven]
    if missing:
        print_warning(f"Not yet proven: {', '.join(missing)}. claimReward needs every recipient.")
    if not ok:
        print_warning("Some .eml files were skipped; see the errors above.")
    return path


def parse_args(argv: Optional[List[str]] = None):
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description='Farewell Claimer - Send delivery emails and generate zk-email proofs',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s claim.json                          Send the delivery emails
  %(prog)s claim.json --prove a.eml b.eml      Prove delivery from DKIM-signed copies

Input: the claim package JSON downloaded from the Farewell UI Claim tab
(type "farewell-claim-package"), carrying owner, messageIndex, recipients,
skShare, encryptedPayload, cryptoScheme, deliveryPackage and
deliveryCommitment.
"""
    )
    parser.add_argument(
        'file',
        nargs='?',
        help='Claim package JSON (exported from Farewell UI)'
    )
    parser.add_argument(
        '-f', '--file',
        dest='file_flag',
        help='Claim package JSON (alternative to positional argument)'
    )
    parser.add_argument(
        '--prove',
        nargs='+',
        metavar='EML',
        help='Generate delivery proofs from these DKIM-signed .eml files instead of sending'
    )
    parser.add_argument(
        '-o', '--output-dir',
        help='Directory for proof files (default: farewell_proofs_<timestamp>)'
    )
    return parser.parse_args(argv)


def main():
    """Entry point."""
    args = parse_args()

    # Determine message file (positional arg takes precedence)
    message_file = args.file or args.file_flag

    try:
        if args.prove:
            if not message_file:
                print_error("--prove needs the claim package JSON as well.")
                sys.exit(1)
            if prove_flow(message_file, args.prove, args.output_dir) is None:
                sys.exit(1)
        else:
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
