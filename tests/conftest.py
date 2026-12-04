"""
Pytest fixtures for farewell-claimer tests.
"""

import pytest
import sys
import os
from pathlib import Path
from unittest.mock import MagicMock, patch

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

# Mock colorama before importing the module
mock_fore = MagicMock()
mock_fore.CYAN = ""
mock_fore.MAGENTA = ""
mock_fore.GREEN = ""
mock_fore.BLUE = ""
mock_fore.YELLOW = ""
mock_fore.RED = ""
mock_fore.WHITE = ""

mock_style = MagicMock()
mock_style.RESET_ALL = ""

mock_back = MagicMock()

# Patch colorama
sys.modules['colorama'] = MagicMock()
sys.modules['colorama'].init = MagicMock()
sys.modules['colorama'].Fore = mock_fore
sys.modules['colorama'].Back = mock_back
sys.modules['colorama'].Style = mock_style

# Now we can import the module
import farewell_claimer


@pytest.fixture
def smtp_config():
    """Create a test SMTP configuration."""
    return farewell_claimer.SMTPConfig(
        host="smtp.test.com",
        port=587,
        use_tls=True,
        use_ssl=False,
        email="sender@test.com",
        password="testpassword",
        display_name="Test Sender"
    )


@pytest.fixture
def smtp_config_ssl():
    """Create a test SMTP configuration with SSL."""
    return farewell_claimer.SMTPConfig(
        host="smtp.test.com",
        port=465,
        use_tls=False,
        use_ssl=True,
        email="sender@test.com",
        password="testpassword",
        display_name="Test Sender"
    )


from tests.vectors import PACKAGE_LINE_SHAKE


@pytest.fixture
def sample_eml_content():
    """Sample delivery .eml (no DKIM signature) carrying a package line."""
    return f"""From: Test Sender <sender@test.com>
To: recipient@test.com
Subject: Farewell Message Delivery
Date: Thu, 30 Jan 2025 12:00:00 +0000
Message-ID: <test123@test.com>
MIME-Version: 1.0
Content-Type: text/plain; charset="us-ascii"
Content-Transfer-Encoding: 7bit

You have received a Farewell message.

Farewell-Ciphertext:
000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f

{PACKAGE_LINE_SHAKE}
"""


@pytest.fixture
def gmail_dkim_eml_content():
    """.eml with a realistic folded Gmail DKIM-Signature header and a
    quoted-printable body whose package line is soft-wrapped."""
    line = PACKAGE_LINE_SHAKE
    qp_line = line[:75] + "=\r\n" + line[75:150] + "=\r\n" + line[150:]
    return (
        "From: Test Sender <sender@example.com>\r\n"
        "To: recipient@test.com\r\n"
        "Subject: Farewell Message Delivery\r\n"
        "Date: Thu, 18 Apr 2026 11:28:00 +0000\r\n"
        "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;\r\n"
        " \td=gmail.com; s=20230601; t=1700000000;\r\n"
        " \tbh=abcdef0123456789abcdef0123456789abcdef0123456789abcdef=;\r\n"
        " \th=From:To:Subject:Date;\r\n"
        " \tb=deadbeefcafebabe==\r\n"
        "Message-ID: <dkim-sample@example.com>\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: text/plain; charset=\"utf-8\"\r\n"
        "Content-Transfer-Encoding: quoted-printable\r\n"
        "\r\n"
        "Adeus, Jo=C3=A3o.\r\n"
        "\r\n"
        f"{qp_line}\r\n"
    )


@pytest.fixture
def temp_output_dir(tmp_path):
    """Create a temporary output directory."""
    output_dir = tmp_path / "proofs"
    output_dir.mkdir()
    return str(output_dir)
