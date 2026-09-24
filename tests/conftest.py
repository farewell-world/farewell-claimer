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


@pytest.fixture
def sample_message_info():
    """Sample message information."""
    return {
        "recipients": ["recipient1@test.com", "recipient2@test.com"],
        "delivery_package": (
            "Farewell-Package: v1:70997970c51812dc3a010c7d01b50e0d17dc79c8:00000003:"
            "0123456789abcdef0011223344556677:"
            "d4fd4e189132273036449fc9e11198c739161b4c0116a9a2dccdfa1c492006f1:01:01"
        ),
        "delivery_commitment": "0x" + "12" * 32,
        "message": "This is a farewell message.\n\nWith love,\nSender"
    }


@pytest.fixture
def sample_eml_content():
    """Sample .eml file content."""
    return """From: Test Sender <sender@test.com>
To: recipient@test.com
Subject: Farewell Message Delivery
Date: Thu, 30 Jan 2025 12:00:00 +0000
Message-ID: <test123@test.com>
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="boundary123"

--boundary123
Content-Type: text/plain; charset="utf-8"

This is a farewell message.

Farewell-Package: v1:70997970c51812dc3a010c7d01b50e0d17dc79c8:00000003:0123456789abcdef0011223344556677:d4fd4e189132273036449fc9e11198c739161b4c0116a9a2dccdfa1c492006f1:01:01
--boundary123--
"""


@pytest.fixture
def gmail_dkim_eml_content():
    """.eml with a realistic folded Gmail DKIM-Signature header."""
    return (
        "From: Test Sender <sender@example.com>\r\n"
        "To: alice@example.com\r\n"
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
        "\r\n"
        "Body\r\nFarewell-Package: v1:70997970c51812dc3a010c7d01b50e0d17dc79c8:00000003:0123456789abcdef0011223344556677:d4fd4e189132273036449fc9e11198c739161b4c0116a9a2dccdfa1c492006f1:01:01\r\n"
    )


@pytest.fixture
def temp_output_dir(tmp_path):
    """Create a temporary output directory."""
    output_dir = tmp_path / "proofs"
    output_dir.mkdir()
    return str(output_dir)
