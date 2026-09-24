"""
Tests for email creation and sending functionality.
"""

import json
import pytest
from unittest.mock import MagicMock, patch
from email.mime.multipart import MIMEMultipart
import smtplib

import farewell_claimer
from farewell_claimer import (
    build_delivery_package,
    create_farewell_email,
    send_email,
    save_eml,
    _load_claim_package,
    load_message_from_file,
)


OWNER = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
PKG = (
    "Farewell-Package: v1:70997970c51812dc3a010c7d01b50e0d17dc79c8:00000003:"
    "0123456789abcdef0011223344556677:"
    "d4fd4e189132273036449fc9e11198c739161b4c0116a9a2dccdfa1c492006f1:01:01"
)


class TestDeliveryPackage:
    """The package line must match the site/circuit definition byte for byte."""

    def test_matches_site_and_circuit_vector(self):
        line = build_delivery_package(
            OWNER, 3, "0x0123456789abcdef0011223344556677", "0xdeadbeef", "AES-128-GCM;SHAKE128"
        )
        assert line == PKG
        assert len(line) == 174

    def test_decimal_share_and_default_scheme(self):
        line = build_delivery_package(OWNER, 0, "42", "0xdeadbeef", "")
        assert ":00000000:0000000000000000000000000000002a:" in line
        assert line.endswith(":01:00")

    def test_rejects_bad_inputs(self):
        with pytest.raises(ValueError):
            build_delivery_package(OWNER, 0, str(1 << 128), "0xdeadbeef")
        with pytest.raises(ValueError):
            build_delivery_package("0x1234", 0, "1", "0xdeadbeef")
        with pytest.raises(ValueError):
            build_delivery_package(OWNER, 0, "1", "0xdeadbeef", "CHACHA20")


class TestCreateFarewellEmail:
    """Tests for email creation."""

    def test_create_email_returns_mime_multipart(self):
        """With an attachment the email is multipart/mixed."""
        email = create_farewell_email(
            sender_email="sender@test.com",
            sender_name="Test Sender",
            recipient_email="recipient@test.com",
            subject="Test Subject",
            message_body="Test message body",
            delivery_package=PKG,
            attachment_json="{}",
        )
        assert isinstance(email, MIMEMultipart)

    def test_create_email_has_correct_headers(self):
        """Test email has correct headers."""
        email = create_farewell_email(
            sender_email="sender@test.com",
            sender_name="Test Sender",
            recipient_email="recipient@test.com",
            subject="Test Subject",
            message_body="Test message body",
            delivery_package=PKG
        )
        assert email['From'] == "Test Sender <sender@test.com>"
        assert email['To'] == "recipient@test.com"
        assert email['Subject'] == "Test Subject"
        assert email['Date'] is not None
        assert email['Message-ID'] is not None

    def test_create_email_ends_with_package_line(self):
        """The text body ends with the package line, verbatim (7bit, no base64)."""
        email = create_farewell_email(
            sender_email="sender@test.com",
            sender_name="Test Sender",
            recipient_email="recipient@test.com",
            subject="Test Subject",
            message_body="Test message body",
            delivery_package=PKG,
            ciphertext_hex="0x" + "ab" * 100,
            attachment_json='{"type": "farewell-claim-package"}',
        )
        raw = email.as_string()
        assert PKG in raw  # not base64-encoded
        # the text part is the last MIME part, and the package is its last line
        parts = [p for p in email.walk() if p.get_content_type() == "text/plain"]
        body = parts[-1].get_payload(decode=True).decode("ascii")
        assert body.rstrip().splitlines()[-1] == PKG
        assert "Farewell-Ciphertext:" in body
        assert body.index("Farewell-Ciphertext:") < body.index(PKG)

    def test_create_email_contains_message_body(self):
        """Test email contains the message body."""
        message_body = "This is a unique test message content"
        email = create_farewell_email(
            sender_email="sender@test.com",
            sender_name="Test Sender",
            recipient_email="recipient@test.com",
            subject="Test Subject",
            message_body=message_body,
            delivery_package=PKG
        )
        # Check in the payload of the parts (may be base64 encoded)
        for part in email.walk():
            if part.get_content_type() == 'text/plain':
                payload = part.get_payload(decode=True)
                if payload:
                    assert message_body in payload.decode('utf-8')
                    return
        # Fallback: check raw string
        raw_email = email.as_string()
        assert message_body in raw_email

    def test_create_email_attachment_precedes_text(self):
        """The JSON attachment comes first so the package line ends the MIME body."""
        email = create_farewell_email(
            sender_email="sender@test.com",
            sender_name="Test Sender",
            recipient_email="recipient@test.com",
            subject="Test Subject",
            message_body="Test message body",
            delivery_package=PKG,
            attachment_json="{}",
        )
        content_types = [part.get_content_type() for part in email.walk()]
        assert content_types == ["multipart/mixed", "application/json", "text/plain"]
        assert "text/html" not in content_types

    def test_create_email_message_id_uses_sender_domain(self):
        """Test Message-ID uses sender's domain."""
        email = create_farewell_email(
            sender_email="sender@mydomain.com",
            sender_name="Test Sender",
            recipient_email="recipient@test.com",
            subject="Test Subject",
            message_body="Test message body",
            delivery_package=PKG
        )
        assert "mydomain.com" in email['Message-ID']


class TestSendEmail:
    """Tests for email sending."""

    @patch('farewell_claimer.smtplib.SMTP')
    def test_send_email_success(self, mock_smtp_class, smtp_config):
        """Test successful email sending."""
        mock_smtp = MagicMock()
        mock_smtp_class.return_value = mock_smtp

        email = create_farewell_email(
            sender_email=smtp_config.email,
            sender_name=smtp_config.display_name,
            recipient_email="recipient@test.com",
            subject="Test",
            message_body="Test body",
            delivery_package=PKG
        )

        success, raw_msg = send_email(smtp_config, email, "recipient@test.com")

        assert success is True
        assert len(raw_msg) > 0
        mock_smtp.sendmail.assert_called_once()

    @patch('farewell_claimer.smtplib.SMTP_SSL')
    def test_send_email_ssl_success(self, mock_smtp_ssl_class, smtp_config_ssl):
        """Test successful email sending with SSL."""
        mock_smtp = MagicMock()
        mock_smtp_ssl_class.return_value = mock_smtp

        email = create_farewell_email(
            sender_email=smtp_config_ssl.email,
            sender_name=smtp_config_ssl.display_name,
            recipient_email="recipient@test.com",
            subject="Test",
            message_body="Test body",
            delivery_package=PKG
        )

        success, raw_msg = send_email(smtp_config_ssl, email, "recipient@test.com")

        assert success is True
        mock_smtp_ssl_class.assert_called_once()

    @patch('farewell_claimer.smtplib.SMTP')
    def test_send_email_failure(self, mock_smtp_class, smtp_config):
        """Test failed email sending."""
        mock_smtp = MagicMock()
        mock_smtp.sendmail.side_effect = Exception("Send failed")
        mock_smtp_class.return_value = mock_smtp

        email = create_farewell_email(
            sender_email=smtp_config.email,
            sender_name=smtp_config.display_name,
            recipient_email="recipient@test.com",
            subject="Test",
            message_body="Test body",
            delivery_package=PKG
        )

        success, error_msg = send_email(smtp_config, email, "recipient@test.com")

        assert success is False
        assert "Send failed" in error_msg

    @patch('farewell_claimer.smtplib.SMTP')
    def test_send_email_returns_raw_message(self, mock_smtp_class, smtp_config):
        """Test that successful send returns raw email message."""
        mock_smtp = MagicMock()
        mock_smtp_class.return_value = mock_smtp

        email = create_farewell_email(
            sender_email=smtp_config.email,
            sender_name=smtp_config.display_name,
            recipient_email="recipient@test.com",
            subject="Test Subject",
            message_body="Test body",
            delivery_package=PKG
        )

        success, raw_msg = send_email(smtp_config, email, "recipient@test.com")

        assert success is True
        assert "Test Subject" in raw_msg
        assert PKG in raw_msg


class TestSaveEml:
    """Tests for .eml file saving."""

    def test_save_eml_creates_file(self, temp_output_dir):
        """Test that save_eml creates a file."""
        raw_message = "From: test@test.com\nTo: recipient@test.com\n\nTest body"

        filepath = save_eml(raw_message, "test.eml", temp_output_dir)

        assert filepath.endswith("test.eml")
        with open(filepath, 'r') as f:
            content = f.read()
        assert content == raw_message

    def test_save_eml_creates_output_directory(self, tmp_path):
        """Test that save_eml creates output directory if needed."""
        new_dir = str(tmp_path / "new_proofs_dir")
        raw_message = "Test message"

        filepath = save_eml(raw_message, "test.eml", new_dir)

        assert filepath.endswith("test.eml")
        with open(filepath, 'r') as f:
            assert f.read() == raw_message

    def test_save_eml_preserves_unicode(self, temp_output_dir):
        """Test that save_eml preserves unicode characters."""
        raw_message = "From: test@test.com\n\nHello! Ñoño 你好 🎉"

        filepath = save_eml(raw_message, "unicode.eml", temp_output_dir)

        with open(filepath, 'r', encoding='utf-8') as f:
            content = f.read()
        assert "Ñoño" in content
        assert "你好" in content


class TestLoadClaimPackage:
    """Tests for _load_claim_package and load_message_from_file."""

    def _valid_claim_data(self):
        """Helper: build a minimal valid claim package dict."""
        return {
            "type": "farewell-claim-package",
            "recipients": ["alice@example.com", "bob@example.com"],
            "skShare": "0xdeadbeef",
            "encryptedPayload": "0xaabbccdd",
            "contentHash": "0x" + "ab" * 32,
            "deliveryCommitment": "0x" + "cd" * 32,
            "subject": "Farewell from Alice",
            "owner": OWNER,
            "messageIndex": 2,
        }

    def test_load_valid_claim_package(self):
        """Valid claim package is parsed with correct fields."""
        data = self._valid_claim_data()
        result = _load_claim_package(data, "/fake/path/claim.json")

        assert result is not None
        assert result["recipients"] == ["alice@example.com", "bob@example.com"]
        assert result["delivery_commitment"] == "0x" + "cd" * 32
        assert result["delivery_package"] == build_delivery_package(OWNER, 2, "0xdeadbeef", "0xaabbccdd")
        assert result["subject"] == "Farewell from Alice"
        assert result["owner"] == OWNER
        assert "claim_package_json" in result

    def test_missing_recipients_returns_none(self):
        """Claim package without 'recipients' is rejected."""
        data = self._valid_claim_data()
        del data["recipients"]
        result = _load_claim_package(data, "/fake/path.json")
        assert result is None

    def test_missing_sk_share_returns_none(self):
        """Claim package without 'skShare' cannot build the package."""
        data = self._valid_claim_data()
        del data["skShare"]
        assert _load_claim_package(data, "/fake/path.json") is None

    def test_mismatched_delivery_package_returns_none(self):
        """A deliveryPackage that disagrees with the fields is rejected."""
        data = self._valid_claim_data()
        data["deliveryPackage"] = build_delivery_package(OWNER, 2, "0xdeadbeee", "0xaabbccdd")
        assert _load_claim_package(data, "/fake/path.json") is None

    def test_matching_delivery_package_accepted(self):
        data = self._valid_claim_data()
        data["deliveryPackage"] = build_delivery_package(OWNER, 2, "0xdeadbeef", "0xaabbccdd")
        assert _load_claim_package(data, "/fake/path.json") is not None

    def test_sender_name_override(self):
        """senderName appears in the generated instruction message."""
        data = self._valid_claim_data()
        data["senderName"] = "Alice Wonderland"
        result = _load_claim_package(data, "/fake/path.json")

        assert result is not None
        assert result["sender_name"] == "Alice Wonderland"
        # The instruction message should mention the sender name
        assert "Alice Wonderland" in result["message"]

    def test_sender_name_absent_uses_owner(self):
        """When senderName is missing, the owner address is used in the message."""
        data = self._valid_claim_data()
        # No senderName key
        result = _load_claim_package(data, "/fake/path.json")

        assert result is not None
        assert result["sender_name"] == ""
        assert OWNER in result["message"]

    def test_passphrase_mode(self):
        """cryptoScheme with semicolon triggers passphrase instructions."""
        data = self._valid_claim_data()
        data["cryptoScheme"] = "AES-128-GCM;SHAKE128"
        data["passphraseHint"] = "Your favorite pet's name"
        result = _load_claim_package(data, "/fake/path.json")

        assert result is not None
        assert result["crypto_scheme"] == "AES-128-GCM;SHAKE128"
        assert result["passphrase_hint"] == "Your favorite pet's name"
        # The passphrase hint should appear in the message
        assert "passphrase" in result["message"].lower()
        assert "Your favorite pet's name" in result["message"]

    def test_raw_hex_mode(self):
        """Default crypto scheme (no semicolon) uses s' wording."""
        data = self._valid_claim_data()
        result = _load_claim_package(data, "/fake/path.json")

        assert result is not None
        assert "off-chain secret" in result["message"]

    def test_comma_separated_recipients_string(self):
        """Recipients given as a comma-separated string are split into a list."""
        data = self._valid_claim_data()
        data["recipients"] = "alice@example.com, bob@example.com, carol@example.com"
        result = _load_claim_package(data, "/fake/path.json")

        assert result is not None
        assert result["recipients"] == [
            "alice@example.com",
            "bob@example.com",
            "carol@example.com",
        ]

    def test_delivery_commitment_without_0x_prefix(self):
        """deliveryCommitment without 0x prefix gets it added automatically."""
        data = self._valid_claim_data()
        data["deliveryCommitment"] = "cd" * 32
        result = _load_claim_package(data, "/fake/path.json")

        assert result is not None
        assert result["delivery_commitment"] == "0x" + "cd" * 32

    def test_load_message_from_file_claim_package(self, tmp_path):
        """load_message_from_file correctly dispatches to _load_claim_package."""
        data = self._valid_claim_data()
        filepath = tmp_path / "test_claim.json"
        filepath.write_text(json.dumps(data))

        result = load_message_from_file(str(filepath))

        assert result is not None
        assert result["recipients"] == ["alice@example.com", "bob@example.com"]
        assert result["delivery_package"].startswith("Farewell-Package: v1:")

    def test_load_message_from_file_direct_format(self, tmp_path):
        """load_message_from_file handles the direct (pre-decrypted) format."""
        data = {
            "recipients": ["user@example.com"],
            "deliveryPackage": PKG,
            "deliveryCommitment": "0x" + "ff" * 32,
            "message": "Goodbye, friend.",
            "subject": "A Farewell",
        }
        filepath = tmp_path / "direct.json"
        filepath.write_text(json.dumps(data))

        result = load_message_from_file(str(filepath))

        assert result is not None
        assert result["recipients"] == ["user@example.com"]
        assert result["message"] == "Goodbye, friend."
        assert result["subject"] == "A Farewell"

    def test_load_message_from_file_not_found(self):
        """Non-existent file returns None."""
        result = load_message_from_file("/nonexistent/path/nope.json")
        assert result is None

    def test_load_message_from_file_invalid_json(self, tmp_path):
        """Malformed JSON returns None."""
        filepath = tmp_path / "bad.json"
        filepath.write_text("{ this is not json }")

        result = load_message_from_file(str(filepath))
        assert result is None

    def test_load_message_direct_missing_message_field(self, tmp_path):
        """Direct format without 'message' field returns None."""
        data = {
            "recipients": ["user@example.com"],
            "deliveryPackage": PKG,
            # no "message" key
        }
        filepath = tmp_path / "no_msg.json"
        filepath.write_text(json.dumps(data))

        result = load_message_from_file(str(filepath))
        assert result is None
