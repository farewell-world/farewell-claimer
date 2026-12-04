"""
Tests for the delivery email, claim package loading and sending.
"""

import json
from email.mime.text import MIMEText
from unittest.mock import MagicMock, patch

from farewell_claimer import (
    create_farewell_email,
    build_delivery_body,
    send_email,
    save_eml,
    _load_claim_package,
    load_message_from_file,
    find_delivery_package,
)

from tests.vectors import (
    OWNER, MESSAGE_INDEX, SK_SHARE_HEX, CIPHERTEXT_HEX, PACKAGE_LINE_SHAKE, COMMITMENT_SHAKE,
)

PACKAGE_LINE = PACKAGE_LINE_SHAKE


def _email(**overrides):
    kwargs = dict(
        sender_email="sender@test.com",
        sender_name="Test Sender",
        recipient_email="recipient@test.com",
        subject="Test Subject",
        message_body="Test message body",
        ciphertext_hex=CIPHERTEXT_HEX,
        package_line=PACKAGE_LINE,
    )
    kwargs.update(overrides)
    return create_farewell_email(**kwargs)


def _decoded_body(msg) -> str:
    return msg.get_payload(decode=True).decode(msg.get_content_charset())


class TestCreateFarewellEmail:
    """The delivery email layout the circuit depends on."""

    def test_single_text_plain_part(self):
        msg = _email()
        assert isinstance(msg, MIMEText)
        assert not msg.is_multipart()
        assert msg.get_content_type() == 'text/plain'

    def test_headers(self):
        msg = _email()
        assert msg['From'] == "Test Sender <sender@test.com>"
        assert msg['To'] == "recipient@test.com"
        assert msg['Subject'] == "Test Subject"
        assert msg['Date'] is not None
        assert msg['Message-ID'] is not None

    def test_to_header_is_bare_lowercase_address(self):
        """The circuit hashes the signed To: value; the commitment is lowercase."""
        msg = _email(recipient_email="  Alice@Example.COM ")
        assert msg['To'] == "alice@example.com"

    def test_package_line_is_last_line(self):
        body = _decoded_body(_email())
        assert body.rstrip("\n").splitlines()[-1] == PACKAGE_LINE

    def test_body_contains_wrapped_ciphertext(self):
        body = _decoded_body(_email())
        assert "Farewell-Ciphertext:" in body
        block = body.split("Farewell-Ciphertext:\n", 1)[1].split("\n\n", 1)[0]
        lines = block.splitlines()
        assert all(len(line) <= 64 for line in lines)
        assert "".join(lines) == CIPHERTEXT_HEX[2:]

    def test_contains_message_body(self):
        body = _decoded_body(_email(message_body="This is a unique test message content"))
        assert body.startswith("This is a unique test message content")

    def test_ascii_body_is_7bit(self):
        """ASCII bodies are not re-encoded, so the package line appears verbatim."""
        msg = _email()
        assert msg['Content-Transfer-Encoding'] == '7bit'
        assert PACKAGE_LINE in msg.as_string()

    def test_non_ascii_body_uses_quoted_printable(self):
        """Non-ASCII prose must not turn the body into base64 (line unrecoverable)."""
        msg = _email(message_body="Adeus, João. Até breve, Ana")
        assert msg['Content-Transfer-Encoding'] == 'quoted-printable'
        assert "Farewell-Package: v1:" in msg.as_string()
        assert _decoded_body(msg).rstrip("\n").splitlines()[-1] == PACKAGE_LINE

    def test_package_line_recoverable_from_serialized_email(self):
        for body in ("plain ascii", "acentuação"):
            raw = _email(message_body=body).as_string()
            assert find_delivery_package(raw) == PACKAGE_LINE

    def test_message_id_uses_sender_domain(self):
        assert "mydomain.com" in _email(sender_email="sender@mydomain.com")['Message-ID']

    def test_build_delivery_body_layout(self):
        body = build_delivery_body("Hello\n\n", "0x" + "ab" * 40, PACKAGE_LINE)
        assert body == (
            "Hello\n\nFarewell-Ciphertext:\n" + "ab" * 32 + "\n" + "ab" * 8 + "\n\n" + PACKAGE_LINE + "\n"
        )


class TestSendEmail:
    """Tests for email sending."""

    @patch('farewell_claimer.smtplib.SMTP')
    def test_send_email_success(self, mock_smtp_class, smtp_config):
        mock_smtp = MagicMock()
        mock_smtp_class.return_value = mock_smtp

        success, raw_msg = send_email(smtp_config, _email(), "recipient@test.com")

        assert success is True
        assert len(raw_msg) > 0
        mock_smtp.sendmail.assert_called_once()

    @patch('farewell_claimer.smtplib.SMTP_SSL')
    def test_send_email_ssl_success(self, mock_smtp_ssl_class, smtp_config_ssl):
        mock_smtp_ssl_class.return_value = MagicMock()

        success, _ = send_email(smtp_config_ssl, _email(), "recipient@test.com")

        assert success is True
        mock_smtp_ssl_class.assert_called_once()

    @patch('farewell_claimer.smtplib.SMTP')
    def test_send_email_failure(self, mock_smtp_class, smtp_config):
        mock_smtp = MagicMock()
        mock_smtp.sendmail.side_effect = Exception("Send failed")
        mock_smtp_class.return_value = mock_smtp

        success, error_msg = send_email(smtp_config, _email(), "recipient@test.com")

        assert success is False
        assert "Send failed" in error_msg

    @patch('farewell_claimer.smtplib.SMTP')
    def test_send_email_returns_raw_message(self, mock_smtp_class, smtp_config):
        mock_smtp_class.return_value = MagicMock()

        success, raw_msg = send_email(smtp_config, _email(), "recipient@test.com")

        assert success is True
        assert "Test Subject" in raw_msg
        assert PACKAGE_LINE in raw_msg


class TestSaveEml:
    """Tests for .eml file saving."""

    def test_save_eml_creates_file(self, temp_output_dir):
        raw_message = "From: test@test.com\nTo: recipient@test.com\n\nTest body"
        filepath = save_eml(raw_message, "test.eml", temp_output_dir)
        assert filepath.endswith("test.eml")
        with open(filepath, 'r') as f:
            assert f.read() == raw_message

    def test_save_eml_creates_output_directory(self, tmp_path):
        new_dir = str(tmp_path / "new_proofs_dir")
        filepath = save_eml("Test message", "test.eml", new_dir)
        with open(filepath, 'r') as f:
            assert f.read() == "Test message"

    def test_save_eml_preserves_unicode(self, temp_output_dir):
        raw_message = "From: test@test.com\n\nHello! Ñoño 你好"
        filepath = save_eml(raw_message, "unicode.eml", temp_output_dir)
        with open(filepath, 'r', encoding='utf-8') as f:
            content = f.read()
        assert "Ñoño" in content
        assert "你好" in content


class TestLoadClaimPackage:
    """Tests for _load_claim_package and load_message_from_file (version 3)."""

    def _valid_claim_data(self):
        return {
            "type": "farewell-claim-package",
            "version": 3,
            "owner": OWNER,
            "messageIndex": MESSAGE_INDEX,
            "recipients": ["alice@example.com", "bob@example.com"],
            "skShare": SK_SHARE_HEX,
            "encryptedPayload": CIPHERTEXT_HEX,
            "contentHash": "0x" + "ab" * 32,
            "deliveryPackage": PACKAGE_LINE,
            "deliveryCommitment": COMMITMENT_SHAKE,
            "cryptoScheme": "AES-128-GCM;SHAKE128",
            "subject": "Farewell from Alice",
        }

    def test_load_valid_claim_package(self):
        result = _load_claim_package(self._valid_claim_data(), "/fake/path/claim.json")
        assert result is not None
        assert result["recipients"] == ["alice@example.com", "bob@example.com"]
        assert result["subject"] == "Farewell from Alice"
        assert result["owner"] == OWNER
        assert result["message_index"] == MESSAGE_INDEX
        assert result["delivery_package"] == PACKAGE_LINE
        assert result["delivery_commitment"] == COMMITMENT_SHAKE
        assert result["encrypted_payload"] == CIPHERTEXT_HEX

    def test_decimal_sk_share_accepted(self):
        """The site writes skShare as a decimal BigInt string."""
        data = self._valid_claim_data()
        data["skShare"] = str(int(SK_SHARE_HEX, 16))
        result = _load_claim_package(data, "/fake/path.json")
        assert result is not None
        assert result["delivery_package"] == PACKAGE_LINE

    def test_package_rebuilt_when_absent(self):
        data = self._valid_claim_data()
        del data["deliveryPackage"]
        result = _load_claim_package(data, "/fake/path.json")
        assert result["delivery_package"] == PACKAGE_LINE

    def test_mismatching_package_rejected(self):
        data = self._valid_claim_data()
        data["messageIndex"] = MESSAGE_INDEX + 1
        assert _load_claim_package(data, "/fake/path.json") is None

    def test_mismatching_scheme_rejected(self):
        data = self._valid_claim_data()
        data["cryptoScheme"] = "AES-128-GCM"  # kdf 00, but the line says 01
        assert _load_claim_package(data, "/fake/path.json") is None

    def test_unknown_scheme_rejected(self):
        data = self._valid_claim_data()
        data["cryptoScheme"] = "ChaCha20"
        del data["deliveryPackage"]
        assert _load_claim_package(data, "/fake/path.json") is None

    def test_commitment_optional(self):
        data = self._valid_claim_data()
        del data["deliveryCommitment"]
        result = _load_claim_package(data, "/fake/path.json")
        assert result is not None
        assert result["delivery_commitment"] is None

    def test_decimal_commitment_normalized(self):
        data = self._valid_claim_data()
        data["deliveryCommitment"] = str(int(COMMITMENT_SHAKE, 16))
        result = _load_claim_package(data, "/fake/path.json")
        assert result["delivery_commitment"] == COMMITMENT_SHAKE

    def test_missing_required_fields_rejected(self):
        for field in ("recipients", "owner", "messageIndex", "skShare", "encryptedPayload"):
            data = self._valid_claim_data()
            del data[field]
            assert _load_claim_package(data, "/fake/path.json") is None, field

    def test_sender_name_in_message(self):
        data = self._valid_claim_data()
        data["senderName"] = "Alice Wonderland"
        result = _load_claim_package(data, "/fake/path.json")
        assert result["sender_name"] == "Alice Wonderland"
        assert "Alice Wonderland" in result["message"]

    def test_sender_name_absent_uses_owner(self):
        result = _load_claim_package(self._valid_claim_data(), "/fake/path.json")
        assert result["sender_name"] == ""
        assert OWNER in result["message"]

    def test_passphrase_mode(self):
        data = self._valid_claim_data()
        data["passphraseHint"] = "Your favorite pet's name"
        result = _load_claim_package(data, "/fake/path.json")
        assert result["crypto_scheme"] == "AES-128-GCM;SHAKE128"
        assert "passphrase" in result["message"].lower()
        assert "Your favorite pet's name" in result["message"]

    def test_raw_hex_mode(self):
        data = self._valid_claim_data()
        data["cryptoScheme"] = "AES-128-GCM"
        del data["deliveryPackage"]
        result = _load_claim_package(data, "/fake/path.json")
        assert "secret (s')" in result["message"]
        assert result["delivery_package"].endswith(":01:00")

    def test_comma_separated_recipients_string(self):
        data = self._valid_claim_data()
        data["recipients"] = "alice@example.com, bob@example.com, carol@example.com"
        result = _load_claim_package(data, "/fake/path.json")
        assert result["recipients"] == ["alice@example.com", "bob@example.com", "carol@example.com"]

    def test_comma_separated_recipients_inside_list(self):
        data = self._valid_claim_data()
        data["recipients"] = ["alice@example.com, bob@example.com"]
        result = _load_claim_package(data, "/fake/path.json")
        assert result["recipients"] == ["alice@example.com", "bob@example.com"]

    def test_load_message_from_file_claim_package(self, tmp_path):
        filepath = tmp_path / "test_claim.json"
        filepath.write_text(json.dumps(self._valid_claim_data()))
        result = load_message_from_file(str(filepath))
        assert result is not None
        assert result["delivery_package"] == PACKAGE_LINE

    def test_load_message_from_file_rejects_other_formats(self, tmp_path):
        """Only claim packages carry the data needed for the delivery package."""
        filepath = tmp_path / "direct.json"
        filepath.write_text(json.dumps({"recipients": ["user@example.com"], "message": "Goodbye"}))
        assert load_message_from_file(str(filepath)) is None

    def test_load_message_from_file_not_found(self):
        assert load_message_from_file("/nonexistent/path/nope.json") is None

    def test_load_message_from_file_invalid_json(self, tmp_path):
        filepath = tmp_path / "bad.json"
        filepath.write_text("{ this is not json }")
        assert load_message_from_file(str(filepath)) is None
