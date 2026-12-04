"""
Tests for the delivery package and proof generation (circuit v3).
"""

import json
import sys
from pathlib import Path

import pytest

from farewell_claimer import (
    KNOWN_DKIM_PUBKEY_HASHES,
    ZERO_HASH_HEX,
    DELIVERY_PACKAGE_LENGTH,
    build_delivery_package,
    build_delivery_proof,
    compute_dkim_pubkey_hash,
    extract_dkim_domain_and_selector,
    find_delivery_package,
    generate_proof_data,
    get_to_address,
    keccak256_hex,
    parse_delivery_package,
    prove_flow,
    save_proof,
    scheme_codes,
    validate_delivery_proof,
)

from tests.vectors import (
    OWNER, MESSAGE_INDEX, SK_SHARE_HEX, CIPHERTEXT_HEX, CT_HASH,
    PACKAGE_LINE_SHAKE, COMMITMENT_SHAKE, DOC_PACKAGE_LINE,
)

SENDER = OWNER
SENDER_SIGNAL = "0x" + OWNER[2:].zfill(64)


class TestDeliveryPackage:
    """The package line must match farewell-core's reference implementation."""

    def test_matches_reference_vector(self):
        line = build_delivery_package(
            OWNER, MESSAGE_INDEX, int(SK_SHARE_HEX, 16), CIPHERTEXT_HEX, "AES-128-GCM;SHAKE128"
        )
        assert line == PACKAGE_LINE_SHAKE
        assert len(line) == DELIVERY_PACKAGE_LENGTH == 174

    def test_checksummed_owner_is_lowercased(self):
        line = build_delivery_package(
            "0x70997970C51812dc3A010C7d01b50e0d17dc79C8", MESSAGE_INDEX,
            int(SK_SHARE_HEX, 16), CIPHERTEXT_HEX, "AES-128-GCM;SHAKE128",
        )
        assert line == PACKAGE_LINE_SHAKE

    def test_ct_hash_is_keccak_of_payload_bytes(self):
        assert keccak256_hex(bytes.fromhex(CIPHERTEXT_HEX[2:])) == CT_HASH

    def test_scheme_codes(self):
        assert scheme_codes("") == (1, 0)
        assert scheme_codes("AES-128-GCM") == (1, 0)
        assert scheme_codes("AES-128-GCM;SHAKE128") == (1, 1)
        with pytest.raises(ValueError):
            scheme_codes("AES-256-GCM")

    def test_random_s_prime_scheme_suffix(self):
        line = build_delivery_package(OWNER, 0, 1, CIPHERTEXT_HEX, "AES-128-GCM")
        assert line.endswith(":01:00")
        assert ":00000000:00000000000000000000000000000001:" in line

    def test_fields_out_of_range_rejected(self):
        with pytest.raises(ValueError):
            build_delivery_package(OWNER, 1 << 32, 1, CIPHERTEXT_HEX)
        with pytest.raises(ValueError):
            build_delivery_package(OWNER, 0, 1 << 128, CIPHERTEXT_HEX)
        with pytest.raises(ValueError):
            build_delivery_package("0x1234", 0, 1, CIPHERTEXT_HEX)

    def test_parse_round_trip(self):
        fields = parse_delivery_package(PACKAGE_LINE_SHAKE)
        assert fields == {
            "owner": OWNER,
            "message_index": MESSAGE_INDEX,
            "sk_share": int(SK_SHARE_HEX, 16),
            "ct_hash": CT_HASH,
            "enc": 1,
            "kdf": 1,
        }

    def test_parse_doc_example(self):
        assert parse_delivery_package(DOC_PACKAGE_LINE)["message_index"] == 3

    def test_parse_rejects_malformed(self):
        with pytest.raises(ValueError):
            parse_delivery_package(PACKAGE_LINE_SHAKE.upper())
        with pytest.raises(ValueError):
            parse_delivery_package(PACKAGE_LINE_SHAKE[:-1])
        with pytest.raises(ValueError):
            parse_delivery_package("Farewell-Hash: 0x" + "ab" * 32)


class TestEmlHelpers:
    def test_find_package_in_plain_body(self, sample_eml_content):
        assert find_delivery_package(sample_eml_content) == PACKAGE_LINE_SHAKE

    def test_find_package_across_qp_soft_breaks(self, gmail_dkim_eml_content):
        assert find_delivery_package(gmail_dkim_eml_content) == PACKAGE_LINE_SHAKE

    def test_find_package_in_multipart(self):
        eml = (
            "From: a@b.com\r\nTo: c@d.com\r\nMIME-Version: 1.0\r\n"
            "Content-Type: multipart/alternative; boundary=\"sep\"\r\n\r\n"
            "--sep\r\nContent-Type: text/html\r\n\r\n<p>no line</p>\r\n"
            "--sep\r\nContent-Type: text/plain\r\n\r\nHi\r\n"
            f"{PACKAGE_LINE_SHAKE}\r\n--sep--\r\n"
        )
        assert find_delivery_package(eml) == PACKAGE_LINE_SHAKE

    def test_missing_package_returns_none(self):
        eml = "From: a@b.com\r\nTo: c@d.com\r\nContent-Type: text/plain\r\n\r\nNothing here.\r\n"
        assert find_delivery_package(eml) is None

    def test_get_to_address(self, sample_eml_content):
        assert get_to_address(sample_eml_content) == "recipient@test.com"
        assert get_to_address("To: Alice <ALICE@x.org>\r\n\r\nb") == "alice@x.org"
        assert get_to_address("To: a@x.org, b@x.org\r\n\r\nb") is None
        assert get_to_address("From: a@x.org\r\n\r\nb") is None


class TestGenerateProofData:
    """Standalone (no FAREWELL_PROVER_CMD) proof structure."""

    @pytest.fixture(autouse=True)
    def _no_prover(self, monkeypatch):
        monkeypatch.delenv("FAREWELL_PROVER_CMD", raising=False)

    def test_structure(self, sample_eml_content):
        proof = generate_proof_data(sample_eml_content, "recipient@test.com", SENDER, COMMITMENT_SHAKE)
        assert proof["pA"] == ["0x0", "0x0"]
        assert proof["pB"] == [["0x0", "0x0"], ["0x0", "0x0"]]
        assert proof["pC"] == ["0x0", "0x0"]

    def test_public_signals_layout(self, sample_eml_content):
        """[recipientHash, dkimKeyHash, deliveryCommitment, senderAddress]."""
        signals = generate_proof_data(sample_eml_content, "recipient@test.com", SENDER, COMMITMENT_SHAKE)["publicSignals"]
        assert len(signals) == 4
        assert signals[0] == ZERO_HASH_HEX  # computed in-circuit by the real prover
        assert signals[1] == ZERO_HASH_HEX  # no DKIM header in this fixture
        assert signals[2] == COMMITMENT_SHAKE
        assert signals[3] == SENDER_SIGNAL

    def test_missing_commitment_is_zero_placeholder(self, sample_eml_content):
        signals = generate_proof_data(sample_eml_content, "recipient@test.com", SENDER, None)["publicSignals"]
        assert signals[2] == ZERO_HASH_HEX

    def test_dkim_wired_into_signal_1(self, gmail_dkim_eml_content):
        proof = generate_proof_data(gmail_dkim_eml_content, "recipient@test.com", SENDER, COMMITMENT_SHAKE)
        assert proof["publicSignals"][1] == KNOWN_DKIM_PUBKEY_HASHES[("gmail.com", "20230601")]


class TestSaveProof:
    def test_save_proof_round_trip(self, temp_output_dir):
        proof = {
            "pA": ["0x1", "0x2"],
            "pB": [["0x3", "0x4"], ["0x5", "0x6"]],
            "pC": ["0x7", "0x8"],
            "publicSignals": ["0xa", "0xb", "0xc", "0xd"],
        }
        filepath = save_proof(proof, "test_proof.json", temp_output_dir)
        assert filepath.endswith("test_proof.json")
        content = Path(filepath).read_text()
        assert "\n" in content  # indented
        assert json.loads(content) == proof

    def test_save_proof_creates_directory(self, tmp_path):
        filepath = save_proof({"test": "data"}, "test.json", str(tmp_path / "new_dir"))
        assert Path(filepath).exists()


class TestBuildDeliveryProof:
    def test_structure(self, sample_eml_content):
        proof = generate_proof_data(sample_eml_content, "a@b.com", SENDER, COMMITMENT_SHAKE)
        dp = build_delivery_proof(SENDER, 3, [{"recipientIndex": 0, "proof": proof, "email": "a@b.com"}])
        assert dp["type"] == "farewell-delivery-proof"
        assert dp["version"] == 1
        assert dp["owner"] == SENDER
        assert dp["messageIndex"] == 3
        assert len(dp["recipients"]) == 1
        assert "metadata" in dp
        assert validate_delivery_proof(dp) == (True, "")


class TestValidateDeliveryProof:
    def _make_valid_proof(self):
        return {
            "version": 1,
            "type": "farewell-delivery-proof",
            "owner": "0xabc",
            "messageIndex": 0,
            "recipients": [
                {
                    "recipientIndex": 0,
                    "proof": {
                        "pA": ["0x0", "0x0"],
                        "pB": [["0x0", "0x0"], ["0x0", "0x0"]],
                        "pC": ["0x0", "0x0"],
                        "publicSignals": ["0xa", "0xb", "0xc", "0xd"],
                    },
                    "email": "test@example.com",
                }
            ],
        }

    def test_valid_proof_passes(self):
        assert validate_delivery_proof(self._make_valid_proof()) == (True, "")

    @pytest.mark.parametrize("mutate,needle", [
        (lambda p: p.update(type="something-else"), "type"),
        (lambda p: p.pop("type"), "type"),
        (lambda p: p.pop("owner"), "owner"),
        (lambda p: p.pop("messageIndex"), "messageIndex"),
        (lambda p: p.update(recipients=[]), "recipients"),
        (lambda p: p["recipients"][0].pop("recipientIndex"), "recipientIndex"),
        (lambda p: p["recipients"][0].pop("proof"), "proof"),
        (lambda p: p["recipients"][0]["proof"].pop("publicSignals"), "publicSignals"),
        (lambda p: p["recipients"][0]["proof"].update(publicSignals=["0xa", "0xb", "0xc"]), "publicSignals"),
        (lambda p: p["recipients"][0]["proof"].update(pA=["0x0"]), "pA"),
        (lambda p: p["recipients"][0]["proof"].update(pB=[["0x0"], ["0x0", "0x0"]]), "pB"),
        (lambda p: p["recipients"][0]["proof"].update(pC=["0x0"]), "pC"),
    ])
    def test_invalid_proofs_fail(self, mutate, needle):
        p = self._make_valid_proof()
        mutate(p)
        ok, err = validate_delivery_proof(p)
        assert ok is False
        assert needle in err

    def test_not_a_dict_fails(self):
        ok, _ = validate_delivery_proof("not a dict")
        assert ok is False


class TestDkimExtraction:
    """The DKIM-Signature header drives the standalone publicSignals[1]."""

    def test_extracts_domain_and_selector_from_folded_header(self, gmail_dkim_eml_content):
        assert extract_dkim_domain_and_selector(gmail_dkim_eml_content) == ("gmail.com", "20230601")

    def test_missing_dkim_returns_none(self, sample_eml_content):
        assert extract_dkim_domain_and_selector(sample_eml_content) == (None, None)

    def test_pubkey_hash_lookup(self):
        assert compute_dkim_pubkey_hash("gmail.com", "20230601") == KNOWN_DKIM_PUBKEY_HASHES[("gmail.com", "20230601")]
        assert compute_dkim_pubkey_hash("example.org", "s1") == ZERO_HASH_HEX
        assert compute_dkim_pubkey_hash(None, None) == ZERO_HASH_HEX

    def test_unusual_whitespace_in_dkim_header(self):
        eml = (
            "From: x@y.com\r\nTo: z@w.com\r\n"
            "DKIM-Signature: v=1;\ta=rsa-sha256;\t c=relaxed/relaxed;\r\n"
            "\t  d=outlook.com  ;\r\n"
            " \t s=selector1  ;  t=1700000000;\r\n"
            "\tbh=abc123=;\r\n\tb=deadbeef==\r\n"
            "Content-Type: text/plain\r\n\r\nbody\r\n"
        )
        assert extract_dkim_domain_and_selector(eml) == ("outlook.com", "selector1")

    def test_missing_d_or_s_field(self):
        no_d = "From: x@y.com\r\nDKIM-Signature: v=1; a=rsa-sha256; s=sel1;\r\n\tb=x==\r\n\r\nbody\r\n"
        no_s = "From: x@y.com\r\nDKIM-Signature: v=1; a=rsa-sha256; d=example.com;\r\n\tb=x==\r\n\r\nbody\r\n"
        assert extract_dkim_domain_and_selector(no_d) == (None, "sel1")
        assert extract_dkim_domain_and_selector(no_s) == ("example.com", None)


FAKE_PROOF = {
    "pA": ["0x11", "0x22"],
    "pB": [["0x33", "0x44"], ["0x55", "0x66"]],
    "pC": ["0x77", "0x88"],
    "publicSignals": ["0x01", "0x02", COMMITMENT_SHAKE, SENDER_SIGNAL],
}


def _fake_prover(tmp_path, output=FAKE_PROOF):
    """A prover that records its stdin header and prints a fixed proof."""
    script = tmp_path / "fake_prover.py"
    header = tmp_path / "header.json"
    script.write_text(
        "import json, sys\n"
        "data = sys.stdin.read()\n"
        f"open({str(header)!r}, 'w').write(data.split(chr(10), 1)[0])\n"
        f"print(json.dumps({output!r}))\n"
    )
    return f"{sys.executable} {script}", header


class TestExternalProverHook:
    """FAREWELL_PROVER_CMD shells out to a Groth16 prover."""

    def test_prover_output_used_verbatim(self, sample_eml_content, monkeypatch, tmp_path):
        cmd, header = _fake_prover(tmp_path)
        monkeypatch.setenv("FAREWELL_PROVER_CMD", cmd)
        proof = generate_proof_data(sample_eml_content, "Recipient@Test.com", SENDER, COMMITMENT_SHAKE, PACKAGE_LINE_SHAKE)
        assert proof == FAKE_PROOF
        sent = json.loads(header.read_text())
        assert sent == {
            "recipient": "recipient@test.com",
            "senderAddress": SENDER,
            "deliveryCommitment": COMMITMENT_SHAKE,
            "deliveryPackage": PACKAGE_LINE_SHAKE,
        }

    def test_prover_without_public_signals_rejected(self, sample_eml_content, monkeypatch, tmp_path):
        output = {k: v for k, v in FAKE_PROOF.items() if k != "publicSignals"}
        cmd, _ = _fake_prover(tmp_path, output)
        monkeypatch.setenv("FAREWELL_PROVER_CMD", cmd)
        with pytest.raises(RuntimeError, match="publicSignals"):
            generate_proof_data(sample_eml_content, "a@b.com", SENDER, COMMITMENT_SHAKE)

    def test_command_failure_raises(self, sample_eml_content, monkeypatch):
        monkeypatch.setenv("FAREWELL_PROVER_CMD", "exit 1")
        with pytest.raises(RuntimeError, match="external prover exited"):
            generate_proof_data(sample_eml_content, "a@b.com", SENDER, COMMITMENT_SHAKE)

    def test_non_json_output_raises(self, sample_eml_content, monkeypatch):
        monkeypatch.setenv("FAREWELL_PROVER_CMD", "echo not-json")
        with pytest.raises(RuntimeError, match="not JSON"):
            generate_proof_data(sample_eml_content, "a@b.com", SENDER, COMMITMENT_SHAKE)


class TestProveFlow:
    """--prove: match .eml files to recipients and build delivery-proof.json."""

    def _claim(self, tmp_path, recipients):
        data = {
            "type": "farewell-claim-package",
            "version": 3,
            "owner": OWNER,
            "messageIndex": MESSAGE_INDEX,
            "recipients": recipients,
            "skShare": SK_SHARE_HEX,
            "encryptedPayload": CIPHERTEXT_HEX,
            "deliveryPackage": PACKAGE_LINE_SHAKE,
            "deliveryCommitment": COMMITMENT_SHAKE,
            "cryptoScheme": "AES-128-GCM;SHAKE128",
        }
        path = tmp_path / "claim.json"
        path.write_text(json.dumps(data))
        return str(path)

    def _eml(self, tmp_path, name, content):
        path = tmp_path / name
        path.write_text(content)
        return str(path)

    def test_builds_delivery_proof_with_recipient_index(self, tmp_path, monkeypatch, gmail_dkim_eml_content):
        cmd, _ = _fake_prover(tmp_path)
        monkeypatch.setenv("FAREWELL_PROVER_CMD", cmd)
        claim = self._claim(tmp_path, ["other@test.com", "recipient@test.com"])
        eml = self._eml(tmp_path, "signed.eml", gmail_dkim_eml_content)

        out = prove_flow(claim, [eml], str(tmp_path / "out"))

        dp = json.loads(Path(out).read_text())
        assert validate_delivery_proof(dp) == (True, "")
        assert dp["owner"] == OWNER
        assert dp["messageIndex"] == MESSAGE_INDEX
        assert dp["recipients"] == [{"recipientIndex": 1, "email": "recipient@test.com", "proof": FAKE_PROOF}]

    def test_unsigned_eml_rejected(self, tmp_path, sample_eml_content):
        claim = self._claim(tmp_path, ["recipient@test.com"])
        eml = self._eml(tmp_path, "unsigned.eml", sample_eml_content)
        assert prove_flow(claim, [eml], str(tmp_path / "out")) is None

    def test_unknown_recipient_rejected(self, tmp_path, gmail_dkim_eml_content):
        claim = self._claim(tmp_path, ["someone@else.com"])
        eml = self._eml(tmp_path, "signed.eml", gmail_dkim_eml_content)
        assert prove_flow(claim, [eml], str(tmp_path / "out")) is None

    def test_wrong_package_rejected(self, tmp_path, gmail_dkim_eml_content):
        claim = self._claim(tmp_path, ["recipient@test.com"])
        other = gmail_dkim_eml_content.replace(":01:01", ":01:00")
        eml = self._eml(tmp_path, "signed.eml", other)
        assert prove_flow(claim, [eml], str(tmp_path / "out")) is None
