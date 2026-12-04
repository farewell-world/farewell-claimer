"""
Shared test vectors for the delivery package.

Generated with the reference implementation in farewell-core
(test/helpers/deliveryPackage.ts: ethers.keccak256 + poseidon-lite poseidon6).
"""

OWNER = "0x70997970c51812dc3a010c7d01b50e0d17dc79c8"
MESSAGE_INDEX = 3
SK_SHARE_HEX = "0x0123456789abcdef0011223344556677"
CIPHERTEXT_HEX = "0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
CT_HASH = "0x8ae1aa597fa146ebd3aa2ceddf360668dea5e526567e92b0321816a4e895bd2d"

# cryptoScheme "AES-128-GCM;SHAKE128" -> enc 01, kdf 01
PACKAGE_LINE_SHAKE = (
    "Farewell-Package: v1:70997970c51812dc3a010c7d01b50e0d17dc79c8:00000003:"
    "0123456789abcdef0011223344556677:"
    "8ae1aa597fa146ebd3aa2ceddf360668dea5e526567e92b0321816a4e895bd2d:01:01"
)
COMMITMENT_SHAKE = "0x1f93ca7f3795bd518060da4191dafa9a1fdacc64857c41751ab1da3c4125fae4"

# Example from farewell-core docs/proof-structure.md (checked against the circuit)
DOC_PACKAGE_LINE = (
    "Farewell-Package: v1:70997970c51812dc3a010c7d01b50e0d17dc79c8:00000003:"
    "0123456789abcdef0011223344556677:"
    "d4fd4e189132273036449fc9e11198c739161b4c0116a9a2dccdfa1c492006f1:01:01"
)
DOC_COMMITMENT = 18352845072214692923367189201388938440120396020658475521867075969706756090292
