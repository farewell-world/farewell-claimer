// Tests for prove_zkemail.mjs (circuit v3 inputs).
//
//   cd tools && npm install && npm test
//
// Emails are DKIM-signed (relaxed/relaxed, rsa-sha256) with a throwaway
// 2048-bit key and fed to the EmailVerifier input generator directly (no DNS).
// The witness test runs only when FAREWELL_CIRCUIT_WASM points to a wasm
// built from the v3 circuit (farewell-core circuits/build.sh); witness
// generation fails on any violated constraint.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { existsSync } from "node:fs";
import { poseidon10 } from "poseidon-lite";
import { generateEmailVerifierInputsFromDKIMResult } from "@zk-email/helpers";
import { EV_PARAMS, buildCircuitInput, packageCommitment, formatProof } from "../prove_zkemail.mjs";

const SENDER = "0x70997970c51812dc3a010c7d01b50e0d17dc79c8";
const RECIPIENT = "alice@example.com";
// Vector shared with tests/vectors.py (reference: farewell-core deliveryPackage.ts).
const LINE =
  "Farewell-Package: v1:70997970c51812dc3a010c7d01b50e0d17dc79c8:00000003:" +
  "0123456789abcdef0011223344556677:" +
  "8ae1aa597fa146ebd3aa2ceddf360668dea5e526567e92b0321816a4e895bd2d:01:01";
const COMMITMENT = 0x1f93ca7f3795bd518060da4191dafa9a1fdacc64857c41751ab1da3c4125fae4n;

const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048, publicExponent: 65537 });
const modulus = BigInt("0x" + Buffer.from(publicKey.export({ format: "jwk" }).n, "base64url").toString("hex"));

// Body as farewell_claimer.build_delivery_body lays it out (CRLF on the wire):
// prose, a long ciphertext block (exercises the SHA precompute), package line.
function deliveryBody({ qp = false } = {}) {
  const ct = "ab".repeat(1500);
  const wrapped = ct.match(/.{1,64}/g).join("\r\n");
  const line = qp ? `${LINE.slice(0, 75)}=\r\n${LINE.slice(75, 150)}=\r\n${LINE.slice(150)}` : LINE;
  return `You have received a Farewell message.\r\n\r\nFarewell-Ciphertext:\r\n${wrapped}\r\n\r\n${line}\r\n`;
}

function signedEmail(headers, body) {
  const bh = createHash("sha256").update(body).digest("base64");
  const names = headers.map(([n]) => n.toLowerCase()).join(":");
  const dkimValue = `v=1; a=rsa-sha256; c=relaxed/relaxed; d=sender.test; s=sel; h=${names}; bh=${bh}; b=`;
  const canon =
    headers.map(([n, v]) => `${n.toLowerCase()}:${v.trim()}\r\n`).join("") + `dkim-signature:${dkimValue}`;
  const sig = sign("sha256", Buffer.from(canon), privateKey);
  return {
    publicKey: modulus,
    signature: BigInt("0x" + sig.toString("hex")),
    headers: Buffer.from(canon),
    body: Buffer.from(body),
    bodyHash: bh,
    signingDomain: "sender.test",
    selector: "sel",
    algo: "rsa-sha256",
    format: "relaxed/relaxed",
    modulusLength: 2048,
  };
}

const HEADERS = [["From", "claimer@sender.test"], ["To", RECIPIENT], ["Subject", "Farewell Message Delivery"]];
const ev = (headers = HEADERS, opts) => generateEmailVerifierInputsFromDKIMResult(signedEmail(headers, deliveryBody(opts)), EV_PARAMS);
const META = { recipient: RECIPIENT, senderAddress: SENDER, deliveryCommitment: "0x" + COMMITMENT.toString(16), deliveryPackage: LINE };

// The site's on-chain recipient commitment (packages/site lib/delivery/poseidon-email.ts).
function siteRecipientHash(email, sender) {
  const bytes = Buffer.alloc(256);
  Buffer.from(email.toLowerCase().trim()).copy(bytes);
  const chunks = [];
  for (let i = 0; i < 9; i++) {
    let acc = 0n;
    for (let j = 0; j < 31 && i * 31 + j < 256; j++) acc += BigInt(bytes[i * 31 + j]) << BigInt(8 * j);
    chunks.push(acc);
  }
  return poseidon10([...chunks, BigInt(sender)]);
}

test("packageCommitment matches the farewell-core documented example", () => {
  const doc =
    "Farewell-Package: v1:70997970c51812dc3a010c7d01b50e0d17dc79c8:00000003:0123456789abcdef0011223344556677:" +
    "d4fd4e189132273036449fc9e11198c739161b4c0116a9a2dccdfa1c492006f1:01:01";
  assert.equal(packageCommitment(doc), 18352845072214692923367189201388938440120396020658475521867075969706756090292n);
  assert.equal(packageCommitment(LINE), COMMITMENT);
});

test("builds the v3 inputs from a signed delivery email", () => {
  const { input, commitment, packageLine } = buildCircuitInput(ev(), META);
  assert.equal(packageLine, LINE);
  assert.equal(commitment, COMMITMENT);
  const header = Buffer.from(input.emailHeader.map(Number)).toString("latin1");
  const start = Number(input.recipientEmailStart);
  assert.equal(header.slice(start - 3, start + RECIPIENT.length + 2), `to:${RECIPIENT}\r\n`);
  assert.equal(input.recipientEmailLength, String(RECIPIENT.length));
  const decoded = Buffer.from(input.decodedEmailBodyIn.map(Number)).toString("latin1");
  assert.equal(decoded.slice(Number(input.packageStart), Number(input.packageStart) + 174), LINE);
  assert.equal(input.senderAddress, BigInt(SENDER).toString());
  assert.ok(!("contentHashIn" in input) && !("contentHashMarkerStart" in input));
});

test("handles quoted-printable soft line breaks inside the package line", () => {
  const { input, packageLine } = buildCircuitInput(ev(HEADERS, { qp: true }), META);
  assert.equal(packageLine, LINE);
  assert.ok(Number(input.packageStart) >= 0);
});

test("accepts a To: header that is the first signed header", () => {
  const { input } = buildCircuitInput(ev([["To", RECIPIENT], ["From", "claimer@sender.test"]]), META);
  assert.equal(input.recipientEmailStart, "3");
});

test("rejects a To: header with more than the bare address", () => {
  assert.throws(() => buildCircuitInput(ev([["From", "c@s.test"], ["To", `${RECIPIENT}, x@y.test`]]), META), /To:/);
  assert.throws(() => buildCircuitInput(ev([["From", "c@s.test"], ["To", "x@y.test"], ["Reply-To", RECIPIENT]]), META), /To:/);
});

test("rejects a commitment, package or sender that does not match the email", () => {
  assert.throws(() => buildCircuitInput(ev(), { ...META, deliveryCommitment: "0x1234" }), /deliveryCommitment/);
  assert.throws(() => buildCircuitInput(ev(), { ...META, deliveryPackage: LINE.replace(/01$/, "00") }), /different package/);
  assert.throws(() => buildCircuitInput(ev(), { ...META, senderAddress: "0x" + "11".repeat(20) }), /sender/);
});

test("formatProof swaps the G2 coordinates and pads signals", () => {
  const out = formatProof(
    { pi_a: ["1", "2", "1"], pi_b: [["3", "4"], ["5", "6"], ["1", "0"]], pi_c: ["7", "8", "1"] },
    ["9", "10", "11", "12"],
  );
  assert.deepEqual(out.pB, [["4", "3"], ["6", "5"]]);
  assert.equal(out.publicSignals[3], "0x" + "c".padStart(64, "0"));
});

const WASM = process.env.FAREWELL_CIRCUIT_WASM;
const skip = !(WASM && existsSync(WASM)) && "set FAREWELL_CIRCUIT_WASM to a v3 farewell_delivery.wasm";

test("the v3 circuit accepts the inputs and outputs the expected public signals", { skip, timeout: 900_000 }, async () => {
  const snarkjs = await import("snarkjs");
  for (const qp of [false, true]) {
    const { input } = buildCircuitInput(ev(HEADERS, { qp }), META);
    const wtns = { type: "mem" };
    await snarkjs.wtns.calculate(input, WASM, wtns);
    const w = await snarkjs.wtns.exportJson(wtns);
    // Signal order: outputs (recipientHash, dkimKeyHash, deliveryCommitment), then the public input.
    assert.equal(w[1], siteRecipientHash(RECIPIENT, SENDER));
    assert.ok(w[2] > 0n);
    assert.equal(w[3], COMMITMENT);
    assert.equal(w[4], BigInt(SENDER));
  }
});
