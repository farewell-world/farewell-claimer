#!/usr/bin/env node
/**
 * prove_zkemail.mjs — Groth16 prover for Farewell delivery proofs.
 *
 * Computes the witness with the wasm calculator (light) and proves with
 * rapidsnark (lean C++ prover, ~a few GB vs snarkjs's ~20 GB). Set
 * RAPIDSNARK_PATH to the `prover` binary (default: "rapidsnark" on PATH).
 * FAREWELL_USE_SNARKJS=1 falls back to snarkjs's pure-JS prover.
 *
 * Called by farewell_claimer.py via FAREWELL_PROVER_CMD. Reads:
 *   - First line of stdin: JSON {"recipient", "senderAddress", "deliveryCommitment"}
 *   - Remaining stdin: raw .eml content
 *
 * The email body must end with the delivery package line
 *   Farewell-Package: v1:<sender>:<index>:<s>:<keccak256(C)>:<enc>:<kdf>
 * (174 bytes, lowercase hex). The circuit (v3) proves that this line is in
 * the DKIM-signed body and outputs deliveryCommitment = Poseidon6(PackBytes(line)).
 * The DKIM-signed To: header must be exactly the recipient address (the
 * circuit binds recipientHash to the To: field value).
 *
 * Outputs JSON to stdout: {pA, pB, pC, publicSignals}
 *
 * Requires circuit artifacts alongside this script:
 *   artifacts/farewell_delivery.wasm
 *   artifacts/farewell_delivery_final.zkey
 */

import { readFileSync, mkdtempSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { tmpdir } from "node:os";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { createInterface } from "node:readline";
import * as snarkjs from "snarkjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const WASM_PATH = join(__dirname, "artifacts", "farewell_delivery.wasm");
const ZKEY_PATH = join(__dirname, "artifacts", "farewell_delivery_final.zkey");

const PACKAGE_SELECTOR = "Farewell-Package: ";
const PACKAGE_LENGTH = 174;
const PACKAGE_RE =
  /Farewell-Package: v1:[0-9a-f]{40}:[0-9a-f]{8}:[0-9a-f]{32}:[0-9a-f]{64}:[0-9a-f]{2}:[0-9a-f]{2}/;

// deliveryCommitment = PoseidonModular(PackBytes(line)): 174 bytes packed
// little-endian into six 31-byte field elements, hashed with Poseidon(6).
async function deliveryCommitmentOf(line) {
  const bytes = Buffer.from(line, "latin1");
  if (bytes.length !== PACKAGE_LENGTH) throw new Error(`package line must be ${PACKAGE_LENGTH} bytes`);
  const chunks = [];
  for (let i = 0; i < Math.ceil(PACKAGE_LENGTH / 31); i++) {
    let acc = 0n;
    for (let j = 0; j < 31; j++) {
      const idx = i * 31 + j;
      if (idx < bytes.length) acc += BigInt(bytes[idx]) << BigInt(8 * j);
    }
    chunks.push(acc);
  }
  // circomlibjs is a dependency of @zk-email/helpers.
  const { buildPoseidon } = await import("circomlibjs");
  const poseidon = await buildPoseidon();
  return poseidon.F.toObject(poseidon(chunks));
}

async function readStdin() {
  return new Promise((resolve) => {
    let data = "";
    process.stdin.setEncoding("utf-8");
    process.stdin.on("data", (chunk) => (data += chunk));
    process.stdin.on("end", () => resolve(data));
  });
}

function fatal(msg) {
  process.stderr.write(`prove_zkemail: ${msg}\n`);
  process.exit(1);
}

async function main() {
  const raw = await readStdin();
  const newlineIdx = raw.indexOf("\n");
  if (newlineIdx === -1) fatal("expected JSON header line + .eml on stdin");

  const headerLine = raw.slice(0, newlineIdx);
  const emlContent = raw.slice(newlineIdx + 1);

  let meta;
  try {
    meta = JSON.parse(headerLine);
  } catch {
    fatal("first line is not valid JSON");
  }

  const { recipient, deliveryCommitment, senderAddress } = meta;
  if (!recipient || !deliveryCommitment || !senderAddress) {
    fatal("JSON header must contain 'recipient', 'deliveryCommitment', and 'senderAddress'");
  }

  // Dynamically import @zk-email/helpers (ESM)
  let generateEmailVerifierInputs, toCircomBigIntBytes;
  try {
    const helpers = await import("@zk-email/helpers");
    generateEmailVerifierInputs = helpers.generateEmailVerifierInputs;
    toCircomBigIntBytes = helpers.toCircomBigIntBytes;
  } catch (e) {
    fatal(`failed to import @zk-email/helpers: ${e.message}`);
  }

  // Generate EmailVerifier inputs from the .eml
  let circuitInputs;
  try {
    circuitInputs = await generateEmailVerifierInputs(
      Buffer.from(emlContent, "utf-8"),
      {
        maxHeadersLength: 1024,
        maxBodyLength: 1024,
        ignoreBodyHashCheck: false,
        // Everything before the package line (prose, the ciphertext C) is
        // absorbed into the precomputed SHA-256 state; only the tail from the
        // 64-byte block containing the line enters the circuit.
        shaPrecomputeSelector: PACKAGE_SELECTOR,
        // Providers quoted-printable-encode the body and soft-wrap at 76 cols,
        // splitting the 174-char package line. The circuit
        // (removeSoftLineBreaks=1) verifies the DKIM body hash over the raw body
        // but strips soft breaks before extraction, so we must supply the
        // decoded body and compute the package offset from it.
        removeSoftLineBreaks: true,
      },
    );
  } catch (e) {
    fatal(`email verification failed: ${e.message}`);
  }

  // Locate the recipient as the full value of the DKIM-signed To: header.
  // The circuit requires the canonical (relaxed) header line to be exactly
  // "to:<recipient>", preceded by CRLF or at header offset 0, and followed by
  // CRLF. A match anywhere else (Subject:, Reply-To:, a multi-address To:)
  // does not verify, so we refuse early instead of proving for minutes.
  const normalizedRecipient = recipient.toLowerCase().trim();
  const headerStr = Buffer.from(
    circuitInputs.emailHeader.map(Number),
  ).toString("latin1");
  const headerLower = headerStr.toLowerCase();

  let recipientStart = -1;
  if (headerLower.startsWith(`to:${normalizedRecipient}\r\n`)) {
    recipientStart = 3;
  } else {
    const at = headerLower.indexOf(`\r\nto:${normalizedRecipient}\r\n`);
    if (at !== -1) recipientStart = at + 5;
  }
  if (recipientStart === -1) {
    fatal(
      `the DKIM-signed To: header is not exactly "${normalizedRecipient}". ` +
        `Send the email with the bare recipient address as the only To: value ` +
        `(no display name, no other To: recipients).`,
    );
  }
  if (headerStr.slice(recipientStart, recipientStart + normalizedRecipient.length) !== normalizedRecipient) {
    fatal(`the To: header spells the recipient with different letter case; the circuit hashes it byte-exactly`);
  }

  // Locate the package line in the DECODED body (soft line breaks removed).
  // The circuit reads PACKAGE_LENGTH contiguous bytes from this offset.
  if (!circuitInputs.decodedEmailBodyIn) {
    fatal("decodedEmailBodyIn missing — @zk-email/helpers must support removeSoftLineBreaks");
  }
  const decodedBody = Buffer.from(
    circuitInputs.decodedEmailBodyIn.map(Number),
  ).toString("latin1");
  const match = decodedBody.match(PACKAGE_RE);
  if (!match) {
    fatal("'Farewell-Package: v1:' line not found in the decoded email body (must be lowercase hex, 174 bytes)");
  }
  const packageStart = match.index;

  // Refuse to spend minutes proving a body whose package does not match the
  // on-chain commitment (wrong s, wrong message, edited line).
  const cm = await deliveryCommitmentOf(match[0]);
  if (cm !== BigInt(deliveryCommitment)) {
    fatal(
      `delivery package in the email hashes to 0x${cm.toString(16).padStart(64, "0")}, ` +
        `expected ${deliveryCommitment}`,
    );
  }

  // Build complete circuit input
  const fullInput = {
    ...circuitInputs,
    recipientEmailStart: recipientStart.toString(),
    recipientEmailLength: normalizedRecipient.length.toString(),
    packageStart: packageStart.toString(),
    senderAddress: BigInt(senderAddress).toString(),
  };

  // Generate the proof with rapidsnark (lean C++ Groth16 prover): compute the
  // witness with the wasm calculator (light — ~hundreds of MB), then prove with
  // rapidsnark, which needs only a few GB vs snarkjs's ~20GB. This keeps proving
  // feasible on modest hardware (a Pi / a normal claimer's laptop).
  // Set RAPIDSNARK_PATH to the rapidsnark `prover` binary (default: "rapidsnark").
  const RAPIDSNARK = process.env.RAPIDSNARK_PATH || "rapidsnark";
  let proof, publicSignals;
  const work = mkdtempSync(join(tmpdir(), "farewell-prove-"));
  try {
    const wtns = join(work, "witness.wtns");
    await snarkjs.wtns.calculate(fullInput, WASM_PATH, wtns);
    const proofPath = join(work, "proof.json");
    const publicPath = join(work, "public.json");
    execFileSync(RAPIDSNARK, [ZKEY_PATH, wtns, proofPath, publicPath], { stdio: "pipe" });
    proof = JSON.parse(readFileSync(proofPath, "utf-8"));
    publicSignals = JSON.parse(readFileSync(publicPath, "utf-8"));
  } catch (e) {
    if (process.env.FAREWELL_USE_SNARKJS === "1") {
      const result = await snarkjs.groth16.fullProve(fullInput, WASM_PATH, ZKEY_PATH);
      proof = result.proof;
      publicSignals = result.publicSignals;
    } else {
      fatal(
        `rapidsnark proving failed — is rapidsnark installed / on PATH (or RAPIDSNARK_PATH set)? ` +
          `Set FAREWELL_USE_SNARKJS=1 to use the heavy JS prover instead. ${e.message}`,
      );
    }
  } finally {
    try { rmSync(work, { recursive: true, force: true }); } catch { /* ignore */ }
  }

  // Format output for Farewell contract (pA/pB/pC as hex strings)
  const output = {
    pA: [proof.pi_a[0], proof.pi_a[1]],
    pB: [
      [proof.pi_b[0][1], proof.pi_b[0][0]],
      [proof.pi_b[1][1], proof.pi_b[1][0]],
    ],
    pC: [proof.pi_c[0], proof.pi_c[1]],
    publicSignals: publicSignals.map((s) => "0x" + BigInt(s).toString(16).padStart(64, "0")),
  };

  process.stdout.write(JSON.stringify(output) + "\n");
}

main().catch((e) => fatal(e.message));
