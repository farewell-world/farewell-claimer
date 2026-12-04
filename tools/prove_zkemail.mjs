#!/usr/bin/env node
/**
 * prove_zkemail.mjs: Groth16 prover for Farewell delivery proofs (circuit v3,
 * farewell-core circuits/farewell_delivery.circom).
 *
 * Computes the witness with the wasm calculator (light) and proves with
 * rapidsnark (lean C++ prover, a few GB vs snarkjs's ~20 GB). Set
 * RAPIDSNARK_PATH to the `prover` binary (default: "rapidsnark" on PATH).
 * FAREWELL_USE_SNARKJS=1 falls back to snarkjs's pure-JS prover.
 *
 * Called by farewell_claimer.py via FAREWELL_PROVER_CMD. Reads:
 *   - First line of stdin: JSON {"recipient", "senderAddress",
 *     "deliveryCommitment", "deliveryPackage"} (the last two optional)
 *   - Remaining stdin: the raw DKIM-signed .eml
 *
 * Outputs JSON to stdout: {pA, pB, pC, publicSignals}, with publicSignals
 * [recipientHash, dkimKeyHash, deliveryCommitment, senderAddress].
 *
 * Requires circuit artifacts built from the v3 circuit:
 *   artifacts/farewell_delivery.wasm
 *   artifacts/farewell_delivery_final.zkey
 * (override with FAREWELL_CIRCUIT_WASM / FAREWELL_CIRCUIT_ZKEY).
 */

import { readFileSync, mkdtempSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { tmpdir } from "node:os";
import { execFileSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";
import { poseidon6 } from "poseidon-lite";

const __dirname = dirname(fileURLToPath(import.meta.url));
const WASM_PATH = process.env.FAREWELL_CIRCUIT_WASM || join(__dirname, "artifacts", "farewell_delivery.wasm");
const ZKEY_PATH = process.env.FAREWELL_CIRCUIT_ZKEY || join(__dirname, "artifacts", "farewell_delivery_final.zkey");

export const PACKAGE_PREFIX = "Farewell-Package: v1:";
export const PACKAGE_LENGTH = 174;
const PACKAGE_RE = /^Farewell-Package: v1:[0-9a-f]{40}:[0-9a-f]{8}:[0-9a-f]{32}:[0-9a-f]{64}:[0-9a-f]{2}:[0-9a-f]{2}$/;

/** EmailVerifier input parameters matching the v3 circuit instantiation. */
export const EV_PARAMS = {
  maxHeadersLength: 1024,
  maxBodyLength: 1024,
  ignoreBodyHashCheck: false,
  // Hash everything before the package line outside the circuit.
  shaPrecomputeSelector: "Farewell-Package: ",
  // Providers quoted-printable-encode and soft-wrap the body; the circuit
  // (removeSoftLineBreaks = 1) extracts the package from the decoded body.
  removeSoftLineBreaks: true,
};

/** deliveryCommitment = Poseidon6(PackBytes(line)), 31-byte little-endian chunks. */
export function packageCommitment(line) {
  const bytes = Buffer.from(line, "latin1");
  if (bytes.length !== PACKAGE_LENGTH) throw new Error(`bad package length ${bytes.length}`);
  const chunks = [];
  for (let i = 0; i < Math.ceil(PACKAGE_LENGTH / 31); i++) {
    let acc = 0n;
    for (let j = 0; j < 31; j++) {
      const k = i * 31 + j;
      if (k < bytes.length) acc += BigInt(bytes[k]) << BigInt(8 * j);
    }
    chunks.push(acc);
  }
  return poseidon6(chunks);
}

const toHex32 = (v) => "0x" + BigInt(v).toString(16).padStart(64, "0");

/**
 * Complete the EmailVerifier inputs with the Farewell-specific private inputs
 * and check them against the expected values before any proving work.
 *
 * @param ev   output of generateEmailVerifierInputs(FromDKIMResult) with EV_PARAMS
 * @param meta {recipient, senderAddress, deliveryCommitment?, deliveryPackage?}
 * @returns {input, commitment, packageLine}
 */
export function buildCircuitInput(ev, meta) {
  const recipient = String(meta.recipient || "").toLowerCase().trim();
  if (!recipient) throw new Error("missing recipient");
  if (!meta.senderAddress) throw new Error("missing senderAddress");

  // Recipient: the full value of the signed To: header. Under relaxed header
  // canonicalization the line is "to:<value>\r\n"; the circuit requires the
  // value to be preceded by "to:" (after CRLF or at offset 0) and followed by
  // CRLF, so the To: header must carry exactly the bare recipient address.
  const header = Buffer.from(ev.emailHeader.map(Number)).toString("latin1");
  let recipientStart;
  if (header.startsWith(`to:${recipient}\r\n`)) {
    recipientStart = 3;
  } else {
    const idx = header.indexOf(`\r\nto:${recipient}\r\n`);
    if (idx === -1) {
      throw new Error(
        `the signed To: header is not exactly "${recipient}". ` +
          "Send with the bare recipient address as the only To: value.",
      );
    }
    recipientStart = idx + 5;
  }

  // Package line: located in the decoded (soft-line-break-free) body tail.
  if (!ev.decodedEmailBodyIn) throw new Error("decodedEmailBodyIn missing (removeSoftLineBreaks unsupported?)");
  const decoded = Buffer.from(ev.decodedEmailBodyIn.map(Number)).toString("latin1");
  const packageStart = decoded.indexOf(PACKAGE_PREFIX);
  if (packageStart === -1) throw new Error(`'${PACKAGE_PREFIX}' not found in the signed body`);
  const packageLine = decoded.slice(packageStart, packageStart + PACKAGE_LENGTH);
  if (!PACKAGE_RE.test(packageLine)) throw new Error("malformed package line in the signed body");
  if (meta.deliveryPackage && meta.deliveryPackage !== packageLine) {
    throw new Error("the signed body carries a different package line than the claim package");
  }
  const sender = BigInt(meta.senderAddress);
  if (BigInt("0x" + packageLine.slice(PACKAGE_PREFIX.length, PACKAGE_PREFIX.length + 40)) !== sender) {
    throw new Error("package line sender differs from senderAddress");
  }

  const commitment = packageCommitment(packageLine);
  if (meta.deliveryCommitment != null && meta.deliveryCommitment !== "" && BigInt(meta.deliveryCommitment) !== commitment) {
    throw new Error(
      `package line hashes to ${toHex32(commitment)}, not the expected deliveryCommitment ${toHex32(meta.deliveryCommitment)}`,
    );
  }

  return {
    input: {
      ...ev,
      recipientEmailStart: String(recipientStart),
      recipientEmailLength: String(Buffer.byteLength(recipient, "latin1")),
      packageStart: String(packageStart),
      senderAddress: sender.toString(),
    },
    commitment,
    packageLine,
  };
}

/** Format a snarkjs/rapidsnark proof for FarewellExtension.proveDelivery. */
export function formatProof(proof, publicSignals) {
  return {
    pA: [proof.pi_a[0], proof.pi_a[1]],
    pB: [
      [proof.pi_b[0][1], proof.pi_b[0][0]],
      [proof.pi_b[1][1], proof.pi_b[1][0]],
    ],
    pC: [proof.pi_c[0], proof.pi_c[1]],
    publicSignals: publicSignals.map(toHex32),
  };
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

async function prove(input) {
  const snarkjs = await import("snarkjs");
  // Witness with the wasm calculator (hundreds of MB), then rapidsnark.
  const RAPIDSNARK = process.env.RAPIDSNARK_PATH || "rapidsnark";
  const work = mkdtempSync(join(tmpdir(), "farewell-prove-"));
  try {
    const wtns = join(work, "witness.wtns");
    await snarkjs.wtns.calculate(input, WASM_PATH, wtns);
    const proofPath = join(work, "proof.json");
    const publicPath = join(work, "public.json");
    try {
      execFileSync(RAPIDSNARK, [ZKEY_PATH, wtns, proofPath, publicPath], { stdio: "pipe" });
      return {
        proof: JSON.parse(readFileSync(proofPath, "utf-8")),
        publicSignals: JSON.parse(readFileSync(publicPath, "utf-8")),
      };
    } catch (e) {
      if (process.env.FAREWELL_USE_SNARKJS !== "1") {
        throw new Error(
          `rapidsnark proving failed; is rapidsnark installed (or RAPIDSNARK_PATH set)? ` +
            `Set FAREWELL_USE_SNARKJS=1 to use the heavy JS prover instead. ${e.message}`,
        );
      }
      return snarkjs.groth16.prove(ZKEY_PATH, wtns);
    }
  } finally {
    try { rmSync(work, { recursive: true, force: true }); } catch { /* ignore */ }
  }
}

async function main() {
  const raw = await readStdin();
  const newlineIdx = raw.indexOf("\n");
  if (newlineIdx === -1) fatal("expected JSON header line + .eml on stdin");

  let meta;
  try {
    meta = JSON.parse(raw.slice(0, newlineIdx));
  } catch {
    fatal("first line is not valid JSON");
  }
  if (!meta.recipient || !meta.senderAddress) {
    fatal("JSON header must contain 'recipient' and 'senderAddress'");
  }
  const emlContent = raw.slice(newlineIdx + 1);

  let ev;
  try {
    const { generateEmailVerifierInputs } = await import("@zk-email/helpers");
    ev = await generateEmailVerifierInputs(Buffer.from(emlContent, "utf-8"), EV_PARAMS);
  } catch (e) {
    fatal(`email verification failed: ${e.message}`);
  }

  let built;
  try {
    built = buildCircuitInput(ev, meta);
  } catch (e) {
    fatal(e.message);
  }
  if (meta.deliveryCommitment == null || meta.deliveryCommitment === "") {
    process.stderr.write(
      `prove_zkemail: no deliveryCommitment given; the package line hashes to ${toHex32(built.commitment)}. ` +
        "It must equal the message's on-chain deliveryCommitment.\n",
    );
  }

  let result;
  try {
    result = await prove(built.input);
  } catch (e) {
    fatal(e.message);
  }
  const output = formatProof(result.proof, result.publicSignals);
  if (BigInt(output.publicSignals[2]) !== built.commitment) {
    fatal("circuit deliveryCommitment differs from the package line commitment");
  }
  process.stdout.write(JSON.stringify(output) + "\n");
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((e) => fatal(e.message));
}
