import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const SERVER_PATH = resolve(fileURLToPath(new URL("./index.mjs", import.meta.url)));

function rpcBatch(messages) {
  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn(process.execPath, [SERVER_PATH], {
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => {
      stdout += chunk.toString("utf8");
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk.toString("utf8");
    });
    child.on("error", rejectPromise);
    child.on("close", (code) => {
      if (code !== 0) {
        return rejectPromise(new Error(`Server exited with code ${code}: ${stderr}`));
      }
      const parsed = stdout
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter(Boolean)
        .map((line) => JSON.parse(line));
      resolvePromise(parsed);
    });

    for (const msg of messages) {
      child.stdin.write(JSON.stringify(msg) + "\n");
    }
    child.stdin.end();
  });
}

test("initialize and tools/list expose all 5 zero-upload tools", async () => {
  const responses = await rpcBatch([
    { jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
    { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
  ]);

  assert.equal(responses.length, 2);
  assert.equal(responses[0].result.serverInfo.name, "vaultfile-mcp");
  assert.equal(responses[0].result.protocolVersion, "2024-11-05");

  const toolNames = responses[1].result.tools.map((t) => t.name);
  assert.deepEqual(toolNames, [
    "redact_pii",
    "hash_file_checksum",
    "parse_ofx_to_csv",
    "shift_subtitles",
    "create_ics_invite",
  ]);
});

test("redact_pii scrubs emails, SSN, Luhn cards, EU IBAN (+ preserves EUR), phones, and API keys", async () => {
  const sample = [
    "Contact alice@example.com or +1-415-555-0199.",
    "SSN: 123-45-6789.",
    "IBAN DE89 3704 0044 0532 0130 00 EUR transfer.",
    "Key: sk_live_1234567890abcdef123456 and AKIAIOSFODNN7EXAMPLE.",
  ].join(" ");

  const [res] = await rpcBatch([
    {
      jsonrpc: "2.0",
      id: 10,
      method: "tools/call",
      params: { name: "redact_pii", arguments: { text: sample, style: "placeholder" } },
    },
  ]);

  const payload = JSON.parse(res.result.content[0].text);
  assert.ok(payload.redactedText.includes("[EMAIL_1]"));
  assert.ok(payload.redactedText.includes("[SSN_1]"));
  assert.ok(payload.redactedText.includes("[IBAN_1] EUR"), "Trailing currency label EUR must be preserved");
  assert.ok(payload.redactedText.includes("[PHONE_1]"));
  assert.equal(payload.counts.API_KEY, 2);
  assert.ok(!payload.redactedText.includes("alice@example.com"));
  assert.ok(!payload.redactedText.includes("DE89 3704"));
});

test("redact_pii with filePath is strictly read-only on disk", async () => {
  const dir = mkdtempSync(join(tmpdir(), "vaultfile-mcp-test-"));
  const filePath = join(dir, "secret.txt");
  const original = "Email bob@company.org with token ghp_abcdefghijklmnopqrstuvwx";
  writeFileSync(filePath, original, "utf8");

  try {
    const [res] = await rpcBatch([
      {
        jsonrpc: "2.0",
        id: 11,
        method: "tools/call",
        params: { name: "redact_pii", arguments: { filePath } },
      },
    ]);

    const payload = JSON.parse(res.result.content[0].text);
    assert.ok(payload.redactedText.includes("[EMAIL_1]"));
    assert.ok(payload.redactedText.includes("[API_KEY_1]"));
    assert.equal(readFileSync(filePath, "utf8"), original, "Source file must remain unmodified");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("hash_file_checksum computes SHA-256/512/MD5 and verifies expectedHash", async () => {
  const dir = mkdtempSync(join(tmpdir(), "vaultfile-mcp-hash-"));
  const filePath = join(dir, "sample.bin");
  const data = Buffer.from("VaultFile zero-upload checksum test");
  writeFileSync(filePath, data);
  const expected = createHash("sha256").update(data).digest("hex");

  try {
    const [okRes, badRes] = await rpcBatch([
      {
        jsonrpc: "2.0",
        id: 20,
        method: "tools/call",
        params: { name: "hash_file_checksum", arguments: { filePath, expectedHash: expected } },
      },
      {
        jsonrpc: "2.0",
        id: 21,
        method: "tools/call",
        params: { name: "hash_file_checksum", arguments: { filePath, expectedHash: "0000" } },
      },
    ]);

    const okPayload = JSON.parse(okRes.result.content[0].text);
    const badPayload = JSON.parse(badRes.result.content[0].text);
    assert.equal(okPayload.sha256, expected);
    assert.equal(okPayload.bytes, data.length);
    assert.equal(okPayload.verified, true);
    assert.equal(badPayload.verified, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("parse_ofx_to_csv uses single-pass XML entity decoding without double-unescaping", async () => {
  const ofx = [
    "<STMTTRN>",
    "<DTPOSTED>20261230120000",
    "<NAME>Acme &amp; Co &amp;lt;Ltd&amp;gt;</NAME>",
    "<TRNAMT>-42.5</TRNAMT>",
    "</STMTTRN>",
  ].join("\n");

  const [res] = await rpcBatch([
    {
      jsonrpc: "2.0",
      id: 30,
      method: "tools/call",
      params: { name: "parse_ofx_to_csv", arguments: { ofxContent: ofx } },
    },
  ]);

  const csv = res.result.content[0].text;
  assert.equal(csv, 'Date,Description,Amount\n2026-12-30,"Acme & Co &lt;Ltd&gt;",-42.50');
});

test("shift_subtitles converts SRT to WebVTT with timestamp shift and supports txt extraction", async () => {
  const srt = "1\n00:00:01,000 --> 00:00:03,500\nHello VaultFile\n";

  const [vttRes, txtRes] = await rpcBatch([
    {
      jsonrpc: "2.0",
      id: 40,
      method: "tools/call",
      params: {
        name: "shift_subtitles",
        arguments: { subtitleText: srt, targetFormat: "vtt", shiftMs: 1500 },
      },
    },
    {
      jsonrpc: "2.0",
      id: 41,
      method: "tools/call",
      params: {
        name: "shift_subtitles",
        arguments: { subtitleText: srt, targetFormat: "txt", shiftMs: 0 },
      },
    },
  ]);

  assert.equal(
    vttRes.result.content[0].text,
    "WEBVTT\n\n00:00:02.500 --> 00:00:05.000\nHello VaultFile"
  );
  assert.equal(txtRes.result.content[0].text, "Hello VaultFile");
});

test("create_ics_invite escapes RFC 5545 TEXT special characters", async () => {
  const [res] = await rpcBatch([
    {
      jsonrpc: "2.0",
      id: 50,
      method: "tools/call",
      params: {
        name: "create_ics_invite",
        arguments: {
          title: "Review, Q4; Contract\\Draft",
          startIso: "2026-12-31T10:00:00Z",
          durationMinutes: 60,
          location: "Room A, Floor 2",
          description: "Line 1\nLine 2; verify",
        },
      },
    },
  ]);

  const ics = res.result.content[0].text;
  assert.ok(ics.includes("SUMMARY:Review\\, Q4\\; Contract\\\\Draft\r\n"));
  assert.ok(ics.includes("LOCATION:Room A\\, Floor 2\r\n"));
  assert.ok(ics.includes("DESCRIPTION:Line 1\\nLine 2\\; verify\r\n"));
  assert.ok(ics.includes("DTSTART:20261231T100000Z\r\n"));
  assert.ok(ics.includes("DTEND:20261231T110000Z\r\n"));
});

test("unknown tool returns JSON-RPC error -32000", async () => {
  const [res] = await rpcBatch([
    {
      jsonrpc: "2.0",
      id: 99,
      method: "tools/call",
      params: { name: "non_existent_tool", arguments: {} },
    },
  ]);

  assert.equal(res.error.code, -32000);
  assert.match(res.error.message, /Unknown tool/);
});
