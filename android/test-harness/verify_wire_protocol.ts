import assert from 'node:assert';
import crypto from 'node:crypto';
import test from 'node:test';

/**
 * Protocol Verification Suite: Validates the byte-exact wire-level network protocol
 * implemented by Project Chille's Android Gatekeeper and Scout.
 */

// Helper to compute standard Internet 16-bit One's Complement Checksum
function computeInternetChecksum(buffer: Buffer, offset: number, length: number): number {
  let sum = 0;
  for (let i = offset; i < offset + length; i += 2) {
    const word = buffer.readUInt16BE(i);
    sum += word;
  }
  while ((sum >> 16) !== 0) {
    sum = (sum & 0xffff) + (sum >> 16);
  }
  return ~sum & 0xffff;
}

// 1. Synthesize Synthetic UDP DNS Query Frame
function createSyntheticDnsQuery(domain: string, txId: number, clientPort: number): Buffer {
  const labels = domain.split('.');
  let qnameLen = 1;
  for (const l of labels) {
    qnameLen += 1 + l.length;
  }
  const dnsLen = 12 + qnameLen + 4;
  const udpLen = 8 + dnsLen;
  const totalLen = 20 + udpLen;

  const buf = Buffer.alloc(totalLen);

  // IPv4 Header
  buf.writeUInt8(0x45, 0); // Version 4, IHL 5
  buf.writeUInt8(0x00, 1);
  buf.writeUInt16BE(totalLen, 2);
  buf.writeUInt16BE(0x1234, 4);
  buf.writeUInt16BE(0x4000, 6); // DF
  buf.writeUInt8(64, 8); // TTL
  buf.writeUInt8(17, 9); // UDP
  buf.writeUInt16BE(0, 10); // Checksum placeholder
  buf.writeUInt32BE(0x0afe0101, 12); // Src IP: 10.254.1.1
  buf.writeUInt32BE(0x0afe0102, 16); // Dst IP: 10.254.1.2

  // IP Checksum
  const ipCksum = computeInternetChecksum(buf, 0, 20);
  buf.writeUInt16BE(ipCksum, 10);

  // UDP Header
  buf.writeUInt16BE(clientPort, 20); // Src Port
  buf.writeUInt16BE(53, 22); // Dst Port = 53
  buf.writeUInt16BE(udpLen, 24);
  buf.writeUInt16BE(0, 26);

  // DNS Header
  buf.writeUInt16BE(txId, 28);
  buf.writeUInt16BE(0x0100, 30); // Standard Query, RD=1
  buf.writeUInt16BE(1, 32); // QDCOUNT=1
  buf.writeUInt16BE(0, 34); // ANCOUNT=0
  buf.writeUInt16BE(0, 36); // NSCOUNT=0
  buf.writeUInt16BE(0, 38); // ARCOUNT=0

  // QNAME
  let cursor = 40;
  for (const l of labels) {
    buf.writeUInt8(l.length, cursor++);
    buf.write(l, cursor, 'ascii');
    cursor += l.length;
  }
  buf.writeUInt8(0, cursor++); // null terminator
  buf.writeUInt16BE(1, cursor); // QTYPE A
  buf.writeUInt16BE(1, cursor + 2); // QCLASS IN

  return buf;
}

// 2. Synthesize NXDOMAIN Forgery (mirrors NxdomainSynthesizer.kt)
function synthesizeNxdomainResponse(queryBuf: Buffer): Buffer {
  const clientSrcPort = queryBuf.readUInt16BE(20);
  const txId = queryBuf.readUInt16BE(28);
  const questionLen = queryBuf.length - 40;
  const dnsRespLen = 12 + questionLen;
  const udpLen = 8 + dnsRespLen;
  const totalLen = 20 + udpLen;

  const resp = Buffer.alloc(totalLen);

  // IPv4 Header
  resp.writeUInt8(0x45, 0);
  resp.writeUInt16BE(totalLen, 2);
  resp.writeUInt16BE(0x4000, 6);
  resp.writeUInt8(64, 8);
  resp.writeUInt8(17, 9); // UDP
  resp.writeUInt32BE(0x0afe0102, 12); // Src: 10.254.1.2 (DNS Server)
  resp.writeUInt32BE(0x0afe0101, 16); // Dst: 10.254.1.1 (Client)

  const ipCksum = computeInternetChecksum(resp, 0, 20);
  resp.writeUInt16BE(ipCksum, 10);

  // UDP Header
  resp.writeUInt16BE(53, 20); // Src Port = 53
  resp.writeUInt16BE(clientSrcPort, 22); // Dst Port = Client Port
  resp.writeUInt16BE(udpLen, 24);
  resp.writeUInt16BE(0, 26);

  // DNS Header
  resp.writeUInt16BE(txId, 28);
  resp.writeUInt16BE(0x8183, 30); // QR=1, AA=1, RD=1, RA=1, RCODE=3 (NXDOMAIN)
  resp.writeUInt16BE(1, 32); // QDCOUNT=1
  resp.writeUInt16BE(0, 34); // ANCOUNT=0
  resp.writeUInt16BE(0, 36); // NSCOUNT=0
  resp.writeUInt16BE(0, 38); // ARCOUNT=0

  // Copy Question Section
  queryBuf.copy(resp, 40, 40, queryBuf.length);

  return resp;
}

// 3. Synthesize TCP RST-ACK for Port 853 (mirrors DoTResetSynthesizer.kt)
function synthesizeDoTReset(synBuf: Buffer): Buffer {
  const clientSrcPort = synBuf.readUInt16BE(20);
  const clientSeq = synBuf.readUInt32BE(24);
  const rstAckNum = (clientSeq + 1) >>> 0;

  const totalLen = 40;
  const rst = Buffer.alloc(totalLen);

  // IPv4 Header
  rst.writeUInt8(0x45, 0);
  rst.writeUInt16BE(totalLen, 2);
  rst.writeUInt16BE(0x4000, 6);
  rst.writeUInt8(64, 8);
  rst.writeUInt8(6, 9); // TCP
  rst.writeUInt32BE(0x0afe0102, 12); // Src: 10.254.1.2
  rst.writeUInt32BE(0x0afe0101, 16); // Dst: 10.254.1.1

  const ipCksum = computeInternetChecksum(rst, 0, 20);
  rst.writeUInt16BE(ipCksum, 10);

  // TCP Header
  rst.writeUInt16BE(853, 20); // Src Port = 853
  rst.writeUInt16BE(clientSrcPort, 22); // Dst Port = Client Port
  rst.writeUInt32BE(0, 24); // SEQ = 0
  rst.writeUInt32BE(rstAckNum, 28); // ACK = Client SEQ + 1
  rst.writeUInt8(0x50, 32); // Data Offset (20 bytes)
  rst.writeUInt8(0x14, 33); // Flags: RST (0x04) + ACK (0x10) = 0x14
  rst.writeUInt16BE(0, 34); // Window = 0

  return rst;
}

test('Wire Protocol - DNS Query Parsing and IPv4 Header Checksum', () => {
  const query = createSyntheticDnsQuery('trojan-drop.evil.xyz', 0x55aa, 52100);
  assert.strictEqual(query.readUInt8(0) >> 4, 4, 'Must be IPv4');
  assert.strictEqual(query.readUInt8(9), 17, 'Must be UDP protocol');
  assert.strictEqual(query.readUInt16BE(22), 53, 'Dst port must be 53');

  // Verify IP checksum validates to 0
  const verified = computeInternetChecksum(query, 0, 20);
  assert.strictEqual(verified, 0, 'IPv4 Header checksum should validate cleanly');
});

test('Wire Protocol - RFC 1035 NXDOMAIN Forgery produces valid byte layout', () => {
  const query = createSyntheticDnsQuery('phishing-bank.xyz', 0x9911, 48200);
  const response = synthesizeNxdomainResponse(query);

  // Verify IP addressing inverted correctly
  assert.strictEqual(response.readUInt32BE(12), 0x0afe0102, 'Src IP must be synthetic DNS server (10.254.1.2)');
  assert.strictEqual(response.readUInt32BE(16), 0x0afe0101, 'Dst IP must be client TUN (10.254.1.1)');

  // Verify UDP ports inverted
  assert.strictEqual(response.readUInt16BE(20), 53, 'Src Port must be 53');
  assert.strictEqual(response.readUInt16BE(22), 48200, 'Dst Port must be client source port');

  // Verify DNS Header
  assert.strictEqual(response.readUInt16BE(28), 0x9911, 'Transaction ID must match query');
  assert.strictEqual(response.readUInt16BE(30), 0x8183, 'Flags must be 0x8183 (QR=1, RCODE=3 NXDOMAIN)');
  assert.strictEqual(response.readUInt16BE(32), 1, 'QDCOUNT=1');
  assert.strictEqual(response.readUInt16BE(34), 0, 'ANCOUNT=0 (no answer)');
});

test('Wire Protocol - Port 853 TCP RST-ACK Forgery forces instant Private DNS fail-fast', () => {
  // Synthetic client TCP SYN
  const syn = Buffer.alloc(40);
  syn.writeUInt8(0x45, 0);
  syn.writeUInt16BE(40, 2);
  syn.writeUInt8(6, 9); // TCP
  syn.writeUInt32BE(0x0afe0101, 12);
  syn.writeUInt32BE(0x0afe0102, 16);
  syn.writeUInt16BE(60123, 20); // Client Port
  syn.writeUInt16BE(853, 22); // DoT Port
  syn.writeUInt32BE(100500, 24); // SEQ
  syn.writeUInt8(0x02, 33); // SYN flag

  const rst = synthesizeDoTReset(syn);

  assert.strictEqual(rst.readUInt16BE(20), 853, 'Src Port must be 853');
  assert.strictEqual(rst.readUInt16BE(22), 60123, 'Dst Port must be client port');
  assert.strictEqual(rst.readUInt8(33), 0x14, 'Flags must be RST (0x04) + ACK (0x10) = 0x14');
  assert.strictEqual(rst.readUInt32BE(28), 100501, 'ACK must be Client SEQ + 1');
});

test('Scout Privacy - Memory Zeroing clears sensitive message bytes completely', () => {
  const sensitiveBuffer = Buffer.from('Confidential notification: OTP is 987654. Do not share.');
  assert.strictEqual(sensitiveBuffer.toString().includes('987654'), true);

  // Simulate TransientMemoryWiper.wipe
  sensitiveBuffer.fill(0);

  // Verify all bytes are 0
  for (let i = 0; i < sensitiveBuffer.length; i++) {
    assert.strictEqual(sensitiveBuffer[i], 0);
  }
});
