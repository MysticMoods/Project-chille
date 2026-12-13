package com.project.chille

import com.project.chille.db.ThreatRepository
import com.project.chille.gatekeeper.DnsPacketParser
import com.project.chille.gatekeeper.DnsQuery
import com.project.chille.gatekeeper.DoTResetSynthesizer
import com.project.chille.gatekeeper.NxdomainSynthesizer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer

class WireProtocolTest {

    /**
     * Helper to synthesize a valid IPv4/UDP DNS Query packet for testing.
     */
    private fun createSyntheticDnsQueryPacket(
        domain: String,
        txId: Int = 0x4A12,
        clientPort: Int = 54321
    ): ByteArray {
        val domainLabels = domain.split(".")
        var qnameLen = 1 // Trailing zero
        for (l in domainLabels) {
            qnameLen += 1 + l.length
        }

        val dnsLen = 12 + qnameLen + 4 // Header (12) + QNAME + QTYPE (2) + QCLASS (2)
        val udpLen = 8 + dnsLen
        val totalLen = 20 + udpLen

        val packet = ByteArray(totalLen)
        val bb = ByteBuffer.wrap(packet)

        // 1. IPv4 Header (20 bytes)
        bb.put(0x45.toByte()) // Version 4, IHL 5
        bb.put(0x00.toByte())
        bb.putShort(totalLen.toShort())
        bb.putShort(0x1000.toShort())
        bb.putShort(0x4000.toShort())
        bb.put(64.toByte())
        bb.put(17.toByte()) // UDP
        bb.putShort(0.toShort())
        bb.put(byteArrayOf(10, 254.toByte(), 1, 1)) // Src: 10.254.1.1
        bb.put(byteArrayOf(10, 254.toByte(), 1, 2)) // Dst: 10.254.1.2

        // 2. UDP Header (8 bytes)
        bb.position(20)
        bb.putShort(clientPort.toShort()) // Src Port = 54321
        bb.putShort(53.toShort()) // Dst Port = 53
        bb.putShort(udpLen.toShort())
        bb.putShort(0.toShort())

        // 3. DNS Header (12 bytes)
        bb.position(28)
        bb.putShort(txId.toShort()) // Transaction ID
        bb.putShort(0x0100.toShort()) // Standard Query, RD=1
        bb.putShort(1.toShort()) // QDCOUNT = 1
        bb.putShort(0.toShort()) // ANCOUNT = 0
        bb.putShort(0.toShort()) // NSCOUNT = 0
        bb.putShort(0.toShort()) // ARCOUNT = 0

        // 4. QNAME
        for (l in domainLabels) {
            bb.put(l.length.toByte())
            bb.put(l.toByteArray(Charsets.US_ASCII))
        }
        bb.put(0.toByte()) // End of QNAME

        bb.putShort(1.toShort()) // QTYPE = 1 (A record)
        bb.putShort(1.toShort()) // QCLASS = 1 (IN)

        return packet
    }

    @Test
    fun testDnsPacketParserParsesValidQuery() {
        val raw = createSyntheticDnsQueryPacket("evil-trojan.drop.xyz", 0x8899, 49152)
        val query = DnsPacketParser.parse(raw, raw.size)

        assertNotNull(query)
        assertEquals(0x8899, query!!.transactionId)
        assertEquals("evil-trojan.drop.xyz", query.domain)
        assertEquals(1, query.qtype)
        assertEquals(1, query.qclass)
        assertEquals(49152, query.srcPort)
        assertEquals(53, query.dstPort)
    }

    @Test
    fun testNxdomainSynthesizerProducesValidResponse() {
        val raw = createSyntheticDnsQueryPacket("malware.xyz", 0x1234, 55555)
        val query = DnsPacketParser.parse(raw, raw.size)!!

        val responsePacket = NxdomainSynthesizer.synthesize(query)
        assertNotNull(responsePacket)

        val bb = ByteBuffer.wrap(responsePacket)

        // Check IPv4 Header
        assertEquals(0x45.toByte(), bb.get(0))
        assertEquals(17.toByte(), bb.get(9)) // Protocol UDP

        // Src IP must be 10.254.1.2 (DNS server), Dst must be 10.254.1.1 (client)
        assertEquals(10.toByte(), bb.get(12))
        assertEquals(254.toByte(), bb.get(13))
        assertEquals(1.toByte(), bb.get(14))
        assertEquals(2.toByte(), bb.get(15))

        assertEquals(10.toByte(), bb.get(16))
        assertEquals(254.toByte(), bb.get(17))
        assertEquals(1.toByte(), bb.get(18))
        assertEquals(1.toByte(), bb.get(19))

        // Check UDP Header: Src Port must be 53, Dst Port must be 55555
        assertEquals(53, bb.getShort(20).toInt() and 0xFFFF)
        assertEquals(55555, bb.getShort(22).toInt() and 0xFFFF)

        // Check DNS Header: Tx ID must match 0x1234
        assertEquals(0x1234, bb.getShort(28).toInt() and 0xFFFF)
        // Flags must have QR=1 and RCODE=3 (0x8183)
        val flags = bb.getShort(30).toInt() and 0xFFFF
        assertEquals(0x8183, flags)
    }

    @Test
    fun testDoTResetSynthesizerForgesImmediateTcpRst() {
        // Create synthetic TCP SYN packet towards Port 853
        val totalLen = 40
        val synPacket = ByteArray(totalLen)
        val bb = ByteBuffer.wrap(synPacket)

        // IPv4 Header
        bb.put(0x45.toByte())
        bb.put(0.toByte())
        bb.putShort(totalLen.toShort())
        bb.putShort(0.toShort())
        bb.putShort(0x4000.toShort())
        bb.put(64.toByte())
        bb.put(6.toByte()) // TCP
        bb.putShort(0.toShort())
        bb.put(byteArrayOf(10, 254.toByte(), 1, 1)) // Client IP
        bb.put(byteArrayOf(10, 254.toByte(), 1, 2)) // DoT Server IP

        // TCP Header
        bb.position(20)
        bb.putShort(44332.toShort()) // Client Port
        bb.putShort(853.toShort()) // Port 853 DoT
        bb.putInt(1000) // Client SEQ = 1000
        bb.putInt(0) // Client ACK = 0
        bb.put(0x50.toByte())
        bb.put(0x02.toByte()) // SYN flag

        val rstPacket = DoTResetSynthesizer.synthesizeReset(synPacket, synPacket.size)
        assertNotNull(rstPacket)

        val rstBb = ByteBuffer.wrap(rstPacket!!)
        // TCP Src Port = 853, Dst Port = 44332
        assertEquals(853, rstBb.getShort(20).toInt() and 0xFFFF)
        assertEquals(44332, rstBb.getShort(22).toInt() and 0xFFFF)

        // Flags must be RST + ACK (0x14)
        val tcpFlags = rstBb.get(33).toInt() and 0xFF
        assertEquals(0x14, tcpFlags)

        // ACK number must be Client SEQ + 1 = 1001
        assertEquals(1001, rstBb.getInt(28))
    }

    @Test
    fun testThreatRepositoryDetectionAndSubdomains() {
        ThreatRepository.clear()

        // Google is default whitelisted
        assertTrue(ThreatRepository.isKnownSafe("google.com"))
        assertTrue(ThreatRepository.isKnownSafe("mail.google.com"))
        assertTrue(ThreatRepository.isKnownSafe("apis.google.com"))

        // Unknown domain
        assertTrue(!ThreatRepository.isKnownSafe("attacker-bank.xyz"))
        assertTrue(!ThreatRepository.isKnownMalicious("attacker-bank.xyz"))

        // Mark malicious
        ThreatRepository.markMalicious("attacker-bank.xyz", 95, "Drive-by trojan")
        assertTrue(ThreatRepository.isKnownMalicious("attacker-bank.xyz"))
        assertTrue(ThreatRepository.isKnownMalicious("login.attacker-bank.xyz"))
        assertTrue(!ThreatRepository.isKnownSafe("attacker-bank.xyz"))

        val record = ThreatRepository.getThreatRecord("login.attacker-bank.xyz")
        assertNotNull(record)
        assertEquals(95, record!!.score)
    }
}
