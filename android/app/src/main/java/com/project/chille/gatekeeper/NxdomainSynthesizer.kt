package com.project.chille.gatekeeper

import java.nio.ByteBuffer

object NxdomainSynthesizer {

    /**
     * Synthesizes an IPv4/UDP packet containing an RFC 1035 NXDOMAIN response.
     */
    fun synthesize(query: DnsQuery): ByteArray {
        val questionLength = query.dnsLength - 12
        val dnsRespLength = 12 + questionLength
        val udpLength = 8 + dnsRespLength
        val totalLength = 20 + udpLength

        val packet = ByteArray(totalLength)
        val bb = ByteBuffer.wrap(packet)

        // 1. IPv4 Header (20 bytes)
        bb.put(0x45.toByte()) // Version 4, IHL 5
        bb.put(0x00.toByte()) // DSCP / ECN
        bb.putShort(totalLength.toShort()) // Total Length
        bb.putShort(0x1234.toShort()) // Identification
        bb.putShort(0x4000.toShort()) // Flags (Don't Fragment)
        bb.put(64.toByte()) // TTL
        bb.put(17.toByte()) // Protocol UDP (17)
        bb.putShort(0.toShort()) // Checksum placeholder
        bb.put(query.dstIp) // Src IP = Query Dst IP (10.254.1.2)
        bb.put(query.srcIp) // Dst IP = Query Src IP (10.254.1.1)

        // Calculate and insert IPv4 Checksum
        val ipChecksum = computeIpChecksum(packet, 0, 20)
        bb.putShort(10, ipChecksum.toShort())

        // 2. UDP Header (8 bytes)
        bb.position(20)
        bb.putShort(53.toShort()) // Src Port = 53
        bb.putShort(query.srcPort.toShort()) // Dst Port = Client Src Port
        bb.putShort(udpLength.toShort()) // UDP Length
        bb.putShort(0.toShort()) // UDP Checksum (0 = disabled in IPv4)

        // 3. DNS Header (12 bytes)
        bb.position(28)
        bb.putShort(query.transactionId.toShort()) // Transaction ID matching query
        // Flags: 0x8183 -> QR=1 (Response), AA=1 (Authoritative), RD=1, RA=1, RCODE=3 (NXDOMAIN)
        bb.putShort(0x8183.toShort())
        bb.putShort(1.toShort()) // QDCOUNT = 1
        bb.putShort(0.toShort()) // ANCOUNT = 0
        bb.putShort(0.toShort()) // NSCOUNT = 0
        bb.putShort(0.toShort()) // ARCOUNT = 0

        // 4. Question Section (copied directly from query)
        val questionStart = query.dnsOffset + 12
        System.arraycopy(query.rawPacket, questionStart, packet, 40, questionLength)

        return packet
    }

    private fun computeIpChecksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0
        var i = offset
        while (i < offset + length) {
            val word = ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        while ((sum ushr 16) != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv()) and 0xFFFF
    }
}
