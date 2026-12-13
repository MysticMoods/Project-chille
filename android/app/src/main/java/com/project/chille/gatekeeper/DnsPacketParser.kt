package com.project.chille.gatekeeper

import java.nio.ByteBuffer

data class DnsQuery(
    val transactionId: Int,
    val domain: String,
    val qtype: Int,
    val qclass: Int,
    val rawPacket: ByteArray,
    val ipHeaderOffset: Int,
    val ipHeaderLength: Int,
    val srcIp: ByteArray,
    val dstIp: ByteArray,
    val srcPort: Int,
    val dstPort: Int,
    val dnsOffset: Int,
    val dnsLength: Int
)

object DnsPacketParser {

    /**
     * Parses a raw IPv4 packet buffer and returns a DnsQuery if it represents a UDP DNS query.
     */
    fun parse(buffer: ByteArray, length: Int): DnsQuery? {
        if (length < 28) return null // Min IPv4 (20) + UDP (8)

        val bb = ByteBuffer.wrap(buffer, 0, length)

        // 1. Parse IPv4 Header
        val verIhl = bb.get(0).toInt() and 0xFF
        val version = verIhl ushr 4
        if (version != 4) return null // IPv4 only for targeted loopback

        val ihl = (verIhl and 0x0F) * 4
        if (length < ihl + 8) return null

        val protocol = bb.get(9).toInt() and 0xFF
        if (protocol != 17) return null // UDP only (protocol 17)

        val srcIp = ByteArray(4)
        val dstIp = ByteArray(4)
        System.arraycopy(buffer, 12, srcIp, 0, 4)
        System.arraycopy(buffer, 16, dstIp, 0, 4)

        // 2. Parse UDP Header
        val srcPort = bb.getShort(ihl).toInt() and 0xFFFF
        val dstPort = bb.getShort(ihl + 2).toInt() and 0xFFFF
        val udpLength = bb.getShort(ihl + 4).toInt() and 0xFFFF

        if (dstPort != 53) return null // Must be DNS query
        if (length < ihl + udpLength) return null

        val dnsOffset = ihl + 8
        val dnsLength = udpLength - 8
        if (dnsLength < 12) return null // Min DNS header is 12 bytes

        // 3. Parse DNS Header
        val txId = bb.getShort(dnsOffset).toInt() and 0xFFFF
        val flags = bb.getShort(dnsOffset + 2).toInt() and 0xFFFF
        val isQuery = (flags and 0x8000) == 0
        if (!isQuery) return null

        val qdCount = bb.getShort(dnsOffset + 4).toInt() and 0xFFFF
        if (qdCount < 1) return null

        // 4. Parse Question Section (QNAME)
        var cursor = dnsOffset + 12
        val domainParts = mutableListOf<String>()

        while (cursor < length) {
            val labelLen = bb.get(cursor).toInt() and 0xFF
            cursor++

            if (labelLen == 0) {
                // End of domain name
                break
            }

            // Pointer compression check (RFC 1035 / RFC 3597)
            if ((labelLen and 0xC0) == 0xC0) {
                // Pointer is 2 bytes: cursor has already consumed 1 byte, consume the second
                cursor++
                break
            }

            if (cursor + labelLen > length) return null

            val labelBytes = ByteArray(labelLen)
            System.arraycopy(buffer, cursor, labelBytes, 0, labelLen)
            domainParts.add(String(labelBytes, Charsets.US_ASCII))
            cursor += labelLen
        }

        val domain = domainParts.joinToString(".")
        if (cursor + 4 > length) return null

        val qtype = bb.getShort(cursor).toInt() and 0xFFFF
        val qclass = bb.getShort(cursor + 2).toInt() and 0xFFFF

        val packetCopy = ByteArray(length)
        System.arraycopy(buffer, 0, packetCopy, 0, length)

        return DnsQuery(
            transactionId = txId,
            domain = domain,
            qtype = qtype,
            qclass = qclass,
            rawPacket = packetCopy,
            ipHeaderOffset = 0,
            ipHeaderLength = ihl,
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = srcPort,
            dstPort = dstPort,
            dnsOffset = dnsOffset,
            dnsLength = dnsLength
        )
    }
}
