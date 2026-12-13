package com.project.chille.gatekeeper

import java.nio.ByteBuffer

object DoTResetSynthesizer {

    /**
     * Synthesizes an IPv4 TCP RST-ACK packet to instantly abort Private DNS (DoT) on Port 853.
     * Forces Android OS to immediately fall back to UDP Port 53 in < 0.5ms.
     */
    fun synthesizeReset(rawBuffer: ByteArray, length: Int): ByteArray? {
        if (length < 40) return null // 20 IP + 20 TCP

        val bb = ByteBuffer.wrap(rawBuffer, 0, length)
        val verIhl = bb.get(0).toInt() and 0xFF
        if (verIhl ushr 4 != 4) return null
        val ihl = (verIhl and 0x0F) * 4
        val protocol = bb.get(9).toInt() and 0xFF
        if (protocol != 6) return null // TCP protocol = 6

        val clientSrcPort = bb.getShort(ihl).toInt() and 0xFFFF
        val clientDstPort = bb.getShort(ihl + 2).toInt() and 0xFFFF
        if (clientDstPort != 853) return null // Port 853 DoT only

        val clientSeq = bb.getInt(ihl + 4).toLong() and 0xFFFFFFFFL
        val clientAck = bb.getInt(ihl + 8).toLong() and 0xFFFFFFFFL
        val tcpFlags = bb.get(ihl + 13).toInt() and 0xFF
        val isSyn = (tcpFlags and 0x02) != 0

        val rstAckSeq = if (clientAck != 0L) clientAck else 0L
        val rstAckNum = if (isSyn) (clientSeq + 1) and 0xFFFFFFFFL else clientSeq

        val clientSrcIp = ByteArray(4)
        val clientDstIp = ByteArray(4)
        System.arraycopy(rawBuffer, 12, clientSrcIp, 0, 4)
        System.arraycopy(rawBuffer, 16, clientDstIp, 0, 4)

        val totalLen = 40 // 20 IP + 20 TCP
        val resetPacket = ByteArray(totalLen)
        val outBb = ByteBuffer.wrap(resetPacket)

        // 1. IPv4 Header
        outBb.put(0x45.toByte())
        outBb.put(0x00.toByte())
        outBb.putShort(totalLen.toShort())
        outBb.putShort(0x0000.toShort())
        outBb.putShort(0x4000.toShort()) // Don't Fragment
        outBb.put(64.toByte()) // TTL
        outBb.put(6.toByte()) // TCP
        outBb.putShort(0.toShort()) // Checksum placeholder
        outBb.put(clientDstIp) // Src IP = DoT server IP (10.254.1.2)
        outBb.put(clientSrcIp) // Dst IP = Client IP (10.254.1.1)

        val ipCksum = computeChecksum(resetPacket, 0, 20)
        outBb.putShort(10, ipCksum.toShort())

        // 2. TCP Header
        outBb.position(20)
        outBb.putShort(853.toShort()) // Src Port = 853
        outBb.putShort(clientSrcPort.toShort()) // Dst Port = Client Port
        outBb.putInt(rstAckSeq.toInt()) // Sequence Number
        outBb.putInt(rstAckNum.toInt()) // Ack Number
        outBb.put(0x50.toByte()) // Data Offset (5 words = 20 bytes)
        outBb.put(0x14.toByte()) // Flags: RST (0x04) + ACK (0x10) = 0x14
        outBb.putShort(0.toShort()) // Window size = 0
        outBb.putShort(0.toShort()) // TCP Checksum placeholder
        outBb.putShort(0.toShort()) // Urgent pointer

        // Compute TCP Checksum with Pseudo-Header
        val tcpCksum = computeTcpChecksum(clientDstIp, clientSrcIp, resetPacket, 20, 20)
        outBb.putShort(36, tcpCksum.toShort())

        return resetPacket
    }

    private fun computeTcpChecksum(srcIp: ByteArray, dstIp: ByteArray, tcpData: ByteArray, offset: Int, len: Int): Int {
        var sum = 0
        // Pseudo-Header: Src IP (4) + Dst IP (4) + Zero (1) + Protocol (1) + TCP Len (2)
        sum += ((srcIp[0].toInt() and 0xFF) shl 8) or (srcIp[1].toInt() and 0xFF)
        sum += ((srcIp[2].toInt() and 0xFF) shl 8) or (srcIp[3].toInt() and 0xFF)
        sum += ((dstIp[0].toInt() and 0xFF) shl 8) or (dstIp[1].toInt() and 0xFF)
        sum += ((dstIp[2].toInt() and 0xFF) shl 8) or (dstIp[3].toInt() and 0xFF)
        sum += 6 // Protocol TCP
        sum += len // TCP Length

        var i = offset
        while (i < offset + len) {
            val word = ((tcpData[i].toInt() and 0xFF) shl 8) or (tcpData[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }

        while ((sum ushr 16) != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv()) and 0xFFFF
    }

    private fun computeChecksum(data: ByteArray, offset: Int, length: Int): Int {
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
