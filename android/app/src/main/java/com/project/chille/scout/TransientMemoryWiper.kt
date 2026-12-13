package com.project.chille.scout

import java.util.Arrays

/**
 * Transient Memory Wiper enforcing Rule N: User Privacy Invariant.
 * Overwrites memory buffers containing notification or clipboard text immediately
 * after URL extraction, preventing residual text from persisting in RAM.
 */
object TransientMemoryWiper {

    fun wipe(buffer: CharArray?) {
        if (buffer != null && buffer.isNotEmpty()) {
            Arrays.fill(buffer, '\u0000')
        }
    }

    fun wipe(buffer: ByteArray?) {
        if (buffer != null && buffer.isNotEmpty()) {
            Arrays.fill(buffer, 0.toByte())
        }
    }

    /**
     * Executes an operation with a transient CharArray, guaranteeing that the buffer
     * is securely zeroed out in a finally block regardless of exceptions.
     */
    inline fun <R> withTransientBuffer(
        source: CharSequence,
        block: (CharArray) -> R
    ): R {
        val chars = CharArray(source.length)
        try {
            for (i in 0 until source.length) {
                chars[i] = source[i]
            }
            return block(chars)
        } finally {
            wipe(chars)
        }
    }
}
