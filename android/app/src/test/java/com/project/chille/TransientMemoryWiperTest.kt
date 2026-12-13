package com.project.chille

import com.project.chille.scout.TransientMemoryWiper
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class TransientMemoryWiperTest {

    @Test
    fun testWipeCharArrayZerosBuffer() {
        val buffer = "SensitivePassword123".toCharArray()
        TransientMemoryWiper.wipe(buffer)

        for (c in buffer) {
            assertEquals('\u0000', c)
        }
    }

    @Test
    fun testWithTransientBufferWipesOnExit() {
        var capturedRef: CharArray? = null

        val result = TransientMemoryWiper.withTransientBuffer("SecretNotificationMessage") { chars ->
            capturedRef = chars
            // Check that buffer was initially populated
            assertTrue(chars[0] == 'S')
            "EXTRACTED"
        }

        assertEquals("EXTRACTED", result)
        // Verify buffer was completely zeroed after block execution
        for (c in capturedRef!!) {
            assertEquals('\u0000', c)
        }
    }
}
