package com.project.chille

import com.project.chille.scout.UrlExtractor
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class UrlExtractorTest {

    @Test
    fun testExtractUrlsFromSmishingNotification() {
        val smishingText = "ALERT: Your bank account is locked. Verify at https://secure-bank-login.xyz/auth immediately to avoid suspension."
        val urls = UrlExtractor.extractUrls(smishingText)

        assertEquals(1, urls.size)
        assertEquals("https://secure-bank-login.xyz/auth", urls[0])
    }

    @Test
    fun testExtractMultipleUrls() {
        val text = "Check out http://site1.com and also https://site2.org/download.apk for updates."
        val urls = UrlExtractor.extractUrls(text)

        assertEquals(2, urls.size)
        assertEquals("http://site1.com", urls[0])
        assertEquals("https://site2.org/download.apk", urls[1])
    }

    @Test
    fun testExtractUrlsWithoutScheme() {
        val text = "Click on www.malicious-drop.top/payload to claim reward."
        val urls = UrlExtractor.extractUrls(text)

        assertEquals(1, urls.size)
        assertEquals("http://www.malicious-drop.top/payload", urls[0])
    }

    @Test
    fun testEmptyOrNullReturnsEmptyList() {
        assertTrue(UrlExtractor.extractUrls(null).isEmpty())
        assertTrue(UrlExtractor.extractUrls("").isEmpty())
        assertTrue(UrlExtractor.extractUrls("Hello, how are you doing today?").isEmpty())
    }
}
