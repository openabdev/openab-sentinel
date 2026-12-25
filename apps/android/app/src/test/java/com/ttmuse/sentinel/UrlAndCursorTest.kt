package com.ttmuse.sentinel

import com.ttmuse.sentinel.net.UrlNormalizer
import com.ttmuse.sentinel.net.UrlValidationError
import org.junit.Assert.assertEquals
import org.junit.Test

class UrlAndCursorTest {

    @Test
    fun normalizesTrailingSlashesQueryAndFragment() {
        val url = UrlNormalizer.normalizeBaseUrl("https://gate.example.com:8443/prefix///?a=1#frag")
        assertEquals("https://gate.example.com:8443/prefix", url)
    }

    @Test(expected = UrlValidationError.InsecureScheme::class)
    fun rejectsPlainHttpForNonLoopback() {
        UrlNormalizer.normalizeBaseUrl("http://gate.example.com")
    }

    @Test
    fun buildsWsCatchUpUrlWithSinceCursor() {
        assertEquals(
            "wss://gate.example.com/api/v1/events/stream?since=42",
            UrlNormalizer.buildEventsStreamUrl("https://gate.example.com", 42L)
        )
        assertEquals(
            "wss://gate.example.com/api/v1/events/stream",
            UrlNormalizer.buildEventsStreamUrl("https://gate.example.com", 0L)
        )
    }
}
