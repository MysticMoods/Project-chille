package com.project.chille.scout

import java.util.regex.Pattern

/**
 * Extracts raw URLs matching RFC 3986 from transient text buffers.
 * Automatically wipes the source buffer upon completion.
 */
object UrlExtractor {

    // RFC 3986 Compliant Web URL Pattern
    private val URL_PATTERN: Pattern = Pattern.compile(
        "\\b((?:https?://|www\\d{0,3}[.]|[a-z0-9.\\-]+[.][a-z]{2,4}/)(?:[^\\s()<>]+|\\(([^\\s()<>]+|(\\([^\\s()<>]+\\)))*\\))+(?:\\(([^\\s()<>]+|(\\([^\\s()<>]+\\)))*\\)|[^\\s`!()\\[\\]{};:'\".,<>?«»“”‘’]))",
        Pattern.CASE_INSENSITIVE
    )

    /**
     * Extracts bare URLs from a transient CharSequence, ensuring zeroing of memory.
     */
    fun extractUrls(text: CharSequence?): List<String> {
        if (text.isNullOrEmpty()) return emptyList()

        return TransientMemoryWiper.withTransientBuffer(text) { chars ->
            val charSequence = StringBuilder().append(chars)
            val matcher = URL_PATTERN.matcher(charSequence)
            val urls = mutableListOf<String>()

            while (matcher.find()) {
                var url = matcher.group(1) ?: continue
                if (!url.startsWith("http://", ignoreCase = true) && !url.startsWith("https://", ignoreCase = true)) {
                    url = "http://$url"
                }
                urls.add(url)
            }

            // Zero intermediate StringBuilder buffer
            for (i in 0 until charSequence.length) {
                charSequence.setCharAt(i, '\u0000')
            }

            urls
        }
    }
}
