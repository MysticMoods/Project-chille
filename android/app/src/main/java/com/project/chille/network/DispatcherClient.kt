package com.project.chille.network

import com.google.gson.Gson
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.util.concurrent.TimeUnit

class DispatcherClient(
    private var baseUrl: String = "http://10.0.2.2:8000"
) {
    private val client = OkHttpClient.Builder()
        .connectTimeout(2, TimeUnit.SECONDS)
        .readTimeout(10, TimeUnit.SECONDS)
        .writeTimeout(2, TimeUnit.SECONDS)
        .build()

    private val gson = Gson()
    private val jsonMediaType = "application/json; charset=utf-8".toMediaType()

    fun updateBaseUrl(newUrl: String) {
        baseUrl = newUrl.trimEnd('/')
    }

    /**
     * Sends a newly discovered link to the Central Dispatcher.
     * Respects the holdTimeoutMs (e.g. 1500ms).
     */
    suspend fun inspectLink(
        url: String,
        source: String = "notification",
        holdTimeoutMs: Long = 1500
    ): InspectionResponse? = withContext(Dispatchers.IO) {
        val reqPayload = InspectionRequest(
            url = url,
            source = source,
            hold_timeout_ms = holdTimeoutMs
        )
        val body = gson.toJson(reqPayload).toRequestBody(jsonMediaType)
        val request = Request.Builder()
            .url("$baseUrl/api/v1/inspect")
            .post(body)
            .build()

        try {
            client.newCall(request).execute().use { response ->
                val responseStr = response.body?.string() ?: return@withContext null
                if (response.isSuccessful || response.code == 202) {
                    return@withContext gson.fromJson(responseStr, InspectionResponse::class.java)
                }
                null
            }
        } catch (e: IOException) {
            null
        }
    }

    /**
     * Queries Central Dispatcher for a cached verdict by SHA-256 hash.
     */
    suspend fun queryVerdictByHash(urlHash: String): DetonationVerdict? = withContext(Dispatchers.IO) {
        val request = Request.Builder()
            .url("$baseUrl/api/v1/verdict/$urlHash")
            .get()
            .build()

        try {
            client.newCall(request).execute().use { response ->
                if (!response.isSuccessful) return@withContext null
                val responseStr = response.body?.string() ?: return@withContext null
                val parsed = gson.fromJson(responseStr, VerdictQueryResponse::class.java)
                parsed.verdict
            }
        } catch (e: IOException) {
            null
        }
    }
}
