package com.passgrant.sdk

import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest as JavaHttpRequest
import java.net.http.HttpResponse as JavaHttpResponse
import java.time.Duration

/**
 * JVM [HttpTransport] implementation backed by `java.net.http.HttpClient`.
 */
class JavaHttpTransport(
    private val client: HttpClient = HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(15))
        .build(),
    private val requestTimeout: Duration = Duration.ofSeconds(30)
) : HttpTransport {
    override suspend fun send(request: HttpRequest): HttpResponse {
        val builder = JavaHttpRequest.newBuilder()
            .uri(URI.create(request.url))
            .timeout(requestTimeout)

        for ((name, value) in request.headers) {
            builder.header(name, value)
        }

        val bodyPublisher = if (request.body != null) {
            JavaHttpRequest.BodyPublishers.ofString(request.body)
        } else {
            JavaHttpRequest.BodyPublishers.noBody()
        }
        builder.method(request.method, bodyPublisher)

        val response = client.send(builder.build(), JavaHttpResponse.BodyHandlers.ofString())
        val responseHeaders = response.headers().map().mapValues { (_, values) ->
            values.joinToString(", ")
        }
        return HttpResponse(
            statusCode = response.statusCode(),
            body = response.body(),
            headers = responseHeaders
        )
    }
}
