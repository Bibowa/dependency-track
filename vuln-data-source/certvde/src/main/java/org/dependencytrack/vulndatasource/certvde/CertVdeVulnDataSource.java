/*
 * This file is part of Dependency-Track.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) OWASP Foundation. All Rights Reserved.
 */
package org.dependencytrack.vulndatasource.certvde;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.cyclonedx.proto.v1_7.Bom;
import org.dependencytrack.plugin.api.storage.KeyValueStore;
import org.dependencytrack.vulndatasource.api.VulnDataSource;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse.BodyHandlers;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;

import static java.util.Objects.requireNonNull;

/**
 * A {@link VulnDataSource} for CSAF 2.0 providers, defaulting to the per-vendor providers hosted by CERT@VDE.
 * <p>
 * For every provider: reads {@code provider-metadata.json}, takes its directory distribution, and
 * downloads every advisory listed in {@code changes.csv} that changed after the provider's watermark.
 * Watermarks are committed only after a complete run, and only for providers that had no failures,
 * so a failed advisory is retried on the next run.
 *
 * @since 5.3.0
 */
final class CertVdeVulnDataSource implements VulnDataSource {

    private static final Logger LOGGER = LoggerFactory.getLogger(CertVdeVulnDataSource.class);
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(60);
    private static final String WATERMARK_KEY_PREFIX = "watermark:";

    private final HttpClient httpClient;
    private final KeyValueStore kvStore;
    private final Deque<String> pendingProviders;
    private final Deque<String> pendingAdvisoryUrls = new ArrayDeque<>();
    private final Map<String, Instant> watermarksToCommit = new HashMap<>();

    private @Nullable String currentProvider;
    private @Nullable Instant currentMaxChange;
    private boolean currentFailed;
    private boolean completedSuccessfully;
    private @Nullable Bom nextBom;

    CertVdeVulnDataSource(HttpClient httpClient, KeyValueStore kvStore, List<String> providerUrls) {
        this.httpClient = httpClient;
        this.kvStore = kvStore;
        this.pendingProviders = new ArrayDeque<>(providerUrls);
    }

    @Override
    public boolean hasNext() {
        while (nextBom == null) {
            if (Thread.currentThread().isInterrupted()) {
                return false;
            }

            final String advisoryUrl = pendingAdvisoryUrls.poll();
            if (advisoryUrl != null) {
                try {
                    nextBom = ModelConverter.convert(JSON.readTree(get(advisoryUrl)));
                } catch (IOException | RuntimeException e) {
                    LOGGER.warn("Failed to fetch or convert CSAF advisory {}; skipping", advisoryUrl, e);
                    currentFailed = true;
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                continue;
            }

            finishCurrentProvider();
            final String providerUrl = pendingProviders.poll();
            if (providerUrl == null) {
                completedSuccessfully = true;
                return false;
            }
            openProvider(providerUrl);
        }
        return true;
    }

    @Override
    public Bom next() {
        if (!hasNext()) {
            throw new NoSuchElementException();
        }
        final Bom bom = requireNonNull(nextBom);
        nextBom = null;
        return bom;
    }

    @Override
    public void close() {
        // NB: Only commit after a full pass. close() runs after the last batch was persisted.
        if (!completedSuccessfully) {
            return;
        }
        watermarksToCommit.forEach(
                (provider, watermark) -> kvStore.put(WATERMARK_KEY_PREFIX + provider, watermark.toString()));
    }

    private void openProvider(String providerUrl) {
        currentProvider = providerUrl;
        currentMaxChange = null;
        currentFailed = false;

        try {
            final String directoryUrl = directoryUrl(JSON.readTree(get(providerUrl)));
            if (directoryUrl == null) {
                LOGGER.warn("CSAF provider {} has no directory distribution; skipping", providerUrl);
                currentFailed = true;
                return;
            }

            final Instant watermark = committedWatermark(providerUrl);
            int queued = 0;
            for (final String line : get(directoryUrl + "/changes.csv").split("\\R")) {
                final String[] fields = line.split(",");
                if (fields.length < 2) {
                    continue;
                }
                final String path = unquote(fields[0]);
                final Instant changed;
                try {
                    changed = Instant.parse(unquote(fields[1]));
                } catch (DateTimeParseException e) {
                    LOGGER.debug("Skipping changes.csv line with invalid timestamp: {}", line);
                    continue;
                }
                if (watermark != null && !changed.isAfter(watermark)) {
                    continue;
                }
                pendingAdvisoryUrls.add(directoryUrl + "/" + path);
                queued++;
                if (currentMaxChange == null || changed.isAfter(currentMaxChange)) {
                    currentMaxChange = changed;
                }
            }
            LOGGER.info("Queued {} changed advisories from CSAF provider {}", queued, providerUrl);
        } catch (IOException | RuntimeException e) {
            LOGGER.warn("Failed to read CSAF provider {}; skipping", providerUrl, e);
            pendingAdvisoryUrls.clear();
            currentFailed = true;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            currentFailed = true;
        }
    }

    private void finishCurrentProvider() {
        if (currentProvider != null && !currentFailed && currentMaxChange != null) {
            watermarksToCommit.put(currentProvider, currentMaxChange);
        }
        currentProvider = null;
    }

    private @Nullable Instant committedWatermark(String providerUrl) {
        final KeyValueStore.Entry entry = kvStore.get(WATERMARK_KEY_PREFIX + providerUrl);
        if (entry == null) {
            return null;
        }
        try {
            return Instant.parse(entry.value());
        } catch (DateTimeParseException e) {
            LOGGER.warn("Ignoring invalid watermark {} for {}", entry.value(), providerUrl);
            return null;
        }
    }

    private static @Nullable String directoryUrl(JsonNode providerMetadata) {
        for (final JsonNode distribution : providerMetadata.path("distributions")) {
            final String url = distribution.path("directory_url").asText(null);
            if (url != null && !url.isBlank()) {
                return url.replaceAll("/+$", "");
            }
        }
        return null;
    }

    private static String unquote(String field) {
        final String trimmed = field.trim();
        return trimmed.length() >= 2 && trimmed.startsWith("\"") && trimmed.endsWith("\"")
                ? trimmed.substring(1, trimmed.length() - 1)
                : trimmed;
    }

    private String get(String url) throws IOException, InterruptedException {
        final HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .timeout(REQUEST_TIMEOUT)
                .GET()
                .build();
        final var response = httpClient.send(request, BodyHandlers.ofString());
        if (response.statusCode() != 200) {
            throw new IOException("Unexpected response code %d from %s".formatted(response.statusCode(), url));
        }
        return response.body();
    }
}
