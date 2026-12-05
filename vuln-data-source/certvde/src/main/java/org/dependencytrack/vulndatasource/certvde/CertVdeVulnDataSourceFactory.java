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

import org.dependencytrack.plugin.api.ExtensionContext;
import org.dependencytrack.plugin.api.RuntimeConfigurable;
import org.dependencytrack.plugin.api.config.ConfigRegistry;
import org.dependencytrack.plugin.api.config.InvalidRuntimeConfigException;
import org.dependencytrack.plugin.api.config.RuntimeConfigSpec;
import org.dependencytrack.plugin.api.storage.KeyValueStore;
import org.dependencytrack.vulndatasource.api.VulnDataSource;
import org.dependencytrack.vulndatasource.api.VulnDataSourceFactory;
import org.jspecify.annotations.Nullable;

import java.net.http.HttpClient;
import java.util.LinkedHashSet;
import java.util.List;

import static java.util.Objects.requireNonNull;

/**
 * @since 5.3.0
 */
final class CertVdeVulnDataSourceFactory implements VulnDataSourceFactory, RuntimeConfigurable {

    // ponytail: vendor list snapshot (2026-11); CERT@VDE has no aggregator to discover it.
    // Update when new vendors onboard, or add them via the providerUrls config.
    private static final List<String> DEFAULT_VENDORS = List.of(
            "ads-tec-iit",
            "auma",
            "baade-m2m",
            "balluff",
            "beckhoff",
            "bender",
            "certvde",
            "codesys",
            "durag",
            "endress-hauser",
            "festo",
            "frauscher",
            "gavazziautomation",
            "harman",
            "helmholz",
            "hima",
            "iba",
            "ifm",
            "janitza",
            "jumo",
            "lenze",
            "mbconnectline",
            "mbs",
            "mettler-toledo",
            "metz-connect",
            "miele",
            "murrelektronik",
            "pepperl-fuchs",
            "phoenixcontact",
            "pilz",
            "sauter",
            "sma",
            "swarco",
            "trumpf",
            "turck",
            "varta-storage",
            "vega",
            "wago",
            "weidmueller",
            "welotec",
            "wut");

    static final List<String> DEFAULT_PROVIDER_URLS = DEFAULT_VENDORS.stream()
            .map("https://%s.csaf-tp.certvde.com/.well-known/csaf/provider-metadata.json"::formatted)
            .toList();

    private @Nullable ConfigRegistry configRegistry;
    private @Nullable KeyValueStore kvStore;
    private @Nullable HttpClient httpClient;

    @Override
    public String extensionName() {
        return "certvde";
    }

    @Override
    public String displayName() {
        return "CERT@VDE";
    }

    @Override
    public Class<? extends VulnDataSource> extensionClass() {
        return CertVdeVulnDataSource.class;
    }

    @Override
    public int priority() {
        return PRIORITY_HIGHEST + 95;
    }

    @Override
    public void init(ExtensionContext context) {
        this.configRegistry = context.configRegistry();
        this.kvStore = context.keyValueStore();
        this.httpClient = context.httpClient();
    }

    @Override
    public RuntimeConfigSpec runtimeConfigSpec() {
        final var defaultConfig = new CertvdeVulnDataSourceConfigV1()
                .withEnabled(false)
                .withProviderUrls(new LinkedHashSet<>(DEFAULT_PROVIDER_URLS));

        return RuntimeConfigSpec.of(defaultConfig, config -> {
            // NB: null falls back to DEFAULT_PROVIDER_URLS in create(); only an explicit empty list is invalid.
            if (config.isEnabled()
                    && config.getProviderUrls() != null
                    && config.getProviderUrls().isEmpty()) {
                throw new InvalidRuntimeConfigException("No CSAF provider URLs provided");
            }
        });
    }

    @Override
    public boolean isDataSourceEnabled() {
        requireNonNull(configRegistry, "configRegistry must not be null");
        return configRegistry
                .getRuntimeConfig(CertvdeVulnDataSourceConfigV1.class)
                .isEnabled();
    }

    @Override
    public VulnDataSource create() {
        requireNonNull(configRegistry, "configRegistry must not be null");
        requireNonNull(kvStore, "kvStore must not be null");
        requireNonNull(httpClient, "httpClient must not be null");

        final var config = configRegistry.getRuntimeConfig(CertvdeVulnDataSourceConfigV1.class);
        if (!config.isEnabled()) {
            throw new IllegalStateException("Vulnerability data source is disabled and cannot be created");
        }

        final List<String> providerUrls = config.getProviderUrls() != null
                ? config.getProviderUrls().stream().toList()
                : DEFAULT_PROVIDER_URLS;
        return new CertVdeVulnDataSource(httpClient, kvStore, providerUrls);
    }
}
