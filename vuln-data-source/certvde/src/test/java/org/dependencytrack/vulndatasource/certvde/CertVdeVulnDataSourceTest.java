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

import com.github.tomakehurst.wiremock.junit5.WireMockRuntimeInfo;
import com.github.tomakehurst.wiremock.junit5.WireMockTest;
import org.cyclonedx.proto.v1_7.Bom;
import org.cyclonedx.proto.v1_7.Vulnerability;
import org.dependencytrack.plugin.testing.MockKeyValueStore;
import org.junit.jupiter.api.Test;

import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.stubFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@WireMockTest
class CertVdeVulnDataSourceTest {

    @Test
    void mirrorsChangedAdvisoriesAndSkipsThemOnNextRun(WireMockRuntimeInfo wm) throws Exception {
        final String base = wm.getHttpBaseUrl();
        stubFor(get(urlPathEqualTo("/.well-known/csaf/provider-metadata.json"))
                .willReturn(aResponse().withBody("""
                {"distributions": [{"rolie": {}}, {"directory_url": "%s/.well-known/csaf/white/"}]}
                """.formatted(base))));
        stubFor(get(urlPathEqualTo("/.well-known/csaf/white/changes.csv"))
                .willReturn(aResponse().withBody("""
                "2099/vde-2099-001.json","2099-02-01T10:00:00Z"
                """)));
        stubFor(get(urlPathEqualTo("/.well-known/csaf/white/2099/vde-2099-001.json"))
                .willReturn(aResponse()
                        .withBody(new String(
                                getClass()
                                        .getResourceAsStream("/vde-2099-001.json")
                                        .readAllBytes(),
                                StandardCharsets.UTF_8))));

        final var kvStore = new MockKeyValueStore();
        final List<String> providers = List.of(base + "/.well-known/csaf/provider-metadata.json");

        final List<Bom> boms = drain(new CertVdeVulnDataSource(HttpClient.newHttpClient(), kvStore, providers));
        assertEquals(1, boms.size());

        final Bom bom = boms.getFirst();
        final Vulnerability vuln = bom.getVulnerabilities(0);
        assertEquals("VDE-2099-001", vuln.getId());
        assertEquals("CERTVDE", vuln.getSource().getName());
        assertEquals("The web interface allows command injection.", vuln.getDescription());
        assertTrue(
                vuln.getDetail().contains("CVE-2099-0001") && vuln.getDetail().contains("CVE-2099-0002"));
        assertEquals(List.of(78), vuln.getCwesList());
        assertEquals(9.8, vuln.getRatings(0).getScore()); // highest score per CVSS version wins
        assertEquals("Update to 2.0.0.", vuln.getRecommendation());

        // Firmware is resolved through the installed_on relationship; the PLC has no CPE and is skipped.
        assertEquals(1, bom.getComponentsCount());
        assertEquals(
                "cpe:2.3:o:acme:firmware:*:*:*:*:*:*:*:*", bom.getComponents(0).getCpe());
        assertEquals(1, vuln.getAffectsCount());
        assertEquals(
                "vers:generic/>=1.0.0|<2.0.0", vuln.getAffects(0).getVersions(0).getRange());

        // Watermark committed on close: an unchanged changes.csv yields nothing on the next run.
        assertEquals(
                0,
                drain(new CertVdeVulnDataSource(HttpClient.newHttpClient(), kvStore, providers))
                        .size());
    }

    private static List<Bom> drain(CertVdeVulnDataSource dataSource) throws Exception {
        final var boms = new ArrayList<Bom>();
        try (dataSource) {
            while (dataSource.hasNext()) {
                boms.add(dataSource.next());
            }
        }
        return boms;
    }
}
