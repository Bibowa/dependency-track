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
import com.google.protobuf.util.Timestamps;
import io.github.nscuro.versatile.Comparator;
import io.github.nscuro.versatile.Vers;
import org.cyclonedx.proto.v1_7.Bom;
import org.cyclonedx.proto.v1_7.Component;
import org.cyclonedx.proto.v1_7.ExternalReference;
import org.cyclonedx.proto.v1_7.Property;
import org.cyclonedx.proto.v1_7.ScoreMethod;
import org.cyclonedx.proto.v1_7.Severity;
import org.cyclonedx.proto.v1_7.Source;
import org.cyclonedx.proto.v1_7.Vulnerability;
import org.cyclonedx.proto.v1_7.VulnerabilityAffectedVersions;
import org.cyclonedx.proto.v1_7.VulnerabilityAffects;
import org.cyclonedx.proto.v1_7.VulnerabilityRating;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Instant;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * Converts a CSAF 2.0 advisory into a CycloneDX Bill of Vulnerabilities (BOV).
 * <p>
 * One BOV per advisory, keyed by its VDE ID. The CVEs it covers are listed in the detail text.
 * Affected products are resolved through the product tree; for relationships
 * (e.g. "firmware X installed_on device Y") the referenced firmware / software product is used,
 * since that is what carries the version. Products without CPE or PURL cannot be matched and are skipped.
 *
 * @since 5.3.0
 */
final class ModelConverter {

    private static final Logger LOGGER = LoggerFactory.getLogger(ModelConverter.class);
    private static final Source SOURCE = Source.newBuilder().setName("CERTVDE").build();
    private static final String TITLE_PROPERTY = "dependency-track:vuln:title";
    private static final Pattern VDE_ID = Pattern.compile("^VDE-\\d{4}-\\d+$", Pattern.CASE_INSENSITIVE);
    private static final String WILDCARD = Vers.builder("generic")
            .withConstraint(Comparator.WILDCARD, null)
            .build()
            .toString();

    /** {@code category} and {@code branchName} are those of the branch holding the product, e.g. a version range. */
    private record Product(
            String name,
            @Nullable String category,
            @Nullable String branchName,
            JsonNode helper) {}

    private ModelConverter() {}

    static Bom convert(JsonNode csaf) {
        final JsonNode document = csaf.path("document");
        final JsonNode tracking = document.path("tracking");

        final Vulnerability.Builder vulnBuilder =
                Vulnerability.newBuilder().setSource(SOURCE).setId(advisoryId(tracking));

        final String title = text(document.path("title"));
        if (title != null) {
            vulnBuilder.addProperties(
                    Property.newBuilder().setName(TITLE_PROPERTY).setValue(title));
        }
        final String summary = note(document.path("notes"), "summary");
        if (summary != null || title != null) {
            vulnBuilder.setDescription(summary != null ? summary : title);
        }
        final Instant published = instant(tracking.path("initial_release_date"));
        if (published != null) {
            vulnBuilder.setPublished(Timestamps.fromMillis(published.toEpochMilli()));
        }
        final Instant updated = instant(tracking.path("current_release_date"));
        if (updated != null) {
            vulnBuilder.setUpdated(Timestamps.fromMillis(updated.toEpochMilli()));
        }

        final Map<String, Product> productById = indexProducts(csaf.path("product_tree"));
        final Map<String, String> referencedIdByRelationshipId = new HashMap<>();
        for (final JsonNode relationship : csaf.path("product_tree").path("relationships")) {
            referencedIdByRelationshipId.put(
                    relationship.path("full_product_name").path("product_id").asText(),
                    relationship.path("product_reference").asText());
        }

        final var details = new StringBuilder();
        final var recommendations = new LinkedHashSet<String>();
        final var cwes = new LinkedHashSet<Integer>();
        final var bestRatingByMethod = new LinkedHashMap<ScoreMethod, VulnerabilityRating>();
        final var affectedIds = new LinkedHashSet<String>();

        for (final JsonNode vuln : csaf.path("vulnerabilities")) {
            final String cve = text(vuln.path("cve"));
            final String vulnText = note(vuln.path("notes"), "description");
            final String vulnTitle = text(vuln.path("title"));
            if (cve != null || vulnText != null) {
                if (!details.isEmpty()) {
                    details.append("\n\n");
                }
                details.append(cve != null ? "**" + cve + "**: " : "")
                        .append(vulnText != null ? vulnText : vulnTitle != null ? vulnTitle : "");
            }

            addCwe(vuln.path("cwe"), cwes);
            for (final JsonNode cwe : vuln.path("cwes")) { // CSAF 2.1
                addCwe(cwe, cwes);
            }

            for (final JsonNode remediation : vuln.path("remediations")) {
                final String remediationDetails = text(remediation.path("details"));
                if (remediationDetails != null) {
                    recommendations.add(remediationDetails.strip());
                }
            }

            for (final JsonNode score : vuln.path("scores")) {
                for (final String field : new String[] {"cvss_v2", "cvss_v3", "cvss_v4"}) {
                    final VulnerabilityRating rating = rating(score.path(field));
                    if (rating != null) {
                        bestRatingByMethod.merge(
                                rating.getMethod(), rating, (a, b) -> a.getScore() >= b.getScore() ? a : b);
                    }
                }
            }

            final JsonNode status = vuln.path("product_status");
            for (final String field : new String[] {"known_affected", "first_affected", "last_affected"}) {
                status.path(field).forEach(id -> affectedIds.add(id.asText()));
            }
        }

        if (!details.isEmpty()) {
            vulnBuilder.setDetail(details.toString());
        }
        if (!recommendations.isEmpty()) {
            vulnBuilder.setRecommendation(String.join("\n\n", recommendations));
        }
        vulnBuilder.addAllCwes(cwes).addAllRatings(bestRatingByMethod.values());

        final var componentByRef = new LinkedHashMap<String, Component>();
        final var affectsByRef = new LinkedHashMap<String, VulnerabilityAffects.Builder>();
        for (final String affectedId : affectedIds) {
            final Product product = productById.get(referencedIdByRelationshipId.getOrDefault(affectedId, affectedId));
            if (product == null) {
                LOGGER.debug("Unresolvable product ID {} in {}", affectedId, vulnBuilder.getId());
                continue;
            }

            final String cpe = text(product.helper().path("cpe"));
            final String purl = text(product.helper().path("purl"));
            final Component.Builder component = Component.newBuilder().setName(product.name());
            final String identity;
            if (cpe != null) {
                component.setCpe(cpe);
                identity = cpe;
            } else if (purl != null) {
                component.setPurl(purl);
                identity = purl;
            } else {
                continue;
            }

            final String bomRef =
                    UUID.nameUUIDFromBytes(identity.getBytes(UTF_8)).toString();
            componentByRef.computeIfAbsent(
                    bomRef, ref -> component.setBomRef(ref).build());

            final VulnerabilityAffectedVersions versions = affectedVersions(product);
            final VulnerabilityAffects.Builder affects = affectsByRef.computeIfAbsent(
                    bomRef, ref -> VulnerabilityAffects.newBuilder().setRef(ref));
            if (!affects.getVersionsList().contains(versions)) {
                affects.addVersions(versions);
            }
        }

        affectsByRef.values().forEach(affects -> vulnBuilder.addAffects(affects.build()));

        final Bom.Builder bom =
                Bom.newBuilder().addAllComponents(componentByRef.values()).addVulnerabilities(vulnBuilder.build());
        for (final JsonNode reference : document.path("references")) {
            final String url = text(reference.path("url"));
            if (url != null) {
                bom.addExternalReferences(ExternalReference.newBuilder().setUrl(url));
            }
        }
        return bom.build();
    }

    private static String advisoryId(JsonNode tracking) {
        for (final JsonNode alias : tracking.path("aliases")) {
            if (VDE_ID.matcher(alias.asText()).matches()) {
                return alias.asText().toUpperCase(Locale.ROOT);
            }
        }
        return tracking.path("id").asText();
    }

    private static Map<String, Product> indexProducts(JsonNode productTree) {
        final var productById = new HashMap<String, Product>();
        indexBranches(productTree.path("branches"), productById);
        for (final JsonNode fullProductName : productTree.path("full_product_names")) {
            productById.put(
                    fullProductName.path("product_id").asText(),
                    new Product(
                            fullProductName.path("name").asText(),
                            null,
                            null,
                            fullProductName.path("product_identification_helper")));
        }
        return productById;
    }

    private static void indexBranches(JsonNode branches, Map<String, Product> productById) {
        for (final JsonNode branch : branches) {
            final JsonNode product = branch.path("product");
            if (!product.isMissingNode()) {
                productById.put(
                        product.path("product_id").asText(),
                        new Product(
                                product.path("name").asText(),
                                text(branch.path("category")),
                                text(branch.path("name")),
                                product.path("product_identification_helper")));
            }
            indexBranches(branch.path("branches"), productById);
        }
    }

    private static VulnerabilityAffectedVersions affectedVersions(Product product) {
        final String version =
                product.branchName() != null ? product.branchName().strip() : "";
        if ("product_version".equals(product.category()) && !version.isEmpty()) {
            return VulnerabilityAffectedVersions.newBuilder()
                    .setVersion(version)
                    .build();
        }
        if ("product_version_range".equals(product.category()) && version.startsWith("vers:")) {
            // Some advisories append free text, e.g. "vers:semver/>=1.0.0|<4.10.0 (FW 30)".
            final String vers = version.split("\\s+", 2)[0];
            try {
                return VulnerabilityAffectedVersions.newBuilder()
                        .setRange(Vers.parse(vers).toString())
                        .build();
            } catch (RuntimeException e) {
                LOGGER.debug("Unparseable vers range '{}'; treating all versions as affected", version);
            }
        }
        // ponytail: no usable version (vls ranges, product-level entries) -> all versions, like JVN does.
        return VulnerabilityAffectedVersions.newBuilder().setRange(WILDCARD).build();
    }

    private static @Nullable VulnerabilityRating rating(JsonNode cvss) {
        if (cvss.isMissingNode() || !cvss.has("baseScore")) {
            return null;
        }
        final String version = cvss.path("version").asText("");
        final ScoreMethod method =
                switch (version) {
                    case "2.0" -> ScoreMethod.SCORE_METHOD_CVSSV2;
                    case "3.0" -> ScoreMethod.SCORE_METHOD_CVSSV3;
                    case "3.1" -> ScoreMethod.SCORE_METHOD_CVSSV31;
                    case "4.0" -> ScoreMethod.SCORE_METHOD_CVSSV4;
                    default -> ScoreMethod.SCORE_METHOD_OTHER;
                };
        final VulnerabilityRating.Builder rating = VulnerabilityRating.newBuilder()
                .setSource(SOURCE)
                .setMethod(method)
                .setScore(cvss.path("baseScore").asDouble())
                .setSeverity(severity(cvss.path("baseSeverity").asText("")));
        final String vector = text(cvss.path("vectorString"));
        if (vector != null) {
            rating.setVector(vector);
        }
        return rating.build();
    }

    private static Severity severity(String severity) {
        return switch (severity.toUpperCase(Locale.ROOT)) {
            case "CRITICAL" -> Severity.SEVERITY_CRITICAL;
            case "HIGH" -> Severity.SEVERITY_HIGH;
            case "MEDIUM" -> Severity.SEVERITY_MEDIUM;
            case "LOW" -> Severity.SEVERITY_LOW;
            case "NONE" -> Severity.SEVERITY_NONE;
            default -> Severity.SEVERITY_UNKNOWN;
        };
    }

    private static void addCwe(JsonNode cwe, Set<Integer> cwes) {
        final String id = text(cwe.path("id"));
        if (id != null && id.toUpperCase(Locale.ROOT).startsWith("CWE-")) {
            try {
                cwes.add(Integer.parseInt(id.substring(4)));
            } catch (NumberFormatException e) {
                LOGGER.debug("Ignoring invalid CWE ID {}", id);
            }
        }
    }

    private static @Nullable String note(JsonNode notes, String category) {
        for (final JsonNode note : notes) {
            if (category.equals(note.path("category").asText())) {
                return text(note.path("text"));
            }
        }
        return null;
    }

    private static @Nullable Instant instant(JsonNode node) {
        final String value = text(node);
        try {
            return value != null ? Instant.parse(value) : null;
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static @Nullable String text(JsonNode node) {
        final String value = node.isValueNode() ? node.asText() : null;
        return value == null || value.isBlank() ? null : value;
    }
}
