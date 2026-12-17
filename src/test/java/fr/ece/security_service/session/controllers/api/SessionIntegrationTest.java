package fr.ece.security_service.session.controllers.api;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static com.github.tomakehurst.wiremock.core.WireMockConfiguration.wireMockConfig;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.WireMock;
import fr.ece.security_service.support.AbstractIntegrationTest;
import fr.ece.security_service.support.TestTokens;
import java.security.KeyPair;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/**
 * SEC-S01: {@code GET/DELETE /api/v1/security/sessions}. Le sujet est derive du token valide;
 * l'acces aux sessions est delegue a Keycloak Admin (WireMock), indisponibilite traduite en 503,
 * tout token absent rejete en 401.
 */
@AutoConfigureMockMvc
class SessionIntegrationTest extends AbstractIntegrationTest {

  private static final String JWKS_PATH = "/realms/aspen/protocol/openid-connect/certs";
  private static final String TOKEN_PATH = "/realms/aspen/protocol/openid-connect/token";
  private static final String SESSIONS_BASE = "/api/v1/security/sessions";
  private static final String SUBJECT = "kc-sub-fictif";

  private static final WireMockServer JWKS_SERVER =
      new WireMockServer(wireMockConfig().dynamicPort());
  private static final WireMockServer KEYCLOAK = new WireMockServer(wireMockConfig().dynamicPort());
  private static final KeyPair KEY_PAIR = TestTokens.generateKeyPair();

  static {
    JWKS_SERVER.start();
    JWKS_SERVER.stubFor(
        WireMock.get(urlEqualTo(JWKS_PATH))
            .willReturn(okJson(TestTokens.jwksJson(List.of(KEY_PAIR)))));
    KEYCLOAK.start();
  }

  @DynamicPropertySource
  static void properties(DynamicPropertyRegistry registry) {
    registry.add("security.jwt.issuer-uri", () -> TestTokens.ISSUER);
    registry.add("security.jwt.jwk-set-uri", () -> JWKS_SERVER.baseUrl() + JWKS_PATH);
    registry.add("security.jwt.audiences", () -> List.of(TestTokens.AUDIENCE));
    registry.add("security.keycloak.admin.base-url", () -> KEYCLOAK.baseUrl());
    registry.add("security.keycloak.admin.token-uri", () -> KEYCLOAK.baseUrl() + TOKEN_PATH);
    registry.add("security.keycloak.admin.realm", () -> "aspen");
    registry.add("security.keycloak.admin.client-id", () -> "aspen-security-service");
    registry.add("security.keycloak.admin.client-secret", () -> "test-secret");
  }

  @Autowired private MockMvc mockMvc;

  @BeforeEach
  void resetKeycloak() {
    KEYCLOAK.resetAll();
    KEYCLOAK.stubFor(
        WireMock.post(urlEqualTo(TOKEN_PATH))
            .willReturn(okJson("{\"access_token\":\"admin-token\",\"expires_in\":300}")));
  }

  private static String bearer() throws Exception {
    return TestTokens.signToken(KEY_PAIR, TestTokens.defaultClaims().subject(SUBJECT).build());
  }

  @Test
  void listsCurrentUserSessions() throws Exception {
    KEYCLOAK.stubFor(
        WireMock.get(urlEqualTo("/admin/realms/aspen/users/" + SUBJECT + "/sessions"))
            .willReturn(
                okJson(
                    "[{\"id\":\"s-1\",\"ipAddress\":\"10.0.0.1\",\"start\":1735686000000,"
                        + "\"lastAccess\":1735689600000}]")));

    mockMvc
        .perform(get(SESSIONS_BASE).header("Authorization", "Bearer " + bearer()))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$[0].id").value("s-1"))
        .andExpect(jsonPath("$[0].ipAddress").value("10.0.0.1"));
  }

  @Test
  void logoutDelegatesToKeycloak() throws Exception {
    KEYCLOAK.stubFor(
        WireMock.post(urlEqualTo("/admin/realms/aspen/users/" + SUBJECT + "/logout"))
            .willReturn(aResponse().withStatus(204)));

    mockMvc
        .perform(delete(SESSIONS_BASE).header("Authorization", "Bearer " + bearer()))
        .andExpect(status().isNoContent());

    KEYCLOAK.verify(
        postRequestedFor(urlEqualTo("/admin/realms/aspen/users/" + SUBJECT + "/logout")));
  }

  @Test
  void returns503WhenKeycloakUnavailable() throws Exception {
    KEYCLOAK.stubFor(
        WireMock.get(urlEqualTo("/admin/realms/aspen/users/" + SUBJECT + "/sessions"))
            .willReturn(aResponse().withStatus(500)));

    mockMvc
        .perform(get(SESSIONS_BASE).header("Authorization", "Bearer " + bearer()))
        .andExpect(status().isServiceUnavailable())
        .andExpect(jsonPath("$.code").value("SERVICE_UNAVAILABLE"));
  }

  @Test
  void rejectsMissingToken() throws Exception {
    mockMvc
        .perform(get(SESSIONS_BASE))
        .andExpect(status().isUnauthorized())
        .andExpect(jsonPath("$.code").value("UNAUTHENTICATED"));
  }
}
