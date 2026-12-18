package fr.ece.security_service.context.controllers.api;

import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static com.github.tomakehurst.wiremock.core.WireMockConfiguration.wireMockConfig;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.hasItems;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.WireMock;
import fr.ece.security_service.support.AbstractIntegrationTest;
import fr.ece.security_service.support.TestTokens;
import java.security.KeyPair;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/**
 * SEC-T02 (SEC-M02/M03) : le contrat de contexte courant {@code GET /api/v1/security/me} renvoie le
 * sujet, l'emetteur et les autorites d'un token valide, sans jamais exposer le token brut ; tout
 * token absent ou non verifiable est rejete en 401 JSON.
 */
@AutoConfigureMockMvc
class AuthenticatedContextIntegrationTest extends AbstractIntegrationTest {

  private static final String JWKS_PATH = "/realms/aspen/protocol/openid-connect/certs";
  private static final String ME = "/api/v1/security/me";

  private static final WireMockServer WIREMOCK = new WireMockServer(wireMockConfig().dynamicPort());
  private static final KeyPair KEY_PAIR = TestTokens.generateKeyPair();

  static {
    WIREMOCK.start();
    WIREMOCK.stubFor(
        WireMock.get(urlEqualTo(JWKS_PATH))
            .willReturn(okJson(TestTokens.jwksJson(List.of(KEY_PAIR)))));
  }

  @DynamicPropertySource
  static void jwtProperties(DynamicPropertyRegistry registry) {
    registry.add("security.jwt.issuer-uri", () -> TestTokens.ISSUER);
    registry.add("security.jwt.jwk-set-uri", () -> WIREMOCK.baseUrl() + JWKS_PATH);
    registry.add("security.jwt.audiences", () -> List.of(TestTokens.AUDIENCE));
  }

  @Autowired private MockMvc mockMvc;

  @Test
  void returnsCurrentContextForValidTokenWithoutExposingRawToken() throws Exception {
    var claims =
        TestTokens.defaultClaims()
            .subject("kc-sub-fictif")
            .claim("permissions", List.of("security.role.read", "security.policy.read"))
            .build();
    String token = TestTokens.signToken(KEY_PAIR, claims);

    mockMvc
        .perform(get(ME).header("Authorization", "Bearer " + token))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.subject").value("kc-sub-fictif"))
        .andExpect(jsonPath("$.issuer").value(TestTokens.ISSUER))
        .andExpect(
            jsonPath("$.authorities").value(hasItems("security.role.read", "security.policy.read")))
        .andExpect(
            result -> assertThat(result.getResponse().getContentAsString()).doesNotContain(token));
  }

  @Test
  void rejectsMissingToken() throws Exception {
    mockMvc
        .perform(get(ME))
        .andExpect(status().isUnauthorized())
        .andExpect(jsonPath("$.code").value("UNAUTHENTICATED"));
  }

  @Test
  void rejectsTokenWithInvalidSignature() throws Exception {
    String token =
        TestTokens.signToken(TestTokens.generateKeyPair(), TestTokens.defaultClaims().build());
    mockMvc
        .perform(get(ME).header("Authorization", "Bearer " + token))
        .andExpect(status().isUnauthorized());
  }
}
