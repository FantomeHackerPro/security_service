package fr.ece.security_service.configs.security;

import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static com.github.tomakehurst.wiremock.core.WireMockConfiguration.wireMockConfig;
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
 * Test de bout en bout du Resource Server: de vrais JWT signes RS256 traversent la chaine de
 * filtres Spring Security contre un JWKS WireMock. Un token valide est authentifie (403 metier
 * ensuite); tout token non verifiable est rejete en 401 JSON.
 */
@AutoConfigureMockMvc
class JwtBearerIntegrationTest extends AbstractIntegrationTest {

  private static final String JWKS_PATH = "/realms/aspen/protocol/openid-connect/certs";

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
    registry.add("security.jwt.clock-skew", () -> "PT30S");
  }

  @Autowired private MockMvc mockMvc;

  private String bearer() throws Exception {
    return "Bearer " + TestTokens.signToken(KEY_PAIR, TestTokens.defaultClaims().build());
  }

  @Test
  void validJwtIsAuthenticated() throws Exception {
    // Token valide: authentification OK, puis 403 metier (autorite test.read absente).
    mockMvc
        .perform(get("/test/protected").header("Authorization", bearer()))
        .andExpect(status().isForbidden())
        .andExpect(jsonPath("$.code").value("FORBIDDEN"));
  }

  @Test
  void tokenWithInvalidSignatureReturns401() throws Exception {
    String token =
        "Bearer "
            + TestTokens.signToken(
                TestTokens.generateKeyPair(), TestTokens.defaultClaims().build());
    mockMvc
        .perform(get("/test/protected").header("Authorization", token))
        .andExpect(status().isUnauthorized())
        .andExpect(jsonPath("$.code").value("UNAUTHENTICATED"));
  }

  @Test
  void expiredTokenReturns401() throws Exception {
    var claims =
        TestTokens.defaultClaims()
            .issueTime(java.util.Date.from(java.time.Instant.now().minusSeconds(600)))
            .expirationTime(java.util.Date.from(java.time.Instant.now().minusSeconds(300)))
            .build();
    String token = "Bearer " + TestTokens.signToken(KEY_PAIR, claims);
    mockMvc
        .perform(get("/test/protected").header("Authorization", token))
        .andExpect(status().isUnauthorized());
  }

  @Test
  void wrongAudienceReturns401() throws Exception {
    var claims = TestTokens.defaultClaims().audience("autre-api").build();
    String token = "Bearer " + TestTokens.signToken(KEY_PAIR, claims);
    mockMvc
        .perform(get("/test/protected").header("Authorization", token))
        .andExpect(status().isUnauthorized());
  }

  @Test
  void googleIssuerTokenReturns401() throws Exception {
    // un JWT etranger au realm aspen (ex. Google) est rejete.
    var claims =
        TestTokens.defaultClaims()
            .issuer("https://accounts.google.com")
            .audience("google-client")
            .build();
    String token = "Bearer " + TestTokens.signToken(KEY_PAIR, claims);
    mockMvc
        .perform(get("/test/protected").header("Authorization", token))
        .andExpect(status().isUnauthorized());
  }

  @Test
  void permissionsClaimGrantsAuthorities() throws Exception {
    // Le claim `permissions` porte les codes de permission et alimente les autorites Spring.
    var claims =
        TestTokens.defaultClaims().claim("permissions", java.util.List.of("test.read")).build();
    String token = "Bearer " + TestTokens.signToken(KEY_PAIR, claims);
    mockMvc
        .perform(get("/test/protected").header("Authorization", token))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.status").value("ok"));
  }

  @Test
  void realmRolesDoNotGrantAuthorities() throws Exception {
    // Les roles du realm Keycloak ne sont pas convertis en autorites: le endpoint reste refuse.
    var claims =
        TestTokens.defaultClaims()
            .claim("realm_access", java.util.Map.of("roles", java.util.List.of("test.read")))
            .build();
    String token = "Bearer " + TestTokens.signToken(KEY_PAIR, claims);
    mockMvc
        .perform(get("/test/protected").header("Authorization", token))
        .andExpect(status().isForbidden());
  }

  @Test
  void malformedTokenReturns401() throws Exception {
    mockMvc
        .perform(get("/test/protected").header("Authorization", "Bearer pas-un-jwt"))
        .andExpect(status().isUnauthorized())
        .andExpect(jsonPath("$.code").value("UNAUTHENTICATED"));
  }
}
