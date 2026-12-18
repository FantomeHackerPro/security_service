package fr.ece.security_service.configs.security;

import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.getRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static com.github.tomakehurst.wiremock.core.WireMockConfiguration.wireMockConfig;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.nimbusds.jwt.JWTClaimsSet;
import fr.ece.security_service.support.TestTokens;
import java.security.KeyPair;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;

/**
 * Tests du decodeur JWT contre un JWKS mocke (WireMock): signature, issuer, audience, expiration,
 * rotation de cles, indisponibilite JWKS et rejet d'un token etranger (type Google) — /
 * 003/011/012.
 */
class JwtDecoderTest {

  private static final String JWKS_PATH = "/realms/aspen/protocol/openid-connect/certs";

  private WireMockServer wireMock;
  private KeyPair keyPair;

  @BeforeEach
  void setUp() {
    wireMock = new WireMockServer(wireMockConfig().dynamicPort());
    wireMock.start();
    keyPair = TestTokens.generateKeyPair();
    serveJwks(List.of(keyPair));
  }

  @AfterEach
  void tearDown() {
    wireMock.stop();
  }

  private void serveJwks(List<KeyPair> keys) {
    wireMock.stubFor(get(urlEqualTo(JWKS_PATH)).willReturn(okJson(TestTokens.jwksJson(keys))));
  }

  private JwtDecoder decoder() {
    JwtProperties properties =
        new JwtProperties(
            TestTokens.ISSUER,
            wireMock.baseUrl() + JWKS_PATH,
            List.of(TestTokens.AUDIENCE),
            Duration.ofSeconds(30),
            "permissions");
    return new JwtConfig().jwtDecoder(properties);
  }

  private String validToken() throws Exception {
    return TestTokens.signToken(keyPair, TestTokens.defaultClaims().build());
  }

  @Test
  void acceptsValidToken() throws Exception {
    Jwt jwt = decoder().decode(validToken());
    assertThat(jwt.getSubject()).isEqualTo("user-1");
    assertThat(jwt.getIssuer().toString()).isEqualTo(TestTokens.ISSUER);
    assertThat(jwt.getClaimAsStringList("aud")).contains(TestTokens.AUDIENCE);
  }

  @Test
  void rejectsTokenWithInvalidSignature() throws Exception {
    KeyPair other = TestTokens.generateKeyPair();
    String token = TestTokens.signToken(other, TestTokens.defaultClaims().build());
    assertThatThrownBy(() -> decoder().decode(token)).isInstanceOf(JwtException.class);
  }

  @Test
  void rejectsTokenSignedByUnknownKeyId() throws Exception {
    String token = TestTokens.signToken(keyPair, "unknown-kid", TestTokens.defaultClaims().build());
    assertThatThrownBy(() -> decoder().decode(token)).isInstanceOf(JwtException.class);
  }

  @Test
  void rejectsTokenWithWrongIssuer() throws Exception {
    JWTClaimsSet claims =
        TestTokens.defaultClaims().issuer("https://keycloak.test/realms/autre").build();
    String token = TestTokens.signToken(keyPair, claims);
    assertThatThrownBy(() -> decoder().decode(token)).isInstanceOf(JwtException.class);
  }

  @Test
  void rejectsTokenWithWrongAudience() throws Exception {
    JWTClaimsSet claims = TestTokens.defaultClaims().audience("autre-api").build();
    String token = TestTokens.signToken(keyPair, claims);
    assertThatThrownBy(() -> decoder().decode(token)).isInstanceOf(JwtException.class);
  }

  @Test
  void rejectsExpiredToken() throws Exception {
    Instant now = Instant.now();
    JWTClaimsSet claims =
        TestTokens.defaultClaims()
            .issueTime(Date.from(now.minusSeconds(600)))
            .expirationTime(Date.from(now.minusSeconds(300)))
            .build();
    String token = TestTokens.signToken(keyPair, claims);
    assertThatThrownBy(() -> decoder().decode(token)).isInstanceOf(JwtException.class);
  }

  @Test
  void rejectsMalformedToken() {
    assertThatThrownBy(() -> decoder().decode("not-a-jwt")).isInstanceOf(JwtException.class);
  }

  @Test
  void rejectsForeignIssuerTokenLikeGoogle() throws Exception {
    // un token Google (issuer et audience etrangers au realm aspen) est rejete.
    JWTClaimsSet claims =
        TestTokens.defaultClaims()
            .issuer("https://accounts.google.com")
            .audience("google-client-id")
            .build();
    String token = TestTokens.signToken(keyPair, claims);
    assertThatThrownBy(() -> decoder().decode(token)).isInstanceOf(JwtException.class);
  }

  @Test
  void acceptsTokenSignedByRotatedKey() throws Exception {
    // JWKS publie deux cles (rotation): un token signe par la nouvelle cle est accepte.
    KeyPair previous = TestTokens.generateKeyPair();
    KeyPair rotated = TestTokens.generateKeyPair();
    serveJwks(List.of(previous, rotated));
    Jwt jwt = decoder().decode(TestTokens.signToken(rotated, TestTokens.defaultClaims().build()));
    assertThat(jwt.getSubject()).isEqualTo("user-1");
  }

  @Test
  void cachesJwksAcrossDecodes() throws Exception {
    // /: les cles sont mises en cache, pas rechargees a chaque requete.
    JwtDecoder decoder = decoder();
    decoder.decode(validToken());
    decoder.decode(validToken());
    decoder.decode(validToken());
    assertThat(wireMock.findAll(getRequestedFor(urlEqualTo(JWKS_PATH))).size()).isEqualTo(1);
  }

  @Test
  void rejectsTokenWhenJwksUnavailable() {
    // JWKS injoignable : rejet (fail closed), jamais d'acceptation par defaut.
    JwtProperties properties =
        new JwtProperties(
            TestTokens.ISSUER,
            "http://127.0.0.1:9" + JWKS_PATH,
            List.of(TestTokens.AUDIENCE),
            Duration.ofSeconds(30),
            "permissions");
    JwtDecoder decoder = new JwtConfig().jwtDecoder(properties);
    assertThatThrownBy(() -> decoder.decode("header.payload.signature"))
        .isInstanceOf(JwtException.class);
  }

  @Test
  void failsFastWhenIssuerMissing() {
    JwtProperties properties =
        new JwtProperties(
            "", "http://localhost/jwks", List.of("aud"), Duration.ofSeconds(30), "permissions");
    org.assertj.core.api.Assertions.assertThatThrownBy(() -> new JwtConfig().jwtDecoder(properties))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("issuer-uri");
  }

  @Test
  void failsFastWhenAudiencesEmpty() {
    JwtProperties properties =
        new JwtProperties(
            TestTokens.ISSUER,
            "http://localhost/jwks",
            List.of(),
            Duration.ofSeconds(30),
            "permissions");
    org.assertj.core.api.Assertions.assertThatThrownBy(() -> new JwtConfig().jwtDecoder(properties))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("audiences");
  }
}
