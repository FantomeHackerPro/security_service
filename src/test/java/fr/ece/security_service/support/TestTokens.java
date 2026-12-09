package fr.ece.security_service.support;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;

/**
 * Utilitaires de test pour le contrat JWT commun (KCB) : generation de bi-cles RSA, publication
 * JWKS simulee et signature de tokens RS256 avec les claims du mapping ASPEN.
 */
public final class TestTokens {

  /** Issuer du realm de test (aligné sur le realm {@code aspen} des environnements). */
  public static final String ISSUER = "https://keycloak.test/realms/aspen";

  /** Audience dediee du Security Service ({@code OPEN-SEC-07}, PO-1). */
  public static final String AUDIENCE = "security-service";

  private static final String KEY_ID = "test-key-1";

  private TestTokens() {}

  public static KeyPair generateKeyPair() {
    try {
      KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
      generator.initialize(2048);
      return generator.generateKeyPair();
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  /** Jeu de cles JWKS publiant les cles publiques des couples fournis (rotation possible). */
  public static String jwksJson(List<KeyPair> keyPairs) {
    List<JWK> keys =
        keyPairs.stream()
            .map(
                pair ->
                    new RSAKey.Builder((RSAPublicKey) pair.getPublic())
                        .keyID(KEY_ID)
                        .algorithm(JWSAlgorithm.RS256)
                        .build()
                        .toPublicJWK())
            .map(JWK.class::cast)
            .toList();
    return new JWKSet(keys).toString();
  }

  /** Claims par defaut conformes au mapping commun (sous-ensemble representative). */
  public static JWTClaimsSet.Builder defaultClaims() {
    Instant now = Instant.now();
    return new JWTClaimsSet.Builder()
        .issuer(ISSUER)
        .subject("user-1")
        .audience(AUDIENCE)
        .issueTime(Date.from(now))
        .expirationTime(Date.from(now.plusSeconds(300)))
        .claim("azp", "project-management")
        .claim("account_status", "ACTIVE")
        .claim("email", "user@example.com")
        .claim("preferred_username", "user1")
        .claim("realm_access", Map.of("roles", List.of("user")));
  }

  public static String signToken(KeyPair keyPair, JWTClaimsSet claims) throws JOSEException {
    return signToken(keyPair, KEY_ID, claims);
  }

  public static String signToken(KeyPair keyPair, String keyId, JWTClaimsSet claims)
      throws JOSEException {
    SignedJWT jwt =
        new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(keyId).build(), claims);
    jwt.sign(new RSASSASigner(keyPair.getPrivate()));
    return jwt.serialize();
  }
}
