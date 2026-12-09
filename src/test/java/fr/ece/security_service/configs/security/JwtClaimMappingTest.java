package fr.ece.security_service.configs.security;

import static org.assertj.core.api.Assertions.assertThat;

import fr.ece.security_service.configs.DecisionProperties;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;

/** Tests unitaires du mapping commun des claims (KCB-004, PO-2). */
class JwtClaimMappingTest {

  private final JwtClaimMapping mapping = new JwtClaimMapping(new DecisionProperties(null, null));

  private Jwt jwt() {
    return Jwt.withTokenValue("token")
        .header("alg", "RS256")
        .issuer("https://keycloak.test/realms/aspen")
        .subject("user-42")
        .claim("aud", List.of("security-service"))
        .claim("azp", "project-management")
        .claim("account_status", "ACTIVE")
        .claim("email", "user@example.com")
        .claim("preferred_username", "user42")
        .claim("realm_access", Map.of("roles", List.of("user", "admin")))
        .build();
  }

  @Test
  void extractsSubjectAsActorId() {
    assertThat(mapping.subject(jwt())).isEqualTo("user-42");
  }

  @Test
  void extractsClientServiceFromAzp() {
    assertThat(mapping.clientService(jwt())).isEqualTo("project-management");
  }

  @Test
  void fallsBackToClientIdWhenAzpAbsent() {
    Jwt jwt =
        Jwt.withTokenValue("token")
            .header("alg", "RS256")
            .claim("client_id", "identity-service")
            .build();
    assertThat(mapping.clientService(jwt)).isEqualTo("identity-service");
  }

  @Test
  void extractsAccountStatus() {
    assertThat(mapping.accountStatus(jwt())).isEqualTo("ACTIVE");
  }

  @Test
  void extractsProfileClaims() {
    Jwt jwt = jwt();
    assertThat(mapping.email(jwt)).isEqualTo("user@example.com");
    assertThat(mapping.username(jwt)).isEqualTo("user42");
    assertThat(mapping.realmRoles(jwt)).containsExactly("user", "admin");
  }

  @Test
  void returnsEmptyOnNullJwt() {
    assertThat(mapping.subject(null)).isNull();
    assertThat(mapping.clientService(null)).isNull();
    assertThat(mapping.accountStatus(null)).isNull();
    assertThat(mapping.email(null)).isNull();
    assertThat(mapping.username(null)).isNull();
    assertThat(mapping.realmRoles(null)).isEmpty();
  }
}
