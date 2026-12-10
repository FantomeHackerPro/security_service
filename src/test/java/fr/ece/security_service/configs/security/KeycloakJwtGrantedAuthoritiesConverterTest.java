package fr.ece.security_service.configs.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;

/** Tests unitaires du convertisseur d'autorites Keycloak (realm_access.roles + scope/scp). */
class KeycloakJwtGrantedAuthoritiesConverterTest {

  private final KeycloakJwtGrantedAuthoritiesConverter converter =
      new KeycloakJwtGrantedAuthoritiesConverter();

  private Jwt jwtWithClaims(Map<String, Object> claims) {
    Jwt.Builder builder = Jwt.withTokenValue("token").header("alg", "RS256");
    claims.forEach(builder::claim);
    return builder.build();
  }

  @Test
  void mapsRealmAccessRolesToAuthorities() {
    Jwt jwt =
        jwtWithClaims(
            Map.of("realm_access", Map.of("roles", List.of("security.role.read", "aspen_user"))));
    assertThat(converter.convert(jwt))
        .containsExactlyInAnyOrder(
            new SimpleGrantedAuthority("security.role.read"),
            new SimpleGrantedAuthority("aspen_user"));
  }

  @Test
  void keepsScopeAuthoritiesWithPrefix() {
    Jwt jwt = jwtWithClaims(Map.of("scope", "openid profile"));
    assertThat(converter.convert(jwt)).contains(new SimpleGrantedAuthority("SCOPE_openid"));
  }

  @Test
  void returnsEmptyWhenNoRolesClaim() {
    Jwt jwt = jwtWithClaims(Map.of());
    assertThat(converter.convert(jwt)).isEmpty();
  }
}
