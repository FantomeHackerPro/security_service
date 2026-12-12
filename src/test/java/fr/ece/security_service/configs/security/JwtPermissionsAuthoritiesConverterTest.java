package fr.ece.security_service.configs.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;

class JwtPermissionsAuthoritiesConverterTest {

  private final JwtPermissionsAuthoritiesConverter converter =
      new JwtPermissionsAuthoritiesConverter("permissions");

  private Jwt jwtWithPermissions(Object permissionsClaim) {
    var builder = Jwt.withTokenValue("token").header("alg", "RS256").claim("sub", "user-1");
    if (permissionsClaim != null) {
      builder.claim("permissions", permissionsClaim);
    }
    return builder.build();
  }

  @Test
  void permissionsClaimValuesBecomeAuthorities() {
    Jwt jwt = jwtWithPermissions(List.of("security.role.read", "security.role.write"));
    assertThat(converter.convert(jwt))
        .extracting(GrantedAuthority::getAuthority)
        .containsExactlyInAnyOrder("security.role.read", "security.role.write");
  }

  @Test
  void scopeClaimStillMapsToScopeAuthorities() {
    Jwt jwt =
        Jwt.withTokenValue("token")
            .header("alg", "RS256")
            .claim("scope", "openid profile")
            .claim("permissions", List.of("test.read"))
            .build();
    assertThat(converter.convert(jwt))
        .extracting(GrantedAuthority::getAuthority)
        .containsExactlyInAnyOrder("SCOPE_openid", "SCOPE_profile", "test.read");
  }

  @Test
  void scalarStringClaimValueBecomesAuthority() {
    assertThat(converter.convert(jwtWithPermissions("security.role.read")))
        .extracting(GrantedAuthority::getAuthority)
        .containsExactly("security.role.read");
  }

  @Test
  void absentOrMalformedClaimIsIgnored() {
    assertThat(converter.convert(jwtWithPermissions(null))).isEmpty();
    assertThat(converter.convert(jwtWithPermissions(123))).isEmpty();
    assertThat(converter.convert(jwtWithPermissions(List.of(1, "", "  ", "ok"))))
        .extracting(GrantedAuthority::getAuthority)
        .containsExactly("ok");
  }

  @Test
  void configurableClaimNameIsHonored() {
    var custom = new JwtPermissionsAuthoritiesConverter("droits");
    Jwt jwt =
        Jwt.withTokenValue("token").header("alg", "RS256").claim("droits", List.of("x.y")).build();
    assertThat(custom.convert(jwt))
        .extracting(GrantedAuthority::getAuthority)
        .containsExactly("x.y");
  }
}
