package fr.ece.security_service.configs.security;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;
import org.springframework.util.StringUtils;

/**
 * Convertisseur d'autorites pour les JWT Keycloak (INTEGRATION_KEYCLOAK.md §4.3). Conserve le
 * comportement standard (claims {@code scope}/{@code scp} → autorités {@code SCOPE_*}) et ajoute
 * les roles realm Keycloak ({@code realm_access.roles}) tels quels, afin que {@code
 * hasAuthority('security.role.read')} fonctionne avec un token Keycloak. Les roles techniques realm
 * ne sont <b>pas</b> les permissions metier ASPEN : ils ne font qu'ouvrir les endpoints d'API ; la
 * decision metier reste l'apanage du module {@code decision}.
 */
public class KeycloakJwtGrantedAuthoritiesConverter
    implements Converter<Jwt, Collection<GrantedAuthority>> {

  private final JwtGrantedAuthoritiesConverter defaultConverter =
      new JwtGrantedAuthoritiesConverter();

  @Override
  public Collection<GrantedAuthority> convert(Jwt jwt) {
    Collection<GrantedAuthority> authorities = new ArrayList<>(defaultConverter.convert(jwt));
    Object realmAccess = jwt.getClaim(JwtClaimMapping.REALM_ACCESS_CLAIM);
    if (realmAccess instanceof Map<?, ?> map
        && map.get(JwtClaimMapping.REALM_ROLES_CLAIM) instanceof List<?> roles) {
      roles.stream()
          .filter(String.class::isInstance)
          .map(String.class::cast)
          .filter(StringUtils::hasText)
          .map(SimpleGrantedAuthority::new)
          .forEach(authorities::add);
    }
    return authorities;
  }
}
