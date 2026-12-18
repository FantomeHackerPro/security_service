package fr.ece.security_service.configs.security;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;
import org.springframework.util.StringUtils;

/**
 * Convertisseur d'autorites pour les JWT : conserve les autorites standard ({@code scope}/{@code
 * scp} → {@code SCOPE_*}) et ajoute les codes du claim configure (par defaut {@code permissions}),
 * emis par Keycloak via un protocol mapper, comme autorites telles quelles pour les
 * {@code @PreAuthorize}. Les roles du realm ({@code realm_access.roles}) ne sont pas convertis.
 */
public class JwtPermissionsAuthoritiesConverter
    implements Converter<Jwt, Collection<GrantedAuthority>> {

  private final JwtGrantedAuthoritiesConverter defaultConverter =
      new JwtGrantedAuthoritiesConverter();
  private final String permissionsClaim;

  public JwtPermissionsAuthoritiesConverter(String permissionsClaim) {
    this.permissionsClaim = permissionsClaim;
  }

  @Override
  public Collection<GrantedAuthority> convert(Jwt jwt) {
    Collection<GrantedAuthority> authorities = new ArrayList<>(defaultConverter.convert(jwt));
    Object claim = jwt.getClaim(permissionsClaim);
    if (claim instanceof List<?> permissions) {
      permissions.stream()
          .filter(String.class::isInstance)
          .map(String.class::cast)
          .filter(StringUtils::hasText)
          .map(SimpleGrantedAuthority::new)
          .forEach(authorities::add);
    } else if (claim instanceof String permission && StringUtils.hasText(permission)) {
      authorities.add(new SimpleGrantedAuthority(permission));
    }
    return authorities;
  }
}
