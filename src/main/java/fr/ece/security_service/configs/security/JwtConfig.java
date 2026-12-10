package fr.ece.security_service.configs.security;

import java.util.ArrayList;
import java.util.List;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimNames;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtDecoders;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.util.StringUtils;

/**
 * Decodeur JWT du Resource Server (R29, KCB-001/002/003/011/012). La signature est verifiee via le
 * jeu de cles JWKS (mis en cache par le client JOSE sous-jacent, renouvele par rotation de cles) ;
 * les validations locales couvrent l'horodatage ({@code exp}/{@code nbf} avec tolerance d'horloge
 * configurable), l'emetteur ({@code iss} exact, obligatoire) et les audiences ({@code aud}
 * obligatoire, tolere en chaine simple ou liste). Aucun algorithme non signe n'est accepte et un
 * token etranger au realm (ex. Google) est rejete par l'emetteur strict (KCB-011).
 */
@Configuration
@EnableConfigurationProperties(JwtProperties.class)
public class JwtConfig {

  @Bean
  JwtDecoder jwtDecoder(JwtProperties properties) {
    String issuerUri = properties.issuerUri();
    String jwkSetUri = properties.jwkSetUri();

    if (!StringUtils.hasText(issuerUri)) {
      throw new IllegalStateException(
          "Configuration JWT incomplete : security.jwt.issuer-uri est obligatoire (KCB-003)");
    }
    List<String> expectedAudiences =
        properties.audiences().stream().filter(StringUtils::hasText).toList();
    if (expectedAudiences.isEmpty()) {
      throw new IllegalStateException(
          "Configuration JWT incomplete : security.jwt.audiences ne peut pas etre vide (KCB-003)");
    }

    NimbusJwtDecoder decoder;
    if (StringUtils.hasText(jwkSetUri)) {
      decoder = NimbusJwtDecoder.withJwkSetUri(jwkSetUri).build();
    } else {
      decoder = (NimbusJwtDecoder) JwtDecoders.fromIssuerLocation(issuerUri);
    }

    List<OAuth2TokenValidator<Jwt>> validators = new ArrayList<>();
    validators.add(new JwtTimestampValidator(properties.clockSkew()));
    validators.add(issuerValidator(issuerUri));
    validators.add(audienceValidator(expectedAudiences));

    decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(validators));
    return decoder;
  }

  /**
   * Convertisseur JWT → authentication : conserve les autorités standard ({@code scope}/{@code
   * scp}) et ajoute les rôles realm Keycloak ({@code realm_access.roles}) comme autorités, pour les
   * {@code @PreAuthorize} des endpoints (INTEGRATION_KEYCLOAK.md §4.3).
   */
  @Bean
  JwtAuthenticationConverter jwtAuthenticationConverter() {
    JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
    converter.setJwtGrantedAuthoritiesConverter(new KeycloakJwtGrantedAuthoritiesConverter());
    return converter;
  }

  private static OAuth2TokenValidator<Jwt> issuerValidator(String issuerUri) {
    return jwt ->
        jwt.getIssuer() != null && issuerUri.equals(jwt.getIssuer().toString())
            ? OAuth2TokenValidatorResult.success()
            : OAuth2TokenValidatorResult.failure(
                new OAuth2Error("invalid_token", "Emetteur JWT invalide", null));
  }

  /** Tolere {@code aud} en chaine simple ou en liste (KCB-003). */
  private static OAuth2TokenValidator<Jwt> audienceValidator(List<String> expectedAudiences) {
    return jwt -> {
      Object claim = jwt.getClaim(JwtClaimNames.AUD);
      boolean match =
          claim instanceof String single
              ? expectedAudiences.contains(single)
              : claim instanceof List<?> list
                  && list.stream()
                      .filter(String.class::isInstance)
                      .map(String.class::cast)
                      .anyMatch(expectedAudiences::contains);
      return match
          ? OAuth2TokenValidatorResult.success()
          : OAuth2TokenValidatorResult.failure(
              new OAuth2Error("invalid_token", "Audience JWT invalide", null));
    };
  }
}
