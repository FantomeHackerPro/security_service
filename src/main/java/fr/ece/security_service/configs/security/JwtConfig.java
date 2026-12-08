package fr.ece.security_service.configs.security;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimNames;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtDecoders;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.util.StringUtils;

/**
 * Decodeur JWT du Resource Server (R29). La signature est verifiee via le jeu de cles ; les
 * validations locales couvrent l'horodatage ({@code exp}/{@code nbf}), l'emetteur ({@code iss}
 * lorsque configure) et les audiences ({@code aud} lorsque configurees). Aucun algorithme non signe
 * n'est accepte.
 */
@Configuration
@EnableConfigurationProperties(JwtProperties.class)
public class JwtConfig {

  @Bean
  JwtDecoder jwtDecoder(JwtProperties properties) {
    String issuerUri = properties.issuerUri();
    String jwkSetUri = properties.jwkSetUri();

    NimbusJwtDecoder decoder;
    if (StringUtils.hasText(jwkSetUri)) {
      decoder = NimbusJwtDecoder.withJwkSetUri(jwkSetUri).build();
    } else if (StringUtils.hasText(issuerUri)) {
      decoder = (NimbusJwtDecoder) JwtDecoders.fromIssuerLocation(issuerUri);
    } else {
      throw new IllegalStateException(
          "Configuration JWT absente : renseigner security.jwt.issuer-uri ou"
              + " security.jwt.jwk-set-uri");
    }

    List<OAuth2TokenValidator<Jwt>> validators = new ArrayList<>();
    validators.add(
        StringUtils.hasText(issuerUri)
            ? JwtValidators.createDefaultWithIssuer(issuerUri)
            : JwtValidators.createDefault());

    List<String> expectedAudiences =
        properties.audiences() == null
            ? List.of()
            : properties.audiences().stream().filter(StringUtils::hasText).toList();
    if (!expectedAudiences.isEmpty()) {
      validators.add(
          new JwtClaimValidator<List<String>>(
              JwtClaimNames.AUD,
              audience -> audience != null && !Collections.disjoint(audience, expectedAudiences)));
    }

    decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(validators));
    return decoder;
  }
}
