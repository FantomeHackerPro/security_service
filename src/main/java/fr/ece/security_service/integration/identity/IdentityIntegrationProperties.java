package fr.ece.security_service.integration.identity;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Parametres de l'integration sortante vers Identity Service : URL de l'API interne, endpoint
 * d'obtention du token {@code client_credentials} Keycloak et identifiants du client de service.
 * Secrets externalises, jamais en dur.
 */
@ConfigurationProperties(prefix = "security.integrations.identity")
public record IdentityIntegrationProperties(
    String baseUrl,
    String tokenUri,
    String clientId,
    String clientSecret,
    Duration connectTimeout,
    Duration readTimeout) {

  public IdentityIntegrationProperties {
    connectTimeout = connectTimeout != null ? connectTimeout : Duration.ofSeconds(2);
    readTimeout = readTimeout != null ? readTimeout : Duration.ofSeconds(5);
  }
}
