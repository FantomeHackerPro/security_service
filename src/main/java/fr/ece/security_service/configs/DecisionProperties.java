package fr.ece.security_service.configs;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Configuration du module de decision (externalisee, R41). Les noms de claims dépendent du realm
 * Keycloak et du contrat Identity (`OPEN-SEC-07`) : ils restent parametrables. Valeurs par defaut :
 * `azp` pour le client appelant, `account_status` pour le statut du compte (`OPEN-SEC-03`).
 */
@ConfigurationProperties(prefix = "security.decision")
public record DecisionProperties(String clientServiceClaim, String accountStatusClaim) {

  public DecisionProperties {
    if (clientServiceClaim == null || clientServiceClaim.isBlank()) {
      clientServiceClaim = "azp";
    }
    if (accountStatusClaim == null || accountStatusClaim.isBlank()) {
      accountStatusClaim = "account_status";
    }
  }
}
