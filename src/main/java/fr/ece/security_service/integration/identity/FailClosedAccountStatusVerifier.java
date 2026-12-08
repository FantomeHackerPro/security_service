package fr.ece.security_service.integration.identity;

import org.springframework.stereotype.Component;

/**
 * Implementation provisoire, <b>fail-closed</b>, du contrat Identity (`OPEN-SEC-03`). Tant que le
 * contrat REST Identity n'est pas disponible (`DEC-ALIGN-01`), le statut du compte ne peut pas etre
 * confirme pour une action sensible : cette implementation leve systematiquement {@link
 * AccountStatusUnavailableException}, ce qui conduit le module de decision a refuser (`DENY`). Elle
 * sera remplacee par le client HTTP reel (timeouts bornes) des reception du contrat, sans changer
 * l'interface.
 */
@Component
public class FailClosedAccountStatusVerifier implements AccountStatusVerifier {

  @Override
  public boolean isActive(String actorId) {
    throw new AccountStatusUnavailableException(
        "Statut du compte non confirmable : contrat Identity indisponible (OPEN-SEC-03)");
  }
}
