package fr.ece.security_service.integration.identity;

import org.springframework.stereotype.Component;

/**
 * Implementation provisoire, <b>fail-closed</b>, du contrat Identity. Tant que le client REST
 * Identity n'est pas disponible, le statut du compte ne peut pas etre confirme pour une action
 * sensible: cette implementation leve systematiquement {@link AccountStatusUnavailableException},
 * ce qui conduit le module de decision a refuser ({@code DENY}). Elle sera remplacee par le client
 * HTTP reel (timeouts bornes) des reception du contrat, sans changer l'interface.
 */
@Component
public class FailClosedAccountStatusVerifier implements AccountStatusVerifier {

  @Override
  public boolean isActive(String actorId) {
    throw new AccountStatusUnavailableException(
        "Statut du compte non confirmable : contrat Identity indisponible");
  }
}
