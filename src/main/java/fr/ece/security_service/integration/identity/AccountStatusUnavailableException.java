package fr.ece.security_service.integration.identity;

/**
 * Statut du compte non confirmable (Identity indisponible, timeout, contrat absent): doit conduire
 * a un refus, jamais a une autorisation implicite.
 */
public class AccountStatusUnavailableException extends RuntimeException {

  public AccountStatusUnavailableException(String message) {
    super(message);
  }
}
