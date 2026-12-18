package fr.ece.security_service.integration.identity;

/** Erreur technique lors de la republication des permissions vers Identity Service. */
public class IdentityIntegrationException extends RuntimeException {

  public IdentityIntegrationException(String message) {
    super(message);
  }

  public IdentityIntegrationException(String message, Throwable cause) {
    super(message, cause);
  }
}
