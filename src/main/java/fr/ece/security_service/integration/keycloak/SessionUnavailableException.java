package fr.ece.security_service.integration.keycloak;

/**
 * Keycloak Admin indisponible ou non configure: la consultation ou la deconnexion des sessions est
 * impossible. Traduite en reponse {@code 503 SERVICE_UNAVAILABLE} par le gestionnaire d'erreurs
 * global; jamais d'echappement silencieux vers un succes.
 */
public class SessionUnavailableException extends RuntimeException {

  public SessionUnavailableException(String message) {
    super(message);
  }

  public SessionUnavailableException(String message, Throwable cause) {
    super(message, cause);
  }
}
