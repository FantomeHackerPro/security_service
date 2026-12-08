package fr.ece.security_service.configs;

/**
 * Ressource en conflit (unicite violee) : traduite en 409 par {@link GlobalExceptionHandler} (R15).
 */
public class DuplicateResourceException extends RuntimeException {

  public DuplicateResourceException(String message) {
    super(message);
  }
}
