package fr.ece.security_service.configs;

/**
 * Demande metier invalide (coherence des champs, ex. portee incoherente): traduite en 400 par
 * {@link GlobalExceptionHandler}.
 */
public class InvalidRequestException extends RuntimeException {

  public InvalidRequestException(String message) {
    super(message);
  }
}
