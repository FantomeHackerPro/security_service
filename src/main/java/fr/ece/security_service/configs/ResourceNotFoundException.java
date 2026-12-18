package fr.ece.security_service.configs;

/** Ressource metier inexistante: traduite en 404 par {@link GlobalExceptionHandler}. */
public class ResourceNotFoundException extends RuntimeException {

  public ResourceNotFoundException(String message) {
    super(message);
  }
}
