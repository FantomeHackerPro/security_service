package fr.ece.security_service.configs;

import fr.ece.security_service.integration.keycloak.SessionUnavailableException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.ConstraintViolationException;
import java.time.Instant;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.orm.ObjectOptimisticLockingFailureException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.HandlerMethodValidationException;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import org.springframework.web.servlet.resource.NoResourceFoundException;

/**
 * Gestion centralisee des erreurs: traduit les exceptions en reponses JSON selon le schema unique
 * {@link ApiErrorResponse}, sans exposer de detail interne.
 */
@RestControllerAdvice
public class GlobalExceptionHandler {

  private static final Logger LOG = LoggerFactory.getLogger(GlobalExceptionHandler.class);

  @ExceptionHandler(MethodArgumentNotValidException.class)
  public ResponseEntity<ApiErrorResponse> handleValidation(
      MethodArgumentNotValidException exception, HttpServletRequest request) {
    String message =
        exception.getBindingResult().getFieldErrors().stream()
            .map(error -> error.getField() + ": " + error.getDefaultMessage())
            .collect(Collectors.joining("; "));
    return build(HttpStatus.BAD_REQUEST, "VALIDATION_ERROR", orDefault(message), request);
  }

  @ExceptionHandler(ConstraintViolationException.class)
  public ResponseEntity<ApiErrorResponse> handleConstraintViolation(
      ConstraintViolationException exception, HttpServletRequest request) {
    return build(
        HttpStatus.BAD_REQUEST, "VALIDATION_ERROR", orDefault(exception.getMessage()), request);
  }

  @ExceptionHandler(HandlerMethodValidationException.class)
  public ResponseEntity<ApiErrorResponse> handleMethodValidation(
      HandlerMethodValidationException exception, HttpServletRequest request) {
    return build(
        HttpStatus.BAD_REQUEST, "VALIDATION_ERROR", "Parametres de requete invalides", request);
  }

  @ExceptionHandler(HttpMessageNotReadableException.class)
  public ResponseEntity<ApiErrorResponse> handleUnreadable(
      HttpMessageNotReadableException exception, HttpServletRequest request) {
    return build(
        HttpStatus.BAD_REQUEST, "MALFORMED_REQUEST", "Corps de requete illisible", request);
  }

  @ExceptionHandler(AccessDeniedException.class)
  public ResponseEntity<ApiErrorResponse> handleAccessDenied(
      AccessDeniedException exception, HttpServletRequest request) {
    return build(HttpStatus.FORBIDDEN, "FORBIDDEN", "Acces refuse", request);
  }

  @ExceptionHandler(MethodArgumentTypeMismatchException.class)
  public ResponseEntity<ApiErrorResponse> handleTypeMismatch(
      MethodArgumentTypeMismatchException exception, HttpServletRequest request) {
    return build(
        HttpStatus.BAD_REQUEST, "VALIDATION_ERROR", "Parametre de requete invalide", request);
  }

  @ExceptionHandler(ResourceNotFoundException.class)
  public ResponseEntity<ApiErrorResponse> handleResourceNotFound(
      ResourceNotFoundException exception, HttpServletRequest request) {
    return build(HttpStatus.NOT_FOUND, "NOT_FOUND", orDefault(exception.getMessage()), request);
  }

  @ExceptionHandler(InvalidRequestException.class)
  public ResponseEntity<ApiErrorResponse> handleInvalidRequest(
      InvalidRequestException exception, HttpServletRequest request) {
    return build(
        HttpStatus.BAD_REQUEST, "VALIDATION_ERROR", orDefault(exception.getMessage()), request);
  }

  @ExceptionHandler(DuplicateResourceException.class)
  public ResponseEntity<ApiErrorResponse> handleDuplicate(
      DuplicateResourceException exception, HttpServletRequest request) {
    return build(HttpStatus.CONFLICT, "CONFLICT", orDefault(exception.getMessage()), request);
  }

  @ExceptionHandler(DataIntegrityViolationException.class)
  public ResponseEntity<ApiErrorResponse> handleDataIntegrity(
      DataIntegrityViolationException exception, HttpServletRequest request) {
    return build(HttpStatus.CONFLICT, "CONFLICT", "Violation de contrainte d'integrite", request);
  }

  @ExceptionHandler(ObjectOptimisticLockingFailureException.class)
  public ResponseEntity<ApiErrorResponse> handleOptimisticLock(
      ObjectOptimisticLockingFailureException exception, HttpServletRequest request) {
    return build(HttpStatus.CONFLICT, "CONFLICT", "Modification concurrente detectee", request);
  }

  @ExceptionHandler(NoResourceFoundException.class)
  public ResponseEntity<ApiErrorResponse> handleNotFound(
      NoResourceFoundException exception, HttpServletRequest request) {
    return build(HttpStatus.NOT_FOUND, "NOT_FOUND", "Ressource introuvable", request);
  }

  @ExceptionHandler(SessionUnavailableException.class)
  public ResponseEntity<ApiErrorResponse> handleSessionUnavailable(
      SessionUnavailableException exception, HttpServletRequest request) {
    LOG.warn("Dependance indisponible pour l'operation de session: {}", exception.getMessage());
    return build(
        HttpStatus.SERVICE_UNAVAILABLE, "SERVICE_UNAVAILABLE", "Dependance indisponible", request);
  }

  @ExceptionHandler(Exception.class)
  public ResponseEntity<ApiErrorResponse> handleUnexpected(
      Exception exception, HttpServletRequest request) {
    LOG.error("Erreur technique non geree sur {}", request.getRequestURI(), exception);
    return build(HttpStatus.INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", "Erreur interne", request);
  }

  private static ResponseEntity<ApiErrorResponse> build(
      HttpStatus status, String code, String message, HttpServletRequest request) {
    ApiErrorResponse body =
        new ApiErrorResponse(
            Instant.now(),
            status.value(),
            code,
            message,
            request.getRequestURI(),
            MDC.get(CorrelationIdFilter.MDC_KEY));
    return ResponseEntity.status(status).body(body);
  }

  private static String orDefault(String message) {
    return (message == null || message.isBlank()) ? "Requete invalide" : message;
  }
}
