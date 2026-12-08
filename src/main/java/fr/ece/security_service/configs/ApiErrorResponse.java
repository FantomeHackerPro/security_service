package fr.ece.security_service.configs;

import java.time.Instant;

/**
 * Schema d'erreur unique de l'API (R13) : {@code {timestamp, status, code, message, path,
 * traceId}}.
 */
public record ApiErrorResponse(
    Instant timestamp, int status, String code, String message, String path, String traceId) {}
