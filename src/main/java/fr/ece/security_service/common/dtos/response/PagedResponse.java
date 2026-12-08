package fr.ece.security_service.common.dtos.response;

import java.util.List;

/**
 * Enveloppe de pagination bornee (R9) : ne jamais exposer une liste non bornee, ne jamais exposer
 * un {@code Page} Spring directement (instable). DTO partage par plusieurs modules (audit,
 * permission) ; place dans un package commun conformement a {@code DOCUMENTATION_architecture}.
 */
public record PagedResponse<T>(
    List<T> content, int page, int size, long totalElements, int totalPages) {}
