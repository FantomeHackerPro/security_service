package fr.ece.security_service.audit.dtos.request;

import fr.ece.security_service.audit.entities.AuditTargetType;
import fr.ece.security_service.audit.entities.ChangeType;
import fr.ece.security_service.enums.ScopeType;
import java.util.Map;

/**
 * Commande interne de journalisation d'un changement de droits (SEC-F-014). Emise par les modules
 * de gestion (role, permission, assignment, policy) ; jamais exposee en HTTP. {@code beforeState}/
 * {@code afterState} sont des maps de champs metier ; leur expurgation est assuree par le service
 * d'audit (R33).
 */
public record SecurityChangeAuditCommand(
    ChangeType changeType,
    AuditTargetType targetType,
    String targetId,
    ScopeType scopeType,
    String scopeId,
    String actorId,
    String clientService,
    Map<String, Object> beforeState,
    Map<String, Object> afterState,
    String correlationId) {}
