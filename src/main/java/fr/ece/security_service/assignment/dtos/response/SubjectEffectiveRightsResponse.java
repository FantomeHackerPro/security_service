package fr.ece.security_service.assignment.dtos.response;

import fr.ece.security_service.enums.ScopeType;
import java.util.List;

/**
 * Droits effectifs d'un acteur dans une portee. Union des roles et permissions issus des
 * affectations actives a la portee cible et a la portee globale {@code PLATFORM}.
 */
public record SubjectEffectiveRightsResponse(
    String subjectId,
    ScopeType scopeType,
    String scopeId,
    List<String> roleCodes,
    List<String> permissionCodes) {}
