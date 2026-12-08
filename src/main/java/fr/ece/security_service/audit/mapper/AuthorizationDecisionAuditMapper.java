package fr.ece.security_service.audit.mapper;

import fr.ece.security_service.audit.dtos.response.AuthorizationDecisionAuditResponse;
import fr.ece.security_service.audit.entities.AuthorizationDecisionAudit;
import org.mapstruct.Mapper;

/** Conversion entite -> DTO de reponse pour l'audit des decisions (SEC-F-015). */
@Mapper(componentModel = "spring")
public interface AuthorizationDecisionAuditMapper {

  AuthorizationDecisionAuditResponse toResponse(AuthorizationDecisionAudit entity);
}
