package fr.ece.security_service.audit.mapper;

import fr.ece.security_service.audit.dtos.response.SecurityChangeAuditResponse;
import fr.ece.security_service.audit.entities.SecurityChangeAudit;
import org.mapstruct.Mapper;

/** Conversion entite -> DTO de reponse pour l'historique des changements (SEC-F-014). */
@Mapper(componentModel = "spring")
public interface SecurityChangeAuditMapper {

  SecurityChangeAuditResponse toResponse(SecurityChangeAudit entity);
}
