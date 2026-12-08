package fr.ece.security_service.policy.mapper;

import fr.ece.security_service.policy.dtos.response.PolicyResponse;
import fr.ece.security_service.policy.entities.AuthorizationPolicy;
import org.mapstruct.Mapper;

/** Conversion entite -> DTO de reponse pour les politiques (SEC-F-020). */
@Mapper(componentModel = "spring")
public interface PolicyMapper {

  PolicyResponse toResponse(AuthorizationPolicy entity);
}
