package fr.ece.security_service.role.mapper;

import fr.ece.security_service.role.dtos.response.RoleResponse;
import fr.ece.security_service.role.entities.Role;
import org.mapstruct.Mapper;

/** Conversion entite -> DTO de reponse pour les roles (SEC-F-001). */
@Mapper(componentModel = "spring")
public interface RoleMapper {

  RoleResponse toResponse(Role entity);
}
