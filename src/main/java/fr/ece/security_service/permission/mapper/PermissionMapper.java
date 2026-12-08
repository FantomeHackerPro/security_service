package fr.ece.security_service.permission.mapper;

import fr.ece.security_service.permission.dtos.response.PermissionResponse;
import fr.ece.security_service.permission.entities.Permission;
import org.mapstruct.Mapper;

/** Conversion entite -> DTO de reponse pour le catalogue de permissions (SEC-F-002). */
@Mapper(componentModel = "spring")
public interface PermissionMapper {

  PermissionResponse toResponse(Permission entity);
}
