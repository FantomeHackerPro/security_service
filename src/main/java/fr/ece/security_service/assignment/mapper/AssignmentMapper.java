package fr.ece.security_service.assignment.mapper;

import fr.ece.security_service.assignment.dtos.response.AssignmentResponse;
import fr.ece.security_service.assignment.entities.SubjectRoleAssignment;
import org.mapstruct.Mapper;
import org.mapstruct.Mapping;

/**
 * Conversion entite -> DTO de reponse pour les affectations (SEC-F-004). Le code du role est resolu
 * par le provider (R5) et fourni en second argument.
 */
@Mapper(componentModel = "spring")
public interface AssignmentMapper {

  @Mapping(target = "roleCode", source = "roleCode")
  AssignmentResponse toResponse(SubjectRoleAssignment entity, String roleCode);
}
