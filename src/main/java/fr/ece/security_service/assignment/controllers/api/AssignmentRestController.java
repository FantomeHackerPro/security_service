package fr.ece.security_service.assignment.controllers.api;

import fr.ece.security_service.assignment.dtos.request.AssignmentStateChangeRequest;
import fr.ece.security_service.assignment.dtos.request.RoleAssignmentCreateRequest;
import fr.ece.security_service.assignment.dtos.response.AssignmentResponse;
import fr.ece.security_service.assignment.dtos.response.SubjectEffectiveRightsResponse;
import fr.ece.security_service.assignment.entities.AssignmentState;
import fr.ece.security_service.assignment.services.AssignmentService;
import fr.ece.security_service.common.dtos.response.PagedResponse;
import fr.ece.security_service.enums.ScopeType;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * Gestion des affectations de roles. Controleur fin: delegue au service, ne manipule que des DTO.
 * Lecture reservee a {@code security.assignment.read}, ecriture a {@code
 * security.assignment.manage}. L'acteur auteur est derive du JWT valide, jamais du corps.
 */
@RestController
@RequestMapping("/api/v1/assignments")
@Validated
@Tag(name = "Assignments", description = "Affectations de roles par portee et droits effectifs")
public class AssignmentRestController {

  private static final String READ = "hasAuthority('security.assignment.read')";
  private static final String MANAGE = "hasAuthority('security.assignment.manage')";

  private final AssignmentService assignmentService;
  private final fr.ece.security_service.integration.identity.PermissionsSyncService
      permissionsSyncService;

  public AssignmentRestController(
      AssignmentService assignmentService,
      fr.ece.security_service.integration.identity.PermissionsSyncService permissionsSyncService) {
    this.assignmentService = assignmentService;
    this.permissionsSyncService = permissionsSyncService;
  }

  @PostMapping
  @PreAuthorize(MANAGE)
  @ResponseStatus(HttpStatus.CREATED)
  @Operation(summary = "Affecter un role a un acteur dans une portee (idempotent)")
  public AssignmentResponse create(
      @Valid @RequestBody RoleAssignmentCreateRequest request, @AuthenticationPrincipal Jwt jwt) {
    return assignmentService.create(request, actorId(jwt));
  }

  @GetMapping
  @PreAuthorize(READ)
  @Operation(summary = "Lister les affectations (page, size, subjectId, scopeType, scopeId, state)")
  public PagedResponse<AssignmentResponse> findAll(
      @RequestParam(defaultValue = "0") @Min(0) int page,
      @RequestParam(defaultValue = "20") @Min(1) @Max(100) int size,
      @RequestParam(required = false) String subjectId,
      @RequestParam(required = false) ScopeType scopeType,
      @RequestParam(required = false) String scopeId,
      @RequestParam(required = false) AssignmentState state) {
    return assignmentService.findAll(page, size, subjectId, scopeType, scopeId, state);
  }

  @GetMapping("/effective-rights")
  @PreAuthorize(READ)
  @Operation(summary = "Consulter les droits effectifs d'un acteur dans une portee")
  public SubjectEffectiveRightsResponse effectiveRights(
      @RequestParam @NotBlank String subjectId,
      @RequestParam ScopeType scopeType,
      @RequestParam(required = false) String scopeId) {
    return assignmentService.effectiveRights(subjectId, scopeType, scopeId);
  }

  @GetMapping("/{id}")
  @PreAuthorize(READ)
  @Operation(summary = "Consulter une affectation")
  public AssignmentResponse findById(@PathVariable UUID id) {
    return assignmentService.findById(id);
  }

  @PostMapping("/permissions/resync")
  @PreAuthorize(MANAGE)
  @Operation(
      summary = "Resynchroniser les claims permissions de tous les sujets actifs chez Identity")
  public fr.ece.security_service.integration.identity.dtos.response.PermissionsResyncResponse
      resyncPermissions() {
    return permissionsSyncService.resyncAll();
  }

  @PostMapping("/{id}/state")
  @PreAuthorize(MANAGE)
  @Operation(summary = "Activer ou desactiver une affectation")
  public AssignmentResponse changeState(
      @PathVariable UUID id,
      @Valid @RequestBody AssignmentStateChangeRequest request,
      @AuthenticationPrincipal Jwt jwt) {
    return assignmentService.changeState(id, request.state(), actorId(jwt));
  }

  private String actorId(Jwt jwt) {
    return jwt == null ? null : jwt.getSubject();
  }
}
