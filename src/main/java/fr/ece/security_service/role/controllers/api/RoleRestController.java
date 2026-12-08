package fr.ece.security_service.role.controllers.api;

import fr.ece.security_service.common.dtos.response.PagedResponse;
import fr.ece.security_service.role.dtos.request.RoleCreateRequest;
import fr.ece.security_service.role.dtos.request.RolePermissionChangeRequest;
import fr.ece.security_service.role.dtos.request.RoleStateChangeRequest;
import fr.ece.security_service.role.dtos.request.RoleUpdateRequest;
import fr.ece.security_service.role.dtos.response.RolePermissionsResponse;
import fr.ece.security_service.role.dtos.response.RoleResponse;
import fr.ece.security_service.role.entities.RoleState;
import fr.ece.security_service.role.services.RoleService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * Administration des roles (SEC-F-001) et de leurs permissions (SEC-F-003). Controleur fin :
 * delegue au service, ne manipule que des DTO (R4). Lecture reservee a {@code security.role.read},
 * ecriture a {@code security.role.manage} (R31). L'acteur auteur est derive du JWT valide, jamais
 * du corps (R18).
 */
@RestController
@RequestMapping("/api/v1/roles")
@Validated
@Tag(name = "Roles", description = "Roles ASPEN et association role-permission")
public class RoleRestController {

  private static final String READ = "hasAuthority('security.role.read')";
  private static final String MANAGE = "hasAuthority('security.role.manage')";

  private final RoleService roleService;

  public RoleRestController(RoleService roleService) {
    this.roleService = roleService;
  }

  @PostMapping
  @PreAuthorize(MANAGE)
  @ResponseStatus(HttpStatus.CREATED)
  @Operation(summary = "Creer un role")
  public RoleResponse create(
      @Valid @RequestBody RoleCreateRequest request, @AuthenticationPrincipal Jwt jwt) {
    return roleService.create(request, actorId(jwt));
  }

  @GetMapping
  @PreAuthorize(READ)
  @Operation(summary = "Lister les roles (page, size, state)")
  public PagedResponse<RoleResponse> findAll(
      @RequestParam(defaultValue = "0") @Min(0) int page,
      @RequestParam(defaultValue = "20") @Min(1) @Max(100) int size,
      @RequestParam(required = false) RoleState state) {
    return roleService.findAll(page, size, state);
  }

  @GetMapping("/{id}")
  @PreAuthorize(READ)
  @Operation(summary = "Consulter un role")
  public RoleResponse findById(@PathVariable UUID id) {
    return roleService.findById(id);
  }

  @PutMapping("/{id}")
  @PreAuthorize(MANAGE)
  @Operation(summary = "Modifier un role")
  public RoleResponse update(
      @PathVariable UUID id,
      @Valid @RequestBody RoleUpdateRequest request,
      @AuthenticationPrincipal Jwt jwt) {
    return roleService.update(id, request, actorId(jwt));
  }

  @PostMapping("/{id}/state")
  @PreAuthorize(MANAGE)
  @Operation(summary = "Activer ou desactiver un role")
  public RoleResponse changeState(
      @PathVariable UUID id,
      @Valid @RequestBody RoleStateChangeRequest request,
      @AuthenticationPrincipal Jwt jwt) {
    return roleService.changeState(id, request.state(), actorId(jwt));
  }

  @GetMapping("/{id}/permissions")
  @PreAuthorize(READ)
  @Operation(summary = "Lister les permissions associees a un role")
  public RolePermissionsResponse findPermissions(@PathVariable UUID id) {
    return roleService.findPermissions(id);
  }

  @PostMapping("/{id}/permissions")
  @PreAuthorize(MANAGE)
  @Operation(summary = "Associer une permission a un role (idempotent)")
  public RolePermissionsResponse grantPermission(
      @PathVariable UUID id,
      @Valid @RequestBody RolePermissionChangeRequest request,
      @AuthenticationPrincipal Jwt jwt) {
    return roleService.grantPermission(id, request.permissionCode(), actorId(jwt));
  }

  @DeleteMapping("/{id}/permissions/{permissionCode}")
  @PreAuthorize(MANAGE)
  @Operation(summary = "Retirer une permission d'un role (idempotent)")
  public RolePermissionsResponse revokePermission(
      @PathVariable UUID id,
      @PathVariable String permissionCode,
      @AuthenticationPrincipal Jwt jwt) {
    return roleService.revokePermission(id, permissionCode, actorId(jwt));
  }

  private String actorId(Jwt jwt) {
    return jwt == null ? null : jwt.getSubject();
  }
}
