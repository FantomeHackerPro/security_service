package fr.ece.security_service.permission.controllers.api;

import fr.ece.security_service.common.dtos.response.PagedResponse;
import fr.ece.security_service.permission.dtos.request.PermissionCreateRequest;
import fr.ece.security_service.permission.dtos.request.PermissionStateChangeRequest;
import fr.ece.security_service.permission.dtos.request.PermissionUpdateRequest;
import fr.ece.security_service.permission.dtos.response.PermissionResponse;
import fr.ece.security_service.permission.entities.PermissionState;
import fr.ece.security_service.permission.services.PermissionService;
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
 * Administration du catalogue de permissions (SEC-F-002). Controleur fin : delegue au service, ne
 * manipule que des DTO (R4). Lecture reservee a {@code security.permission.read}, ecriture a {@code
 * security.permission.manage} (R31). L'acteur auteur est derive du JWT valide, jamais du corps
 * (R18).
 */
@RestController
@RequestMapping("/api/v1/permissions")
@Validated
@Tag(name = "Permissions", description = "Catalogue des permissions atomiques")
public class PermissionRestController {

  private static final String READ = "hasAuthority('security.permission.read')";
  private static final String MANAGE = "hasAuthority('security.permission.manage')";

  private final PermissionService permissionService;

  public PermissionRestController(PermissionService permissionService) {
    this.permissionService = permissionService;
  }

  @PostMapping
  @PreAuthorize(MANAGE)
  @ResponseStatus(HttpStatus.CREATED)
  @Operation(summary = "Creer une permission")
  public PermissionResponse create(
      @Valid @RequestBody PermissionCreateRequest request, @AuthenticationPrincipal Jwt jwt) {
    return permissionService.create(request, actorId(jwt));
  }

  @GetMapping
  @PreAuthorize(READ)
  @Operation(summary = "Lister le catalogue de permissions (page, size, domain, state)")
  public PagedResponse<PermissionResponse> findAll(
      @RequestParam(defaultValue = "0") @Min(0) int page,
      @RequestParam(defaultValue = "20") @Min(1) @Max(100) int size,
      @RequestParam(required = false) String domain,
      @RequestParam(required = false) PermissionState state) {
    return permissionService.findAll(page, size, domain, state);
  }

  @GetMapping("/{id}")
  @PreAuthorize(READ)
  @Operation(summary = "Consulter une permission")
  public PermissionResponse findById(@PathVariable UUID id) {
    return permissionService.findById(id);
  }

  @PutMapping("/{id}")
  @PreAuthorize(MANAGE)
  @Operation(summary = "Modifier une permission")
  public PermissionResponse update(
      @PathVariable UUID id,
      @Valid @RequestBody PermissionUpdateRequest request,
      @AuthenticationPrincipal Jwt jwt) {
    return permissionService.update(id, request, actorId(jwt));
  }

  @PostMapping("/{id}/state")
  @PreAuthorize(MANAGE)
  @Operation(summary = "Activer ou desactiver une permission")
  public PermissionResponse changeState(
      @PathVariable UUID id,
      @Valid @RequestBody PermissionStateChangeRequest request,
      @AuthenticationPrincipal Jwt jwt) {
    return permissionService.changeState(id, request.state(), actorId(jwt));
  }

  private String actorId(Jwt jwt) {
    return jwt == null ? null : jwt.getSubject();
  }
}
