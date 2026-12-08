package fr.ece.security_service.policy.controllers.api;

import fr.ece.security_service.common.dtos.response.PagedResponse;
import fr.ece.security_service.policy.dtos.request.PolicyCreateRequest;
import fr.ece.security_service.policy.dtos.request.PolicyStateChangeRequest;
import fr.ece.security_service.policy.dtos.request.PolicyUpdateRequest;
import fr.ece.security_service.policy.dtos.response.PolicyResponse;
import fr.ece.security_service.policy.entities.PolicyState;
import fr.ece.security_service.policy.services.PolicyService;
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
 * Administration des politiques (SEC-F-020). Controleur fin : delegue au service, ne manipule que
 * des DTO (R4). Lecture reservee a {@code security.policy.read}, ecriture a {@code
 * security.policy.manage} (R31). L'acteur auteur est derive du JWT valide, jamais du corps (R18).
 */
@RestController
@RequestMapping("/api/v1/policies")
@Validated
@Tag(name = "Policies", description = "Administration des politiques d'autorisation")
public class PolicyRestController {

  private static final String READ = "hasAuthority('security.policy.read')";
  private static final String MANAGE = "hasAuthority('security.policy.manage')";

  private final PolicyService policyService;

  public PolicyRestController(PolicyService policyService) {
    this.policyService = policyService;
  }

  @PostMapping
  @PreAuthorize(MANAGE)
  @ResponseStatus(HttpStatus.CREATED)
  @Operation(summary = "Creer une politique (etat initial DRAFT)")
  public PolicyResponse create(
      @Valid @RequestBody PolicyCreateRequest request, @AuthenticationPrincipal Jwt jwt) {
    return policyService.create(request, actorId(jwt));
  }

  @GetMapping
  @PreAuthorize(READ)
  @Operation(summary = "Lister les politiques (page, size, state)")
  public PagedResponse<PolicyResponse> findAll(
      @RequestParam(defaultValue = "0") @Min(0) int page,
      @RequestParam(defaultValue = "20") @Min(1) @Max(100) int size,
      @RequestParam(required = false) PolicyState state) {
    return policyService.findAll(page, size, state);
  }

  @GetMapping("/{id}")
  @PreAuthorize(READ)
  @Operation(summary = "Consulter une politique")
  public PolicyResponse findById(@PathVariable UUID id) {
    return policyService.findById(id);
  }

  @PutMapping("/{id}")
  @PreAuthorize(MANAGE)
  @Operation(summary = "Modifier une politique")
  public PolicyResponse update(
      @PathVariable UUID id,
      @Valid @RequestBody PolicyUpdateRequest request,
      @AuthenticationPrincipal Jwt jwt) {
    return policyService.update(id, request, actorId(jwt));
  }

  @PostMapping("/{id}/state")
  @PreAuthorize(MANAGE)
  @Operation(summary = "Activer, desactiver ou repasser en brouillon")
  public PolicyResponse changeState(
      @PathVariable UUID id,
      @Valid @RequestBody PolicyStateChangeRequest request,
      @AuthenticationPrincipal Jwt jwt) {
    return policyService.changeState(id, request.state(), actorId(jwt));
  }

  private String actorId(Jwt jwt) {
    return jwt == null ? null : jwt.getSubject();
  }
}
