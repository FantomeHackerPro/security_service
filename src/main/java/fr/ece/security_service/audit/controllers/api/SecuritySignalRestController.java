package fr.ece.security_service.audit.controllers.api;

import fr.ece.security_service.audit.dtos.response.SecuritySignalResponse;
import fr.ece.security_service.audit.services.AuditService;
import fr.ece.security_service.common.dtos.response.PagedResponse;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Federation des signaux de securite existants: flux unique, en lecture seule, borne et reserve a
 * l'autorite {@code security.audit.read}. Le controleur est fin et delegue au service du module
 * audit; aucune donnee sensible n'est exposee.
 */
@RestController
@RequestMapping("/api/v1/security/signals")
@Validated
@Tag(name = "Signaux", description = "Federation des signaux de securite existants")
public class SecuritySignalRestController {

  private final AuditService auditService;

  public SecuritySignalRestController(AuditService auditService) {
    this.auditService = auditService;
  }

  @GetMapping
  @PreAuthorize("hasAuthority('security.audit.read')")
  @Operation(summary = "Flux unifie des signaux de securite (changements de droits et decisions)")
  public PagedResponse<SecuritySignalResponse> signals(
      @RequestParam(defaultValue = "0") @Min(0) int page,
      @RequestParam(defaultValue = "20") @Min(1) @Max(100) int size) {
    return auditService.findSignals(page, size);
  }
}
