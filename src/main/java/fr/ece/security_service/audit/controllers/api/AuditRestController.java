package fr.ece.security_service.audit.controllers.api;

import fr.ece.security_service.audit.dtos.response.AuthorizationDecisionAuditResponse;
import fr.ece.security_service.audit.dtos.response.SecurityChangeAuditResponse;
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
 * Consultation controlee de l'audit (PRD §17, R31). La lecture est bornee (R9) et reservee a
 * l'autorite {@code security.audit.read}. Controleur fin : delegue au service, n'expose que des
 * DTO.
 */
@RestController
@RequestMapping("/api/v1/audit")
@Validated
@Tag(name = "Audit", description = "Consultation de l'historique des changements et des decisions")
public class AuditRestController {

  private final AuditService auditService;

  public AuditRestController(AuditService auditService) {
    this.auditService = auditService;
  }

  @GetMapping("/changes")
  @PreAuthorize("hasAuthority('security.audit.read')")
  @Operation(summary = "Historique des changements de droits")
  public PagedResponse<SecurityChangeAuditResponse> findChanges(
      @RequestParam(defaultValue = "0") @Min(0) int page,
      @RequestParam(defaultValue = "20") @Min(1) @Max(100) int size) {
    return auditService.findChanges(page, size);
  }

  @GetMapping("/decisions")
  @PreAuthorize("hasAuthority('security.audit.read')")
  @Operation(summary = "Audit des decisions d'autorisation")
  public PagedResponse<AuthorizationDecisionAuditResponse> findDecisions(
      @RequestParam(defaultValue = "0") @Min(0) int page,
      @RequestParam(defaultValue = "20") @Min(1) @Max(100) int size) {
    return auditService.findDecisions(page, size);
  }
}
