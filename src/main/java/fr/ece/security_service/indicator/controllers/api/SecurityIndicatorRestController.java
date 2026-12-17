package fr.ece.security_service.indicator.controllers.api;

import fr.ece.security_service.indicator.dtos.response.SecurityIndicatorsResponse;
import fr.ece.security_service.indicator.services.SecurityIndicatorService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Consultation des indicateurs agreges de securite. Lecture transverse reservee a l'autorite {@code
 * security.audit.read}. Controleur fin: delegue au service, n'expose que des DTO.
 */
@RestController
@RequestMapping("/api/v1/security/indicators")
@Tag(name = "Indicateurs", description = "Indicateurs agreges de securite")
public class SecurityIndicatorRestController {

  private final SecurityIndicatorService securityIndicatorService;

  public SecurityIndicatorRestController(SecurityIndicatorService securityIndicatorService) {
    this.securityIndicatorService = securityIndicatorService;
  }

  @GetMapping
  @PreAuthorize("hasAuthority('security.audit.read')")
  @Operation(summary = "Indicateurs de securite (posture de gouvernance et decisions)")
  public SecurityIndicatorsResponse indicators() {
    return securityIndicatorService.indicators();
  }
}
