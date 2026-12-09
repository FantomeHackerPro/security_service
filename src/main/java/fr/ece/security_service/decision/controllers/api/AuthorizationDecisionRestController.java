package fr.ece.security_service.decision.controllers.api;

import fr.ece.security_service.configs.security.JwtClaimMapping;
import fr.ece.security_service.decision.dtos.request.AuthorizationDecisionRequest;
import fr.ece.security_service.decision.dtos.response.AuthorizationDecisionResponse;
import fr.ece.security_service.decision.services.AuthorizationDecisionService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * API de decision d'autorisation (SEC-F-006, PRD §9.3) : {@code POST
 * /api/v1/authorization/decisions}. Controleur fin : delegue au service, ne manipule que des DTO
 * (R4). Endpoint reserve aux clients techniques authentifies (identite de service distincte de
 * l'acteur, R30/R31) : l'identite du service appelant et le statut du compte sont derives du JWT
 * valide, jamais du corps (R18, `OPEN-SEC-07`).
 */
@RestController
@RequestMapping("/api/v1/authorization")
@Validated
@Tag(name = "Decisions", description = "Decision d'autorisation ALLOW/DENY")
public class AuthorizationDecisionRestController {

  private static final String EVALUATE = "hasAuthority('security.decision.evaluate')";

  private final AuthorizationDecisionService decisionService;
  private final JwtClaimMapping claimMapping;

  public AuthorizationDecisionRestController(
      AuthorizationDecisionService decisionService, JwtClaimMapping claimMapping) {
    this.decisionService = decisionService;
    this.claimMapping = claimMapping;
  }

  @PostMapping("/decisions")
  @PreAuthorize(EVALUATE)
  @Operation(summary = "Evaluer une demande de decision d'autorisation")
  public AuthorizationDecisionResponse evaluate(
      @Valid @RequestBody AuthorizationDecisionRequest request, @AuthenticationPrincipal Jwt jwt) {
    return decisionService.evaluate(
        request, claimMapping.clientService(jwt), claimMapping.accountStatus(jwt));
  }
}
