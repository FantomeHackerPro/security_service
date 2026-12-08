package fr.ece.security_service.decision.controllers.api;

import fr.ece.security_service.configs.DecisionProperties;
import fr.ece.security_service.decision.dtos.request.AuthorizationDecisionRequest;
import fr.ece.security_service.decision.dtos.response.AuthorizationDecisionResponse;
import fr.ece.security_service.decision.services.AuthorizationDecisionService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.util.StringUtils;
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
  private final DecisionProperties properties;

  public AuthorizationDecisionRestController(
      AuthorizationDecisionService decisionService, DecisionProperties properties) {
    this.decisionService = decisionService;
    this.properties = properties;
  }

  @PostMapping("/decisions")
  @PreAuthorize(EVALUATE)
  @Operation(summary = "Evaluer une demande de decision d'autorisation")
  public AuthorizationDecisionResponse evaluate(
      @Valid @RequestBody AuthorizationDecisionRequest request, @AuthenticationPrincipal Jwt jwt) {
    return decisionService.evaluate(request, clientService(jwt), accountStatus(jwt));
  }

  private String clientService(Jwt jwt) {
    if (jwt == null) {
      return null;
    }
    String clientService = jwt.getClaimAsString(properties.clientServiceClaim());
    if (!StringUtils.hasText(clientService)) {
      clientService = jwt.getClaimAsString("client_id");
    }
    return clientService;
  }

  private String accountStatus(Jwt jwt) {
    return jwt == null ? null : jwt.getClaimAsString(properties.accountStatusClaim());
  }
}
