package fr.ece.security_service.context.controllers.api;

import fr.ece.security_service.configs.security.JwtClaimMapping;
import fr.ece.security_service.context.dtos.response.AuthenticatedContextResponse;
import fr.ece.security_service.context.services.AuthenticatedContextService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Contexte d'authentification courant : {@code GET /api/v1/security/me}. Controleur fin, accessible
 * a tout porteur d'un token valide (aucune autorite specifique). Distinct du profil Identity : le
 * contrat se limite aux donnees derivees du token de securite (subject, issuer, autorites), jamais
 * au token brut.
 */
@RestController
@RequestMapping("/api/v1/security")
@Tag(name = "Context", description = "Contexte authentifie courant")
public class AuthenticatedContextRestController {

  private final AuthenticatedContextService contextService;
  private final JwtClaimMapping claimMapping;

  public AuthenticatedContextRestController(
      AuthenticatedContextService contextService, JwtClaimMapping claimMapping) {
    this.contextService = contextService;
    this.claimMapping = claimMapping;
  }

  @GetMapping("/me")
  @Operation(summary = "Contexte authentifie courant (subject, issuer, autorites)")
  public AuthenticatedContextResponse me(
      @AuthenticationPrincipal Jwt jwt, Authentication authentication) {
    String issuer = jwt.getIssuer() == null ? null : jwt.getIssuer().toString();
    return contextService.current(
        claimMapping.subject(jwt),
        issuer,
        authentication.getAuthorities().stream().map(GrantedAuthority::getAuthority).toList());
  }
}
