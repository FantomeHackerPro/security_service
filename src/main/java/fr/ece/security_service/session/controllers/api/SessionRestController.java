package fr.ece.security_service.session.controllers.api;

import fr.ece.security_service.configs.security.JwtClaimMapping;
import fr.ece.security_service.session.dtos.response.SessionResponse;
import fr.ece.security_service.session.services.SessionService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.util.List;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * API des sessions Keycloak de l'utilisateur authentifie: {@code GET} (consultation) et {@code
 * DELETE} (deconnexion). Controleur fin: delegue au service; l'identifiant du sujet provient du JWT
 * valide, jamais du corps de requete.
 */
@RestController
@RequestMapping("/api/v1/security/sessions")
@Tag(name = "Sessions", description = "Sessions Keycloak de l'utilisateur authentifie")
public class SessionRestController {

  private final SessionService sessionService;
  private final JwtClaimMapping claimMapping;

  public SessionRestController(SessionService sessionService, JwtClaimMapping claimMapping) {
    this.sessionService = sessionService;
    this.claimMapping = claimMapping;
  }

  @GetMapping
  @Operation(summary = "Lister les sessions de l'utilisateur authentifie")
  public List<SessionResponse> list(@AuthenticationPrincipal Jwt jwt) {
    return sessionService.list(claimMapping.subject(jwt));
  }

  @DeleteMapping
  @Operation(
      summary = "Deconnecter l'utilisateur authentifie",
      description =
          "Demande la deconnexion de toutes les sessions a l'autorite Keycloak. Aucune revocation"
              + " immediate n'est garantie (SEC-R06).")
  public ResponseEntity<Void> logout(@AuthenticationPrincipal Jwt jwt) {
    sessionService.logout(claimMapping.subject(jwt));
    return ResponseEntity.noContent().build();
  }
}
