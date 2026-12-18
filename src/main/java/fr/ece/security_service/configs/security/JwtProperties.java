package fr.ece.security_service.configs.security;

import java.time.Duration;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Configuration de la validation locale des JWT : emetteur attendu ({@code iss}), URI du jeu de
 * cles (signature), audiences acceptees ({@code aud}) et tolerance d'horloge. Valeurs externalisees
 * ; l'audience dediee est {@code security-service} et la tolerance d'horloge est parametree —
 * aucune valeur n'est figee en dur.
 */
@ConfigurationProperties(prefix = "security.jwt")
public record JwtProperties(
    String issuerUri,
    String jwkSetUri,
    List<String> audiences,
    Duration clockSkew,
    String permissionsClaim) {

  public JwtProperties {
    if (audiences == null) {
      audiences = List.of();
    }
    if (clockSkew == null) {
      // Tolérance d'horloge par defaut, surchargeable par environnement.
      clockSkew = Duration.ofSeconds(30);
    }
    if (permissionsClaim == null || permissionsClaim.isBlank()) {
      permissionsClaim = "permissions";
    }
  }
}
