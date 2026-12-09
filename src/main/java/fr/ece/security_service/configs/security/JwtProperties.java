package fr.ece.security_service.configs.security;

import java.time.Duration;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Configuration de la validation locale des JWT (R29, KCB-001/003/011/012) : emetteur attendu
 * ({@code iss}), URI du jeu de cles (signature), audiences acceptees ({@code aud}) et tolerance
 * d'horloge. Valeurs externalisees (R41) ; l'audience dediee est {@code security-service} ({@code
 * OPEN-SEC-07}, a confirmer {@code PO-1}) et la tolerance d'horloge est un point ouvert {@code
 * PO-6} — aucune valeur n'est figee en dur.
 */
@ConfigurationProperties(prefix = "security.jwt")
public record JwtProperties(
    String issuerUri, String jwkSetUri, List<String> audiences, Duration clockSkew) {

  public JwtProperties {
    if (audiences == null) {
      audiences = List.of();
    }
    if (clockSkew == null) {
      // [A VALIDER : PO-6] tolerance d'horloge par defaut, surchargeable par environnement.
      clockSkew = Duration.ofSeconds(30);
    }
  }
}
