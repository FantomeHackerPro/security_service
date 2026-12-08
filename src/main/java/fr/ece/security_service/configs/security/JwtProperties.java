package fr.ece.security_service.configs.security;

import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Configuration de la validation locale des JWT (R29) : emetteur attendu ({@code iss}), URI du jeu
 * de cles (signature) et audiences acceptees ({@code aud}). Valeurs externalisees (R41) ; aucune
 * valeur d'audience n'est fixee en dur tant que {@code OPEN-SEC-07} n'est pas arbitre.
 */
@ConfigurationProperties(prefix = "security.jwt")
public record JwtProperties(String issuerUri, String jwkSetUri, List<String> audiences) {}
