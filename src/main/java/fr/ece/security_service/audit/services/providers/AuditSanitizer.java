package fr.ece.security_service.audit.services.providers;

import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import org.springframework.stereotype.Component;
import tools.jackson.databind.ObjectMapper;

/**
 * Expurge les etats avant/apres journalises (R33, SEC-F-015) : toute cle evoquant un secret, un
 * jeton ou une autorisation est retiree. Le resultat est un diff JSON minimal, jamais un payload
 * complet. Aucune donnee personnelle superflue ne doit etre passee en entree.
 */
@Component
public class AuditSanitizer {

  private static final String[] SENSITIVE_FRAGMENTS = {
    "token", "authorization", "password", "secret", "credential", "bearer"
  };

  private final ObjectMapper objectMapper;

  public AuditSanitizer(ObjectMapper objectMapper) {
    this.objectMapper = objectMapper;
  }

  /**
   * @return le JSON expurge de l'etat, ou {@code null} si l'etat est vide ou entierement sensible.
   */
  public String toSanitizedJson(Map<String, Object> state) {
    if (state == null || state.isEmpty()) {
      return null;
    }
    Map<String, Object> sanitized = new LinkedHashMap<>();
    state.forEach(
        (key, value) -> {
          if (key != null && !isSensitive(key)) {
            sanitized.put(key, value);
          }
        });
    if (sanitized.isEmpty()) {
      return null;
    }
    return objectMapper.writeValueAsString(sanitized);
  }

  private boolean isSensitive(String key) {
    String normalized = key.toLowerCase(Locale.ROOT);
    for (String fragment : SENSITIVE_FRAGMENTS) {
      if (normalized.contains(fragment)) {
        return true;
      }
    }
    return false;
  }
}
