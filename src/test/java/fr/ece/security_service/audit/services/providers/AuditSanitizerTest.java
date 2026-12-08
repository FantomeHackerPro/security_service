package fr.ece.security_service.audit.services.providers;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.ObjectMapper;

/**
 * Verifie l'expurgation des etats d'audit (R33, SEC-F-015) : aucun secret ne doit etre journalise.
 */
class AuditSanitizerTest {

  private final AuditSanitizer sanitizer = new AuditSanitizer(new ObjectMapper());

  @Test
  void removesSensitiveKeysAndKeepsBusinessFields() {
    Map<String, Object> state = new LinkedHashMap<>();
    state.put("code", "ROLE_ADMIN");
    state.put("accessToken", "leaked-token");
    state.put("password", "p@ss");
    state.put("authorization", "Bearer abc");
    state.put("clientSecret", "s3cr3t");

    String json = sanitizer.toSanitizedJson(state);

    assertThat(json).contains("ROLE_ADMIN");
    assertThat(json)
        .doesNotContain("leaked-token", "p@ss", "Bearer abc", "s3cr3t", "token", "password");
  }

  @Test
  void returnsNullWhenStateIsNullOrEmpty() {
    assertThat(sanitizer.toSanitizedJson(null)).isNull();
    assertThat(sanitizer.toSanitizedJson(Map.of())).isNull();
  }

  @Test
  void returnsNullWhenAllFieldsAreSensitive() {
    assertThat(sanitizer.toSanitizedJson(Map.of("authorization", "Bearer abc"))).isNull();
  }
}
