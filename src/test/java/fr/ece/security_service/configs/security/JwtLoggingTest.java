package fr.ece.security_service.configs.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import fr.ece.security_service.support.AbstractIntegrationTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;

/**
 * KCB-013 : aucun secret ni token complet ne doit apparaitre dans les logs. On envoie un Bearer
 * token reconnaissable et on verifie que sa valeur n'est pas capturee dans la sortie des logs.
 */
@AutoConfigureMockMvc
@ExtendWith(OutputCaptureExtension.class)
class JwtLoggingTest extends AbstractIntegrationTest {

  private static final String SECRET_TOKEN = "Bearer TOP-SECRET-JWT-NE-PAS-LOGGER-12345";

  @Autowired private MockMvc mockMvc;

  @Test
  void bearerTokenIsNotWrittenToLogs(CapturedOutput output) throws Exception {
    mockMvc
        .perform(get("/api/v1/roles").header("Authorization", SECRET_TOKEN))
        .andExpect(status().isUnauthorized());
    assertThat(output).doesNotContain("TOP-SECRET-JWT-NE-PAS-LOGGER-12345");
    assertThat(output).doesNotContain("Bearer TOP-SECRET");
  }
}
