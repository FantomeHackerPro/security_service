package fr.ece.security_service.configs.security;

import static org.assertj.core.api.Assertions.assertThat;

import fr.ece.security_service.configs.CorrelationIdFilter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/** Verifie le schema JSON unifie des reponses de securite (R13, R35). */
class SecurityErrorResponseWriterTest {

  private final ObjectMapper objectMapper = new ObjectMapper();
  private final SecurityErrorResponseWriter writer = new SecurityErrorResponseWriter(objectMapper);

  @AfterEach
  void clearMdc() {
    MDC.clear();
  }

  @Test
  void writesUnauthorizedResponseWithCorrelationId() throws Exception {
    MDC.put(CorrelationIdFilter.MDC_KEY, "corr-1");
    MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/roles");
    MockHttpServletResponse response = new MockHttpServletResponse();

    writer.write(
        request, response, HttpStatus.UNAUTHORIZED, "UNAUTHENTICATED", "Authentification requise");

    assertThat(response.getStatus()).isEqualTo(401);
    assertThat(response.getContentType()).contains("application/json");
    JsonNode body = objectMapper.readTree(response.getContentAsString());
    assertThat(body.get("status").asInt()).isEqualTo(401);
    assertThat(body.get("code").asText()).isEqualTo("UNAUTHENTICATED");
    assertThat(body.get("path").asText()).isEqualTo("/api/v1/roles");
    assertThat(body.get("traceId").asText()).isEqualTo("corr-1");
  }

  @Test
  void writesForbiddenResponse() throws Exception {
    MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/roles");
    MockHttpServletResponse response = new MockHttpServletResponse();

    writer.write(request, response, HttpStatus.FORBIDDEN, "FORBIDDEN", "Acces refuse");

    assertThat(response.getStatus()).isEqualTo(403);
    JsonNode body = objectMapper.readTree(response.getContentAsString());
    assertThat(body.get("code").asText()).isEqualTo("FORBIDDEN");
  }
}
