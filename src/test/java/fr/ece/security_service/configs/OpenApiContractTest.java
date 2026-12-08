package fr.ece.security_service.configs;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import fr.ece.security_service.support.AbstractIntegrationTest;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;

/**
 * Verifie le contrat OpenAPI publie (SEC-F-024, AT-SEC-015, R11) : toutes les routes attendues, les
 * schemas de decision et d'erreur, et les reponses d'erreur standard sur chaque operation.
 */
@AutoConfigureMockMvc
class OpenApiContractTest extends AbstractIntegrationTest {

  @Autowired private MockMvc mockMvc;

  @Test
  void publishesAllExpectedPaths() throws Exception {
    Map<String, Object> paths = JsonPath.read(apiDocs(), "$.paths");
    assertThat(paths)
        .containsKeys(
            "/api/v1/permissions",
            "/api/v1/permissions/{id}",
            "/api/v1/roles",
            "/api/v1/roles/{id}",
            "/api/v1/roles/{id}/permissions",
            "/api/v1/roles/{id}/permissions/{permissionCode}",
            "/api/v1/assignments",
            "/api/v1/assignments/{id}",
            "/api/v1/assignments/effective-rights",
            "/api/v1/authorization/decisions",
            "/api/v1/policies",
            "/api/v1/policies/{id}",
            "/api/v1/audit/changes",
            "/api/v1/audit/decisions");
  }

  @Test
  void publishesDecisionAndErrorSchemas() throws Exception {
    Map<String, Object> schemas = JsonPath.read(apiDocs(), "$.components.schemas");
    assertThat(schemas)
        .containsKeys(
            "AuthorizationDecisionRequest", "AuthorizationDecisionResponse", "ApiErrorResponse");
  }

  @Test
  void documentsStandardErrorResponses() throws Exception {
    String docs = apiDocs();

    Map<String, Object> decisionPost =
        JsonPath.read(docs, "$.paths['/api/v1/authorization/decisions'].post.responses");
    assertThat(decisionPost).containsKeys("200", "400", "401", "403");

    Map<String, Object> roleGet =
        JsonPath.read(docs, "$.paths['/api/v1/roles/{id}'].get.responses");
    assertThat(roleGet).containsKey("404");

    Map<String, Object> rolePost = JsonPath.read(docs, "$.paths['/api/v1/roles'].post.responses");
    assertThat(rolePost).containsKeys("201", "409");
  }

  private String apiDocs() throws Exception {
    return mockMvc
        .perform(get("/v3/api-docs"))
        .andExpect(status().isOk())
        .andReturn()
        .getResponse()
        .getContentAsString();
  }
}
