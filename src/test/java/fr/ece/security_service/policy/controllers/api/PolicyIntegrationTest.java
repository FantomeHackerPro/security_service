package fr.ece.security_service.policy.controllers.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import fr.ece.security_service.audit.dtos.response.SecurityChangeAuditResponse;
import fr.ece.security_service.audit.entities.AuditTargetType;
import fr.ece.security_service.audit.entities.ChangeType;
import fr.ece.security_service.audit.services.AuditService;
import fr.ece.security_service.common.dtos.response.PagedResponse;
import fr.ece.security_service.support.AbstractIntegrationTest;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.web.servlet.MockMvc;

/**
 * Tests d'integration du module policy (SEC-F-019, SEC-F-020, R9, R14, R15, R16, R21) : persistance
 * reelle (Testcontainers), exposition controlee, cycle brouillon/actif/inactif, coherence de
 * portee, journalisation d'audit et codes d'erreur.
 */
@AutoConfigureMockMvc
class PolicyIntegrationTest extends AbstractIntegrationTest {

  private static final String MANAGE = "security.policy.manage";
  private static final String READ = "security.policy.read";

  @Autowired private MockMvc mockMvc;
  @Autowired private AuditService auditService;

  @Test
  void lifecycleCreatesReadsUpdatesDisablesAndAudits() throws Exception {
    String code = "POL_" + UUID.randomUUID().toString().substring(0, 8);

    String created =
        mockMvc
            .perform(
                post("/api/v1/policies")
                    .with(jwt().authorities(new SimpleGrantedAuthority(MANAGE)))
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(
                        "{\"code\":\"%s\",\"name\":\"Regle P1\",\"definition\":\"{\\\"schemaVersion\\\":1,\\\"effect\\\":\\\"DENY\\\",\\\"actions\\\":[\\\"project.read\\\"]}\"}"
                            .formatted(code)))
            .andExpect(status().isCreated())
            .andExpect(jsonPath("$.code").value(code))
            .andExpect(jsonPath("$.state").value("DRAFT"))
            .andExpect(jsonPath("$.scopeType").value("PLATFORM"))
            .andExpect(jsonPath("$.version").value(0))
            .andReturn()
            .getResponse()
            .getContentAsString();

    String id = JsonPath.read(created, "$.id");

    mockMvc
        .perform(
            get("/api/v1/policies/{id}", id)
                .with(jwt().authorities(new SimpleGrantedAuthority(READ))))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.id").value(id))
        .andExpect(
            jsonPath("$.definition")
                .value("{\"schemaVersion\":1,\"effect\":\"DENY\",\"actions\":[\"project.read\"]}"));

    mockMvc
        .perform(
            get("/api/v1/policies")
                .param("state", "DRAFT")
                .with(jwt().authorities(new SimpleGrantedAuthority(READ))))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.totalElements").value(greaterThanOrEqualTo(1)));

    mockMvc
        .perform(
            put("/api/v1/policies/{id}", id)
                .with(jwt().authorities(new SimpleGrantedAuthority(MANAGE)))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"name\":\"Regle P1 maj\",\"description\":\"maj\"}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.name").value("Regle P1 maj"))
        .andExpect(jsonPath("$.code").value(code));

    mockMvc
        .perform(
            post("/api/v1/policies/{id}/state", id)
                .with(jwt().authorities(new SimpleGrantedAuthority(MANAGE)))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"state\":\"INACTIVE\"}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.state").value("INACTIVE"));

    PagedResponse<SecurityChangeAuditResponse> changes = auditService.findChanges(0, 100);
    assertThat(changes.content())
        .anyMatch(
            entry ->
                entry.targetType() == AuditTargetType.POLICY
                    && id.equals(entry.targetId())
                    && entry.changeType() == ChangeType.CREATION);
    assertThat(changes.content())
        .anyMatch(
            entry ->
                entry.targetType() == AuditTargetType.POLICY
                    && id.equals(entry.targetId())
                    && entry.changeType() == ChangeType.UPDATE);
    assertThat(changes.content())
        .anyMatch(
            entry ->
                entry.targetType() == AuditTargetType.POLICY
                    && id.equals(entry.targetId())
                    && entry.changeType() == ChangeType.DEACTIVATION);
  }

  @Test
  void createWithProjectScopePersistsScopeId() throws Exception {
    String code = "POL_" + UUID.randomUUID().toString().substring(0, 8);

    mockMvc
        .perform(
            post("/api/v1/policies")
                .with(jwt().authorities(new SimpleGrantedAuthority(MANAGE)))
                .contentType(MediaType.APPLICATION_JSON)
                .content(
                    "{\"code\":\"%s\",\"name\":\"Regle projet\",\"scopeType\":\"PROJECT\",\"scopeId\":\"proj-42\",\"priority\":7}"
                        .formatted(code)))
        .andExpect(status().isCreated())
        .andExpect(jsonPath("$.scopeType").value("PROJECT"))
        .andExpect(jsonPath("$.scopeId").value("proj-42"))
        .andExpect(jsonPath("$.priority").value(7));
  }

  @Test
  void listRequiresAuthentication() throws Exception {
    mockMvc.perform(get("/api/v1/policies")).andExpect(status().isUnauthorized());
  }

  @Test
  void readRequiresReadAuthority() throws Exception {
    mockMvc.perform(get("/api/v1/policies").with(jwt())).andExpect(status().isForbidden());
  }

  @Test
  void writeRequiresManageAuthority() throws Exception {
    mockMvc
        .perform(
            post("/api/v1/policies")
                .with(jwt().authorities(new SimpleGrantedAuthority(READ)))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"code\":\"POL_FORBIDDEN\",\"name\":\"n\"}"))
        .andExpect(status().isForbidden());
  }

  @Test
  void rejectsDuplicateCode() throws Exception {
    String code = "POL_" + UUID.randomUUID().toString().substring(0, 8);
    createPolicy(code);

    mockMvc
        .perform(
            post("/api/v1/policies")
                .with(jwt().authorities(new SimpleGrantedAuthority(MANAGE)))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"code\":\"%s\",\"name\":\"n\"}".formatted(code)))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("CONFLICT"));
  }

  @Test
  void rejectsPlatformScopeWithScopeId() throws Exception {
    mockMvc
        .perform(
            post("/api/v1/policies")
                .with(jwt().authorities(new SimpleGrantedAuthority(MANAGE)))
                .contentType(MediaType.APPLICATION_JSON)
                .content(
                    "{\"code\":\"POL_%s\",\"name\":\"n\",\"scopeType\":\"PLATFORM\",\"scopeId\":\"org-1\"}"
                        .formatted(UUID.randomUUID().toString().substring(0, 8))))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.code").value("VALIDATION_ERROR"));
  }

  @Test
  void rejectsOrganizationScopeWithoutScopeId() throws Exception {
    mockMvc
        .perform(
            post("/api/v1/policies")
                .with(jwt().authorities(new SimpleGrantedAuthority(MANAGE)))
                .contentType(MediaType.APPLICATION_JSON)
                .content(
                    "{\"code\":\"POL_%s\",\"name\":\"n\",\"scopeType\":\"ORGANIZATION\"}"
                        .formatted(UUID.randomUUID().toString().substring(0, 8))))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.code").value("VALIDATION_ERROR"));
  }

  @Test
  void returnsNotFoundForUnknownId() throws Exception {
    mockMvc
        .perform(
            get("/api/v1/policies/{id}", UUID.randomUUID())
                .with(jwt().authorities(new SimpleGrantedAuthority(READ))))
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("NOT_FOUND"));
  }

  @Test
  void rejectsInvalidBody() throws Exception {
    mockMvc
        .perform(
            post("/api/v1/policies")
                .with(jwt().authorities(new SimpleGrantedAuthority(MANAGE)))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"code\":\"\",\"name\":\"n\"}"))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.code").value("VALIDATION_ERROR"));
  }

  private String createPolicy(String code) throws Exception {
    String created =
        mockMvc
            .perform(
                post("/api/v1/policies")
                    .with(jwt().authorities(new SimpleGrantedAuthority(MANAGE)))
                    .contentType(MediaType.APPLICATION_JSON)
                    .content("{\"code\":\"%s\",\"name\":\"Politique\"}".formatted(code)))
            .andExpect(status().isCreated())
            .andReturn()
            .getResponse()
            .getContentAsString();
    return JsonPath.read(created, "$.id");
  }
}
