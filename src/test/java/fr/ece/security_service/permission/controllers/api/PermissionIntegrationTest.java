package fr.ece.security_service.permission.controllers.api;

import static org.assertj.core.api.Assertions.assertThat;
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
 * Tests d'integration du module permission (SEC-F-002, AT-SEC-011, R15, R21) : persistance reelle
 * (Testcontainers), exposition controlee, journalisation d'audit et codes d'erreur.
 */
@AutoConfigureMockMvc
class PermissionIntegrationTest extends AbstractIntegrationTest {

  private static final String MANAGE = "security.permission.manage";
  private static final String READ = "security.permission.read";

  @Autowired private MockMvc mockMvc;
  @Autowired private AuditService auditService;

  @Test
  void lifecycleCreatesReadsUpdatesDisablesAndAudits() throws Exception {
    String domain = "test" + UUID.randomUUID().toString().substring(0, 8);
    String code = domain + ".read";

    String created =
        mockMvc
            .perform(
                post("/api/v1/permissions")
                    .with(jwt().authorities(new SimpleGrantedAuthority(MANAGE)))
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(createBody(code, domain)))
            .andExpect(status().isCreated())
            .andExpect(jsonPath("$.code").value(code))
            .andExpect(jsonPath("$.state").value("ACTIVE"))
            .andReturn()
            .getResponse()
            .getContentAsString();

    String id = JsonPath.read(created, "$.id");

    mockMvc
        .perform(
            get("/api/v1/permissions/{id}", id)
                .with(jwt().authorities(new SimpleGrantedAuthority(READ))))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.id").value(id));

    mockMvc
        .perform(
            get("/api/v1/permissions")
                .param("domain", domain)
                .with(jwt().authorities(new SimpleGrantedAuthority(READ))))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.totalElements").value(1))
        .andExpect(jsonPath("$.content[0].code").value(code));

    mockMvc
        .perform(
            put("/api/v1/permissions/{id}", id)
                .with(jwt().authorities(new SimpleGrantedAuthority(MANAGE)))
                .contentType(MediaType.APPLICATION_JSON)
                .content(
                    "{\"resource\":\"test\",\"description\":\"maj\",\"criticality\":\"HIGH\",\"ownerOnly\":true}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.description").value("maj"))
        .andExpect(jsonPath("$.criticality").value("HIGH"));

    mockMvc
        .perform(
            post("/api/v1/permissions/{id}/state", id)
                .with(jwt().authorities(new SimpleGrantedAuthority(MANAGE)))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"state\":\"INACTIVE\"}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.state").value("INACTIVE"));

    PagedResponse<SecurityChangeAuditResponse> changes = auditService.findChanges(0, 100);
    assertThat(changes.content())
        .anyMatch(
            entry ->
                entry.targetType() == AuditTargetType.PERMISSION
                    && id.equals(entry.targetId())
                    && entry.changeType() == ChangeType.CREATION);
    assertThat(changes.content())
        .anyMatch(
            entry ->
                entry.targetType() == AuditTargetType.PERMISSION
                    && id.equals(entry.targetId())
                    && entry.changeType() == ChangeType.DEACTIVATION);
  }

  @Test
  void listRequiresAuthentication() throws Exception {
    mockMvc.perform(get("/api/v1/permissions")).andExpect(status().isUnauthorized());
  }

  @Test
  void readRequiresReadAuthority() throws Exception {
    mockMvc.perform(get("/api/v1/permissions").with(jwt())).andExpect(status().isForbidden());
  }

  @Test
  void writeRequiresManageAuthority() throws Exception {
    mockMvc
        .perform(
            post("/api/v1/permissions")
                .with(jwt().authorities(new SimpleGrantedAuthority(READ)))
                .contentType(MediaType.APPLICATION_JSON)
                .content(createBody("test.forbidden", "test")))
        .andExpect(status().isForbidden());
  }

  @Test
  void rejectsInvalidBody() throws Exception {
    // Le code est present mais vide : le corps est deserialisable, la validation Bean (@NotBlank)
    // doit produire VALIDATION_ERROR (et non MALFORMED_REQUEST reserve aux corps illisibles).
    mockMvc
        .perform(
            post("/api/v1/permissions")
                .with(jwt().authorities(new SimpleGrantedAuthority(MANAGE)))
                .contentType(MediaType.APPLICATION_JSON)
                .content(
                    "{\"code\":\"\",\"domain\":\"test\",\"action\":\"read\",\"criticality\":\"LOW\",\"ownerOnly\":false}"))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.code").value("VALIDATION_ERROR"));
  }

  @Test
  void rejectsDuplicateCode() throws Exception {
    mockMvc
        .perform(
            post("/api/v1/permissions")
                .with(jwt().authorities(new SimpleGrantedAuthority(MANAGE)))
                .contentType(MediaType.APPLICATION_JSON)
                .content(createBody("organization.read", "organization")))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("CONFLICT"));
  }

  @Test
  void returnsNotFoundForUnknownId() throws Exception {
    mockMvc
        .perform(
            get("/api/v1/permissions/{id}", UUID.randomUUID())
                .with(jwt().authorities(new SimpleGrantedAuthority(READ))))
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("NOT_FOUND"));
  }

  @Test
  void rejectsInvalidStateFilter() throws Exception {
    mockMvc
        .perform(
            get("/api/v1/permissions")
                .param("state", "UNKNOWN")
                .with(jwt().authorities(new SimpleGrantedAuthority(READ))))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.code").value("VALIDATION_ERROR"));
  }

  private static String createBody(String code, String domain) {
    return """
        {"code":"%s","domain":"%s","action":"read","resource":"%s","description":"d","criticality":"LOW","ownerOnly":false}
        """
        .formatted(code, domain, domain);
  }
}
