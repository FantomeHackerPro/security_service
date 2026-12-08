package fr.ece.security_service.role.controllers.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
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
 * Tests d'integration du module role (SEC-F-001, SEC-F-003, R14, R15, R21) : persistance reelle
 * (Testcontainers), exposition controlee, association role-permission idempotente, journalisation
 * d'audit et codes d'erreur.
 */
@AutoConfigureMockMvc
class RoleIntegrationTest extends AbstractIntegrationTest {

  private static final String MANAGE = "security.role.manage";
  private static final String READ = "security.role.read";

  @Autowired private MockMvc mockMvc;
  @Autowired private AuditService auditService;

  @Test
  void lifecycleCreatesReadsUpdatesDisablesAndAudits() throws Exception {
    String code = "ROLE_" + UUID.randomUUID().toString().substring(0, 8);

    String created =
        mockMvc
            .perform(
                post("/api/v1/roles")
                    .with(jwt().authorities(new SimpleGrantedAuthority(MANAGE)))
                    .contentType(MediaType.APPLICATION_JSON)
                    .content("{\"code\":\"%s\",\"name\":\"Chef de projet\"}".formatted(code)))
            .andExpect(status().isCreated())
            .andExpect(jsonPath("$.code").value(code))
            .andExpect(jsonPath("$.state").value("ACTIVE"))
            .andReturn()
            .getResponse()
            .getContentAsString();

    String id = JsonPath.read(created, "$.id");

    mockMvc
        .perform(
            get("/api/v1/roles/{id}", id).with(jwt().authorities(new SimpleGrantedAuthority(READ))))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.id").value(id));

    mockMvc
        .perform(
            get("/api/v1/roles")
                .param("state", "ACTIVE")
                .with(jwt().authorities(new SimpleGrantedAuthority(READ))))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.totalElements").value(greaterThanOrEqualTo(1)));

    mockMvc
        .perform(
            put("/api/v1/roles/{id}", id)
                .with(jwt().authorities(new SimpleGrantedAuthority(MANAGE)))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"name\":\"Chef de projet senior\",\"description\":\"maj\"}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.name").value("Chef de projet senior"));

    mockMvc
        .perform(
            post("/api/v1/roles/{id}/state", id)
                .with(jwt().authorities(new SimpleGrantedAuthority(MANAGE)))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"state\":\"INACTIVE\"}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.state").value("INACTIVE"));

    PagedResponse<SecurityChangeAuditResponse> changes = auditService.findChanges(0, 100);
    assertThat(changes.content())
        .anyMatch(
            entry ->
                entry.targetType() == AuditTargetType.ROLE
                    && id.equals(entry.targetId())
                    && entry.changeType() == ChangeType.CREATION);
    assertThat(changes.content())
        .anyMatch(
            entry ->
                entry.targetType() == AuditTargetType.ROLE
                    && id.equals(entry.targetId())
                    && entry.changeType() == ChangeType.DEACTIVATION);
  }

  @Test
  void grantAndRevokePermissionIsIdempotent() throws Exception {
    String id = createRole("ROLE_" + UUID.randomUUID().toString().substring(0, 8));

    mockMvc
        .perform(
            post("/api/v1/roles/{id}/permissions", id)
                .with(jwt().authorities(new SimpleGrantedAuthority(MANAGE)))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"permissionCode\":\"project.read\"}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.permissionCodes[0]").value("project.read"));

    // Deuxieme affectation : idempotente (R14), toujours une seule occurrence.
    mockMvc
        .perform(
            post("/api/v1/roles/{id}/permissions", id)
                .with(jwt().authorities(new SimpleGrantedAuthority(MANAGE)))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"permissionCode\":\"project.read\"}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.permissionCodes.length()").value(1));

    mockMvc
        .perform(
            delete("/api/v1/roles/{id}/permissions/{code}", id, "project.read")
                .with(jwt().authorities(new SimpleGrantedAuthority(MANAGE))))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.permissionCodes.length()").value(0));

    // Deuxieme revocation : idempotente (R14).
    mockMvc
        .perform(
            delete("/api/v1/roles/{id}/permissions/{code}", id, "project.read")
                .with(jwt().authorities(new SimpleGrantedAuthority(MANAGE))))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.permissionCodes.length()").value(0));
  }

  @Test
  void listRequiresAuthentication() throws Exception {
    mockMvc.perform(get("/api/v1/roles")).andExpect(status().isUnauthorized());
  }

  @Test
  void readRequiresReadAuthority() throws Exception {
    mockMvc.perform(get("/api/v1/roles").with(jwt())).andExpect(status().isForbidden());
  }

  @Test
  void writeRequiresManageAuthority() throws Exception {
    mockMvc
        .perform(
            post("/api/v1/roles")
                .with(jwt().authorities(new SimpleGrantedAuthority(READ)))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"code\":\"ROLE_FORBIDDEN\",\"name\":\"n\"}"))
        .andExpect(status().isForbidden());
  }

  @Test
  void rejectsDuplicateCode() throws Exception {
    String code = "ROLE_" + UUID.randomUUID().toString().substring(0, 8);
    createRole(code);

    mockMvc
        .perform(
            post("/api/v1/roles")
                .with(jwt().authorities(new SimpleGrantedAuthority(MANAGE)))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"code\":\"%s\",\"name\":\"n\"}".formatted(code)))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("CONFLICT"));
  }

  @Test
  void returnsNotFoundForUnknownId() throws Exception {
    mockMvc
        .perform(
            get("/api/v1/roles/{id}", UUID.randomUUID())
                .with(jwt().authorities(new SimpleGrantedAuthority(READ))))
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("NOT_FOUND"));
  }

  @Test
  void grantUnknownPermissionReturnsNotFound() throws Exception {
    String id = createRole("ROLE_" + UUID.randomUUID().toString().substring(0, 8));

    mockMvc
        .perform(
            post("/api/v1/roles/{id}/permissions", id)
                .with(jwt().authorities(new SimpleGrantedAuthority(MANAGE)))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"permissionCode\":\"inconnue.inexistante\"}"))
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("NOT_FOUND"));
  }

  @Test
  void rejectsInvalidBody() throws Exception {
    mockMvc
        .perform(
            post("/api/v1/roles")
                .with(jwt().authorities(new SimpleGrantedAuthority(MANAGE)))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"code\":\"\",\"name\":\"n\"}"))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.code").value("VALIDATION_ERROR"));
  }

  private String createRole(String code) throws Exception {
    String created =
        mockMvc
            .perform(
                post("/api/v1/roles")
                    .with(jwt().authorities(new SimpleGrantedAuthority(MANAGE)))
                    .contentType(MediaType.APPLICATION_JSON)
                    .content("{\"code\":\"%s\",\"name\":\"Role\"}".formatted(code)))
            .andExpect(status().isCreated())
            .andReturn()
            .getResponse()
            .getContentAsString();
    return JsonPath.read(created, "$.id");
  }
}
