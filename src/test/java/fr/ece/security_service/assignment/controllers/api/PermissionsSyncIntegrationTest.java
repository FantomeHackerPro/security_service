package fr.ece.security_service.assignment.controllers.api;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.containing;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.github.tomakehurst.wiremock.core.WireMockConfiguration;
import fr.ece.security_service.assignment.entities.AssignmentState;
import fr.ece.security_service.assignment.entities.SubjectRoleAssignment;
import fr.ece.security_service.assignment.repository.SubjectRoleAssignmentRepository;
import fr.ece.security_service.enums.ScopeType;
import fr.ece.security_service.role.dtos.request.RoleCreateRequest;
import fr.ece.security_service.role.dtos.response.RoleResponse;
import fr.ece.security_service.role.services.RoleService;
import fr.ece.security_service.support.AbstractIntegrationTest;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/**
 * Test de bout en bout de la republication des permissions : mutation d'affectation → evenement
 * apres commit → calcul des codes PLATFORM → POST {@code /api/v1/internal/permissions} chez
 * Identity (WireMock). Best-effort : un Identity indisponible ne bloque jamais la mutation.
 */
@AutoConfigureMockMvc
class PermissionsSyncIntegrationTest extends AbstractIntegrationTest {

  private static final String MANAGE = "security.assignment.manage";

  private static WireMockServer identityServer;

  @Autowired private MockMvc mockMvc;
  @Autowired private RoleService roleService;
  @Autowired private SubjectRoleAssignmentRepository assignmentRepository;

  @BeforeAll
  static void startServer() {
    identityServer = new WireMockServer(WireMockConfiguration.wireMockConfig().dynamicPort());
    identityServer.start();
  }

  @AfterAll
  static void stopServer() {
    if (identityServer != null) {
      identityServer.stop();
    }
  }

  @DynamicPropertySource
  static void identityProperties(DynamicPropertyRegistry registry) {
    registry.add("security.integrations.identity.base-url", () -> identityServer.baseUrl());
    registry.add(
        "security.integrations.identity.token-uri",
        () -> identityServer.baseUrl() + "/realms/aspen/protocol/openid-connect/token");
    registry.add("security.integrations.identity.client-id", () -> "aspen-security-service");
    registry.add("security.integrations.identity.client-secret", () -> "test-secret");
  }

  @BeforeEach
  void resetIdentity() {
    identityServer.resetAll();
    identityServer.stubFor(
        WireMock.post(urlEqualTo("/realms/aspen/protocol/openid-connect/token"))
            .willReturn(
                aResponse()
                    .withHeader("Content-Type", "application/json")
                    .withBody("{\"access_token\":\"id-token\",\"expires_in\":300}")));
    identityServer.stubFor(
        WireMock.post(urlEqualTo("/api/v1/internal/permissions"))
            .willReturn(aResponse().withStatus(204)));
  }

  @Test
  void assignmentCreationRepublishesSubjectPermissions() throws Exception {
    String actor = "admin-" + UUID.randomUUID();
    bootstrapActor(actor, "security.role.manage", "project.read");
    RoleResponse targetRole = newRole("project.read");
    String subject = "subject-" + UUID.randomUUID();

    mockMvc
        .perform(
            post("/api/v1/assignments")
                .with(
                    jwt()
                        .jwt(builder -> builder.subject(actor))
                        .authorities(new SimpleGrantedAuthority(MANAGE)))
                .contentType(MediaType.APPLICATION_JSON)
                .content(
                    "{\"subjectId\":\"%s\",\"roleCode\":\"%s\",\"scopeType\":\"PLATFORM\"}"
                        .formatted(subject, targetRole.code())))
        .andExpect(status().isCreated());

    identityServer.verify(
        postRequestedFor(urlEqualTo("/api/v1/internal/permissions"))
            .withRequestBody(containing("\"subject\":\"" + subject + "\""))
            .withRequestBody(containing("project.read")));
  }

  @Test
  void identityFailureDoesNotBlockAssignment() throws Exception {
    identityServer.stubFor(
        WireMock.post(urlEqualTo("/api/v1/internal/permissions"))
            .willReturn(aResponse().withStatus(503)));

    String actor = "admin-" + UUID.randomUUID();
    bootstrapActor(actor, "security.role.manage", "project.read");
    RoleResponse targetRole = newRole("project.read");
    String subject = "subject-" + UUID.randomUUID();

    mockMvc
        .perform(
            post("/api/v1/assignments")
                .with(
                    jwt()
                        .jwt(builder -> builder.subject(actor))
                        .authorities(new SimpleGrantedAuthority(MANAGE)))
                .contentType(MediaType.APPLICATION_JSON)
                .content(
                    "{\"subjectId\":\"%s\",\"roleCode\":\"%s\",\"scopeType\":\"PLATFORM\"}"
                        .formatted(subject, targetRole.code())))
        .andExpect(status().isCreated());
  }

  @Test
  void resyncEndpointRepublishesAllActiveSubjects() throws Exception {
    String actor = "admin-" + UUID.randomUUID();
    bootstrapActor(actor, "security.role.manage", "project.read");
    String subject = "subject-" + UUID.randomUUID();
    RoleResponse targetRole = newRole("project.read");
    saveAssignment(subject, targetRole.id(), ScopeType.PLATFORM, null, AssignmentState.ACTIVE);

    mockMvc
        .perform(
            post("/api/v1/assignments/permissions/resync")
                .with(
                    jwt()
                        .jwt(builder -> builder.subject(actor))
                        .authorities(new SimpleGrantedAuthority(MANAGE))))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.subjects").value(org.hamcrest.Matchers.greaterThanOrEqualTo(2)))
        .andExpect(jsonPath("$.published").value(org.hamcrest.Matchers.greaterThanOrEqualTo(2)))
        .andExpect(jsonPath("$.failed").value(0));

    identityServer.verify(
        postRequestedFor(urlEqualTo("/api/v1/internal/permissions"))
            .withRequestBody(containing("\"subject\":\"" + subject + "\"")));
  }

  private RoleResponse newRole(String... permissionCodes) {
    String code = "ROLE_" + UUID.randomUUID().toString().substring(0, 8);
    RoleResponse role =
        roleService.create(new RoleCreateRequest(code, "Role " + code, null), "setup");
    for (String permissionCode : permissionCodes) {
      roleService.grantPermission(role.id(), permissionCode, "setup");
    }
    return role;
  }

  private void bootstrapActor(String actorId, String... permissionCodes) {
    RoleResponse role = newRole(permissionCodes);
    saveAssignment(actorId, role.id(), ScopeType.PLATFORM, null, AssignmentState.ACTIVE);
  }

  private void saveAssignment(
      String subjectId, UUID roleId, ScopeType scopeType, String scopeId, AssignmentState state) {
    Instant now = Instant.now();
    assignmentRepository.save(
        SubjectRoleAssignment.builder()
            .id(UUID.randomUUID())
            .subjectId(subjectId)
            .roleId(roleId)
            .scopeType(scopeType)
            .scopeId(scopeId)
            .state(state)
            .grantedBy("setup")
            .grantedAt(now)
            .createdAt(now)
            .updatedAt(now)
            .build());
  }
}
