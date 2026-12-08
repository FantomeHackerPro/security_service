package fr.ece.security_service.assignment.controllers.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import fr.ece.security_service.assignment.entities.AssignmentState;
import fr.ece.security_service.assignment.entities.SubjectRoleAssignment;
import fr.ece.security_service.assignment.repository.SubjectRoleAssignmentRepository;
import fr.ece.security_service.audit.dtos.response.SecurityChangeAuditResponse;
import fr.ece.security_service.audit.entities.AuditTargetType;
import fr.ece.security_service.audit.entities.ChangeType;
import fr.ece.security_service.audit.services.AuditService;
import fr.ece.security_service.common.dtos.response.PagedResponse;
import fr.ece.security_service.enums.ScopeType;
import fr.ece.security_service.role.dtos.request.RoleCreateRequest;
import fr.ece.security_service.role.dtos.response.RoleResponse;
import fr.ece.security_service.role.services.RoleService;
import fr.ece.security_service.support.AbstractIntegrationTest;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.web.servlet.MockMvc;

/**
 * Tests d'integration du module assignment (SEC-F-004, SEC-F-005, SEC-F-010, SEC-F-013, SEC-F-016,
 * SEC-F-018 ; R9, R14, R16) : persistance reelle (Testcontainers), idempotence des affectations,
 * droits effectifs, anti-escalade et protection Owner, coherence de portee, autorisations et codes
 * d'erreur.
 */
@AutoConfigureMockMvc
class AssignmentIntegrationTest extends AbstractIntegrationTest {

  private static final String MANAGE = "security.assignment.manage";
  private static final String READ = "security.assignment.read";

  @Autowired private MockMvc mockMvc;
  @Autowired private AuditService auditService;
  @Autowired private RoleService roleService;
  @Autowired private SubjectRoleAssignmentRepository assignmentRepository;

  @Test
  void createIsIdempotentAndAudits() throws Exception {
    String actor = "admin-" + UUID.randomUUID();
    bootstrapActor(actor, "project.read");
    String targetCode = newRole("project.read").code();
    String subject = "subject-" + UUID.randomUUID();

    String body =
        "{\"subjectId\":\"%s\",\"roleCode\":\"%s\",\"scopeType\":\"PLATFORM\"}"
            .formatted(subject, targetCode);

    String created =
        mockMvc
            .perform(
                post("/api/v1/assignments")
                    .with(
                        jwt()
                            .jwt(builder -> builder.subject(actor))
                            .authorities(new SimpleGrantedAuthority(MANAGE)))
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(body))
            .andExpect(status().isCreated())
            .andExpect(jsonPath("$.state").value("ACTIVE"))
            .andExpect(jsonPath("$.scopeType").value("PLATFORM"))
            .andExpect(jsonPath("$.grantedBy").value(actor))
            .andReturn()
            .getResponse()
            .getContentAsString();
    String id = JsonPath.read(created, "$.id");

    // Deuxieme affectation identique : idempotente (R14, SEC-F-018), meme identifiant.
    mockMvc
        .perform(
            post("/api/v1/assignments")
                .with(
                    jwt()
                        .jwt(builder -> builder.subject(actor))
                        .authorities(new SimpleGrantedAuthority(MANAGE)))
                .contentType(MediaType.APPLICATION_JSON)
                .content(body))
        .andExpect(status().isCreated())
        .andExpect(jsonPath("$.id").value(id));

    mockMvc
        .perform(
            get("/api/v1/assignments/{id}", id)
                .with(jwt().authorities(new SimpleGrantedAuthority(READ))))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.id").value(id));

    PagedResponse<SecurityChangeAuditResponse> changes = auditService.findChanges(0, 200);
    List<SecurityChangeAuditResponse> entries =
        changes.content().stream()
            .filter(
                entry ->
                    entry.targetType() == AuditTargetType.ASSIGNMENT && id.equals(entry.targetId()))
            .toList();
    assertThat(entries).hasSize(1);
    assertThat(entries.get(0).changeType()).isEqualTo(ChangeType.ASSIGNMENT);
  }

  @Test
  void changeStateDeactivatesAndAuditsRevocation() throws Exception {
    String actor = "admin-" + UUID.randomUUID();
    bootstrapActor(actor, "project.read");
    String targetCode = newRole("project.read").code();
    String id = createAssignment(actor, targetCode, "subject-" + UUID.randomUUID());

    mockMvc
        .perform(
            post("/api/v1/assignments/{id}/state", id)
                .with(
                    jwt()
                        .jwt(builder -> builder.subject(actor))
                        .authorities(new SimpleGrantedAuthority(MANAGE)))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"state\":\"INACTIVE\"}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.state").value("INACTIVE"));

    PagedResponse<SecurityChangeAuditResponse> changes = auditService.findChanges(0, 200);
    assertThat(changes.content())
        .anyMatch(
            entry ->
                entry.targetType() == AuditTargetType.ASSIGNMENT
                    && id.equals(entry.targetId())
                    && entry.changeType() == ChangeType.REVOCATION);
  }

  @Test
  void effectiveRightsUnionsPlatformAndScopeAndDeduplicates() throws Exception {
    RoleResponse roleA = newRole("project.read");
    RoleResponse roleB = newRole("project.read", "project.delete");
    String subject = "subject-" + UUID.randomUUID();
    saveAssignment(subject, roleA.id(), ScopeType.PLATFORM, null, AssignmentState.ACTIVE);
    saveAssignment(subject, roleB.id(), ScopeType.ORGANIZATION, "org-1", AssignmentState.ACTIVE);

    String payload =
        mockMvc
            .perform(
                get("/api/v1/assignments/effective-rights")
                    .param("subjectId", subject)
                    .param("scopeType", "ORGANIZATION")
                    .param("scopeId", "org-1")
                    .with(jwt().authorities(new SimpleGrantedAuthority(READ))))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.subjectId").value(subject))
            .andReturn()
            .getResponse()
            .getContentAsString();

    List<String> roleCodes = JsonPath.read(payload, "$.roleCodes");
    List<String> permissionCodes = JsonPath.read(payload, "$.permissionCodes");
    assertThat(roleCodes).containsExactlyInAnyOrder(roleA.code(), roleB.code());
    assertThat(permissionCodes).containsExactly("project.delete", "project.read");
  }

  @Test
  void createRejectsEscalationWhenActorLacksPermission() throws Exception {
    String actor = "admin-" + UUID.randomUUID();
    bootstrapActor(actor, "project.read");
    String targetCode = newRole("project.delete").code();

    mockMvc
        .perform(
            post("/api/v1/assignments")
                .with(
                    jwt()
                        .jwt(builder -> builder.subject(actor))
                        .authorities(new SimpleGrantedAuthority(MANAGE)))
                .contentType(MediaType.APPLICATION_JSON)
                .content(
                    "{\"subjectId\":\"subject-x\",\"roleCode\":\"%s\",\"scopeType\":\"PLATFORM\"}"
                        .formatted(targetCode)))
        .andExpect(status().isForbidden())
        .andExpect(jsonPath("$.code").value("FORBIDDEN"));
  }

  @Test
  void changeStateRejectsEscalationOnOwnerRole() throws Exception {
    // Le role cible detient une permission sensible (organization.delete, owner_only) que l'acteur
    // ne detient pas : protection Owner (SEC-F-010) via la regle de sous-ensemble.
    String stateActor = "admin-" + UUID.randomUUID();
    bootstrapActor(stateActor, "project.read");
    RoleResponse target = newRole("organization.delete");
    String subject = "subject-" + UUID.randomUUID();
    saveAssignment(subject, target.id(), ScopeType.PLATFORM, null, AssignmentState.ACTIVE);

    SubjectRoleAssignment assignment =
        assignmentRepository.findAll().stream()
            .filter(a -> subject.equals(a.getSubjectId()))
            .findFirst()
            .orElseThrow();

    mockMvc
        .perform(
            post("/api/v1/assignments/{id}/state", assignment.getId())
                .with(
                    jwt()
                        .jwt(builder -> builder.subject(stateActor))
                        .authorities(new SimpleGrantedAuthority(MANAGE)))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"state\":\"INACTIVE\"}"))
        .andExpect(status().isForbidden())
        .andExpect(jsonPath("$.code").value("FORBIDDEN"));
  }

  @Test
  void createRejectsInconsistentScope() throws Exception {
    String actor = "admin-" + UUID.randomUUID();
    bootstrapActor(actor, "project.read");

    // PLATFORM avec scopeId : incoherent (R16).
    mockMvc
        .perform(
            post("/api/v1/assignments")
                .with(
                    jwt()
                        .jwt(builder -> builder.subject(actor))
                        .authorities(new SimpleGrantedAuthority(MANAGE)))
                .contentType(MediaType.APPLICATION_JSON)
                .content(
                    "{\"subjectId\":\"s\",\"roleCode\":\"X\",\"scopeType\":\"PLATFORM\",\"scopeId\":\"org-1\"}"))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.code").value("VALIDATION_ERROR"));

    // ORGANIZATION sans scopeId : incoherent (R16).
    mockMvc
        .perform(
            post("/api/v1/assignments")
                .with(
                    jwt()
                        .jwt(builder -> builder.subject(actor))
                        .authorities(new SimpleGrantedAuthority(MANAGE)))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"subjectId\":\"s\",\"roleCode\":\"X\",\"scopeType\":\"ORGANIZATION\"}"))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.code").value("VALIDATION_ERROR"));
  }

  @Test
  void createReturnsNotFoundForUnknownRole() throws Exception {
    String actor = "admin-" + UUID.randomUUID();
    bootstrapActor(actor, "project.read");

    mockMvc
        .perform(
            post("/api/v1/assignments")
                .with(
                    jwt()
                        .jwt(builder -> builder.subject(actor))
                        .authorities(new SimpleGrantedAuthority(MANAGE)))
                .contentType(MediaType.APPLICATION_JSON)
                .content(
                    "{\"subjectId\":\"s\",\"roleCode\":\"INCONNU_%s\",\"scopeType\":\"PLATFORM\"}"
                        .formatted(UUID.randomUUID().toString().substring(0, 8))))
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("NOT_FOUND"));
  }

  @Test
  void createRejectsInvalidBody() throws Exception {
    mockMvc
        .perform(
            post("/api/v1/assignments")
                .with(jwt().authorities(new SimpleGrantedAuthority(MANAGE)))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"roleCode\":\"X\",\"scopeType\":\"PLATFORM\"}"))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.code").value("VALIDATION_ERROR"));
  }

  @Test
  void findByIdReturnsNotFoundForUnknownId() throws Exception {
    mockMvc
        .perform(
            get("/api/v1/assignments/{id}", UUID.randomUUID())
                .with(jwt().authorities(new SimpleGrantedAuthority(READ))))
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("NOT_FOUND"));
  }

  @Test
  void listRequiresAuthentication() throws Exception {
    mockMvc.perform(get("/api/v1/assignments")).andExpect(status().isUnauthorized());
  }

  @Test
  void readRequiresReadAuthority() throws Exception {
    mockMvc.perform(get("/api/v1/assignments").with(jwt())).andExpect(status().isForbidden());
  }

  @Test
  void writeRequiresManageAuthority() throws Exception {
    mockMvc
        .perform(
            post("/api/v1/assignments")
                .with(jwt().authorities(new SimpleGrantedAuthority(READ)))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"subjectId\":\"s\",\"roleCode\":\"X\",\"scopeType\":\"PLATFORM\"}"))
        .andExpect(status().isForbidden());
  }

  private String createAssignment(String actor, String roleCode, String subject) throws Exception {
    String created =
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
                            .formatted(subject, roleCode)))
            .andExpect(status().isCreated())
            .andReturn()
            .getResponse()
            .getContentAsString();
    return JsonPath.read(created, "$.id");
  }

  /** Cree un role portant les permissions demandees (catalogue seede, S2). */
  private RoleResponse newRole(String... permissionCodes) {
    String code = "ROLE_" + UUID.randomUUID().toString().substring(0, 8);
    RoleResponse role =
        roleService.create(new RoleCreateRequest(code, "Role " + code, null), "setup");
    for (String permissionCode : permissionCodes) {
      roleService.grantPermission(role.id(), permissionCode, "setup");
    }
    return role;
  }

  /**
   * Etalonne l'acteur avec un role PLATFORM portant les permissions demandees. Le bootstrap passe
   * directement par le repository afin de rompre le verrou d'amarçage (anti-escalade, SEC-F-016) :
   * l'anti-escalade est justement ce que les tests verifient, il ne peut donc pas servir a
   * s'auto-provisionner.
   */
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
