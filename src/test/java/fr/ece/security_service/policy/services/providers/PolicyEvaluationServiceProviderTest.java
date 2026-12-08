package fr.ece.security_service.policy.services.providers;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

import fr.ece.security_service.enums.ScopeType;
import fr.ece.security_service.policy.dtos.response.PolicyEvaluationResponse;
import fr.ece.security_service.policy.entities.AuthorizationPolicy;
import fr.ece.security_service.policy.entities.PolicyState;
import fr.ece.security_service.policy.repository.AuthorizationPolicyRepository;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import tools.jackson.databind.ObjectMapper;

/** Tests unitaires du moteur d'evaluation des politiques (DEC-S8-02/03/04). */
@ExtendWith(MockitoExtension.class)
class PolicyEvaluationServiceProviderTest {

  private static final Instant NOW = Instant.parse("2026-12-09T08:00:00Z");
  private static final String DENY_READ =
      "{\"schemaVersion\":1,\"effect\":\"DENY\",\"actions\":[\"project.read\"]}";
  private static final String ALLOW_READ =
      "{\"schemaVersion\":1,\"effect\":\"ALLOW\",\"actions\":[\"project.read\"]}";

  @Mock private AuthorizationPolicyRepository repository;

  private PolicyEvaluationServiceProvider provider;

  @BeforeEach
  void setUp() {
    provider =
        new PolicyEvaluationServiceProvider(
            repository, new PolicyDefinitionParser(new ObjectMapper()));
  }

  @Test
  void returnsNoRestrictionWithoutMatchingPolicy() {
    when(repository.findApplicable(
            PolicyState.ACTIVE, ScopeType.PLATFORM, ScopeType.PLATFORM, null))
        .thenReturn(List.of());

    PolicyEvaluationResponse result =
        provider.evaluate("project.read", ScopeType.PLATFORM, null, Map.of());

    assertThat(result.denied()).isFalse();
    assertThat(result.policyVersion()).isNull();
  }

  @Test
  void deniesWhenMatchingPolicyHasDenyEffect() {
    AuthorizationPolicy policy = policy("POL_DENY", ScopeType.PLATFORM, null, 0, DENY_READ, 3L);
    when(repository.findApplicable(
            PolicyState.ACTIVE, ScopeType.PLATFORM, ScopeType.PLATFORM, null))
        .thenReturn(List.of(policy));

    PolicyEvaluationResponse result =
        provider.evaluate("project.read", ScopeType.PLATFORM, null, Map.of());

    assertThat(result.denied()).isTrue();
    assertThat(result.policyVersion()).isEqualTo("POL_DENY@3");
  }

  @Test
  void allowEffectDoesNotRestrictButIsRecorded() {
    AuthorizationPolicy policy = policy("POL_ALLOW", ScopeType.PLATFORM, null, 0, ALLOW_READ, 1L);
    when(repository.findApplicable(
            PolicyState.ACTIVE, ScopeType.PLATFORM, ScopeType.PLATFORM, null))
        .thenReturn(List.of(policy));

    PolicyEvaluationResponse result =
        provider.evaluate("project.read", ScopeType.PLATFORM, null, Map.of());

    assertThat(result.denied()).isFalse();
    assertThat(result.policyVersion()).isEqualTo("POL_ALLOW@1");
  }

  @Test
  void ignoresPolicyWhoseActionDoesNotMatch() {
    AuthorizationPolicy policy = policy("POL_DENY", ScopeType.PLATFORM, null, 0, DENY_READ, 1L);
    when(repository.findApplicable(
            PolicyState.ACTIVE, ScopeType.PLATFORM, ScopeType.PLATFORM, null))
        .thenReturn(List.of(policy));

    PolicyEvaluationResponse result =
        provider.evaluate("project.delete", ScopeType.PLATFORM, null, Map.of());

    assertThat(result.denied()).isFalse();
    assertThat(result.policyVersion()).isNull();
  }

  @Test
  void conditionMustBeSatisfiedByContext() {
    String definition =
        "{\"schemaVersion\":1,\"effect\":\"DENY\",\"actions\":[\"project.read\"],"
            + "\"conditions\":[{\"key\":\"env\",\"operator\":\"EQUALS\",\"values\":[\"prod\"]}]}";
    AuthorizationPolicy policy = policy("POL_ENV", ScopeType.PLATFORM, null, 0, definition, 1L);
    when(repository.findApplicable(
            PolicyState.ACTIVE, ScopeType.PLATFORM, ScopeType.PLATFORM, null))
        .thenReturn(List.of(policy));

    assertThat(
            provider
                .evaluate("project.read", ScopeType.PLATFORM, null, Map.of("env", "prod"))
                .denied())
        .isTrue();
    assertThat(
            provider
                .evaluate("project.read", ScopeType.PLATFORM, null, Map.of("env", "dev"))
                .denied())
        .isFalse();
    assertThat(provider.evaluate("project.read", ScopeType.PLATFORM, null, Map.of()).denied())
        .isFalse();
  }

  @Test
  void denyOverridesAndOrdersBySpecificityThenPriority() {
    AuthorizationPolicy allow = policy("POL_ALLOW", ScopeType.PLATFORM, null, 100, ALLOW_READ, 1L);
    AuthorizationPolicy deny = policy("POL_DENY", ScopeType.PROJECT, "proj-1", 0, DENY_READ, 2L);
    when(repository.findApplicable(
            PolicyState.ACTIVE, ScopeType.PLATFORM, ScopeType.PROJECT, "proj-1"))
        .thenReturn(List.of(allow, deny));

    PolicyEvaluationResponse result =
        provider.evaluate("project.read", ScopeType.PROJECT, "proj-1", Map.of());

    assertThat(result.denied()).isTrue();
    assertThat(result.policyVersion()).isEqualTo("POL_DENY@2,POL_ALLOW@1");
  }

  @Test
  void versionIsHashedWhenConcatenationExceeds32Characters() {
    AuthorizationPolicy policy =
        policy(
            "POL_VERY_LONG_CODE_FOR_HASHING_AAAAA",
            ScopeType.PLATFORM,
            null,
            0,
            DENY_READ,
            123456789L);
    when(repository.findApplicable(
            PolicyState.ACTIVE, ScopeType.PLATFORM, ScopeType.PLATFORM, null))
        .thenReturn(List.of(policy));

    String version =
        provider.evaluate("project.read", ScopeType.PLATFORM, null, Map.of()).policyVersion();

    assertThat(version).hasSize(32);
    assertThat(version).doesNotContain("@");
  }

  @Test
  void ignoresUnreadableStoredDefinition() {
    AuthorizationPolicy policy =
        policy("POL_BAD", ScopeType.PLATFORM, null, 0, "{\"allow\":true}", 1L);
    when(repository.findApplicable(
            PolicyState.ACTIVE, ScopeType.PLATFORM, ScopeType.PLATFORM, null))
        .thenReturn(List.of(policy));

    PolicyEvaluationResponse result =
        provider.evaluate("project.read", ScopeType.PLATFORM, null, Map.of());

    assertThat(result.denied()).isFalse();
    assertThat(result.policyVersion()).isNull();
  }

  private static AuthorizationPolicy policy(
      String code,
      ScopeType scopeType,
      String scopeId,
      int priority,
      String definition,
      Long version) {
    return AuthorizationPolicy.builder()
        .id(UUID.randomUUID())
        .code(code)
        .name(code)
        .definition(definition)
        .priority(priority)
        .scopeType(scopeType)
        .scopeId(scopeId)
        .state(PolicyState.ACTIVE)
        .version(version)
        .createdAt(NOW)
        .updatedAt(NOW)
        .build();
  }
}
