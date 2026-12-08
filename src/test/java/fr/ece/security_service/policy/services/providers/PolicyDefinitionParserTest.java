package fr.ece.security_service.policy.services.providers;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import fr.ece.security_service.configs.InvalidRequestException;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.ObjectMapper;

/** Tests unitaires du parseur/validateur de definition de politique (DEC-S8-01). */
class PolicyDefinitionParserTest {

  private final PolicyDefinitionParser parser = new PolicyDefinitionParser(new ObjectMapper());

  @Test
  void blankDefinitionIsInert() {
    assertThat(parser.parse(null)).isNull();
    assertThat(parser.parse("")).isNull();
    assertThat(parser.parse("   ")).isNull();
  }

  @Test
  void parsesValidRuleWithConditions() {
    PolicyRule rule =
        parser.parse(
            "{\"schemaVersion\":1,\"effect\":\"deny\",\"actions\":[\"project.read\"],"
                + "\"conditions\":[{\"key\":\"env\",\"operator\":\"in\","
                + "\"values\":[\"prod\",\"staging\"]}]}");

    assertThat(rule.schemaVersion()).isEqualTo(1);
    assertThat(rule.effect()).isEqualTo(PolicyRule.Effect.DENY);
    assertThat(rule.actions()).containsExactly("project.read");
    assertThat(rule.conditions()).hasSize(1);
    PolicyRule.PolicyCondition condition = rule.conditions().get(0);
    assertThat(condition.key()).isEqualTo("env");
    assertThat(condition.operator()).isEqualTo(PolicyRule.Operator.IN);
    assertThat(condition.values()).containsExactly("prod", "staging");
  }

  @Test
  void absentActionsMeansAllActionsAndNoConditions() {
    PolicyRule rule = parser.parse("{\"schemaVersion\":1,\"effect\":\"ALLOW\"}");

    assertThat(rule.actions()).isEmpty();
    assertThat(rule.conditions()).isEmpty();
    assertThat(rule.matchesAction("anything")).isTrue();
  }

  @Test
  void rejectsMissingOrUnsupportedSchemaVersion() {
    assertThatThrownBy(() -> parser.parse("{\"effect\":\"DENY\"}"))
        .isInstanceOf(InvalidRequestException.class);
    assertThatThrownBy(() -> parser.parse("{\"schemaVersion\":2,\"effect\":\"DENY\"}"))
        .isInstanceOf(InvalidRequestException.class);
  }

  @Test
  void rejectsUnknownEffect() {
    assertThatThrownBy(() -> parser.parse("{\"schemaVersion\":1,\"effect\":\"NOPE\"}"))
        .isInstanceOf(InvalidRequestException.class);
  }

  @Test
  void rejectsMalformedOrNonObjectDefinition() {
    assertThatThrownBy(() -> parser.parse("{not json")).isInstanceOf(InvalidRequestException.class);
    assertThatThrownBy(() -> parser.parse("[1,2,3]")).isInstanceOf(InvalidRequestException.class);
  }

  @Test
  void rejectsConditionWithoutValues() {
    assertThatThrownBy(
            () ->
                parser.parse(
                    "{\"schemaVersion\":1,\"effect\":\"DENY\",\"conditions\":"
                        + "[{\"key\":\"env\",\"operator\":\"IN\"}]}"))
        .isInstanceOf(InvalidRequestException.class);
  }

  @Test
  void rejectsSingleValueOperatorWithMultipleValues() {
    assertThatThrownBy(
            () ->
                parser.parse(
                    "{\"schemaVersion\":1,\"effect\":\"DENY\",\"conditions\":"
                        + "[{\"key\":\"env\",\"operator\":\"EQUALS\",\"values\":[\"a\",\"b\"]}]}"))
        .isInstanceOf(InvalidRequestException.class);
  }

  @Test
  void validateIsNoOpForBlankDefinitionAndRejectsInvalid() {
    parser.validate(null);
    parser.validate("  ");
    assertThatThrownBy(() -> parser.validate("{\"allow\":true}"))
        .isInstanceOf(InvalidRequestException.class);
  }
}
