package fr.ece.security_service.policy.services.providers;

import fr.ece.security_service.configs.InvalidRequestException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * Lit et valide la definition d'une politique (DEC-S8-01). La definition est un JSON typé {@code {
 * schemaVersion, effect, actions[], conditions[] }} ; {@code schemaVersion} doit valoir {@code 1}.
 * La validation est appliquee a l'ecriture (creation/modification) : toute definition non vide
 * invalide leve {@link InvalidRequestException} (400). Une definition nulle ou vide est autorisee
 * et rend la politique <b>inerte</b> (aucune restriction).
 */
@Component
public class PolicyDefinitionParser {

  private static final String FIELD_SCHEMA_VERSION = "schemaVersion";
  private static final String FIELD_EFFECT = "effect";
  private static final String FIELD_ACTIONS = "actions";
  private static final String FIELD_CONDITIONS = "conditions";
  private static final String FIELD_KEY = "key";
  private static final String FIELD_OPERATOR = "operator";
  private static final String FIELD_VALUES = "values";

  private final ObjectMapper objectMapper;

  public PolicyDefinitionParser(ObjectMapper objectMapper) {
    this.objectMapper = objectMapper;
  }

  /**
   * Valide une definition a l'ecriture (creation/modification) : echoue en 400 si elle est non vide
   * et invalide. Aucune regle n'est conservee par cet appel.
   */
  public void validate(String definition) {
    parse(definition);
  }

  /**
   * @return la regle interpretee, ou {@code null} si la definition est nulle/vide (politique
   *     inerte). Leve {@link InvalidRequestException} si la definition est non vide et invalide.
   */
  public PolicyRule parse(String definition) {
    if (!StringUtils.hasText(definition)) {
      return null;
    }
    JsonNode root = read(definition);
    PolicyRule.Effect effect = readEffect(root);
    return new PolicyRule(
        PolicyRule.SUPPORTED_SCHEMA_VERSION, effect, readActions(root), readConditions(root));
  }

  private JsonNode read(String definition) {
    JsonNode root;
    try {
      root = objectMapper.readTree(definition);
    } catch (JacksonException malformed) {
      throw new InvalidRequestException("Definition de politique invalide: JSON illisible");
    }
    if (root == null || !root.isObject()) {
      throw new InvalidRequestException("Definition de politique invalide: objet JSON attendu");
    }
    JsonNode schemaVersion = root.get(FIELD_SCHEMA_VERSION);
    if (schemaVersion == null
        || schemaVersion.isNull()
        || schemaVersion.asInt(-1) != PolicyRule.SUPPORTED_SCHEMA_VERSION) {
      throw new InvalidRequestException(
          "Definition de politique invalide: "
              + FIELD_SCHEMA_VERSION
              + " "
              + PolicyRule.SUPPORTED_SCHEMA_VERSION
              + " attendu");
    }
    return root;
  }

  private static PolicyRule.Effect readEffect(JsonNode root) {
    String label = root.path(FIELD_EFFECT).asString("");
    try {
      return PolicyRule.Effect.valueOf(label.trim().toUpperCase(Locale.ROOT));
    } catch (IllegalArgumentException unknownEffect) {
      throw new InvalidRequestException(
          "Definition de politique invalide: " + FIELD_EFFECT + " ALLOW ou DENY attendu");
    }
  }

  private static List<String> readActions(JsonNode root) {
    JsonNode node = root.get(FIELD_ACTIONS);
    if (node == null || node.isNull()) {
      return List.of();
    }
    if (!node.isArray()) {
      throw new InvalidRequestException(
          "Definition de politique invalide: " + FIELD_ACTIONS + " doit etre une liste");
    }
    List<String> actions = new ArrayList<>(node.size());
    for (int index = 0; index < node.size(); index++) {
      String action = node.get(index).asString("");
      if (!StringUtils.hasText(action)) {
        throw new InvalidRequestException(
            "Definition de politique invalide: " + FIELD_ACTIONS + " contient un code vide");
      }
      actions.add(action.trim());
    }
    return List.copyOf(actions);
  }

  private static List<PolicyRule.PolicyCondition> readConditions(JsonNode root) {
    JsonNode node = root.get(FIELD_CONDITIONS);
    if (node == null || node.isNull()) {
      return List.of();
    }
    if (!node.isArray()) {
      throw new InvalidRequestException(
          "Definition de politique invalide: " + FIELD_CONDITIONS + " doit etre une liste");
    }
    List<PolicyRule.PolicyCondition> conditions = new ArrayList<>(node.size());
    for (int index = 0; index < node.size(); index++) {
      conditions.add(readCondition(node.get(index)));
    }
    return List.copyOf(conditions);
  }

  private static PolicyRule.PolicyCondition readCondition(JsonNode node) {
    if (node == null || !node.isObject()) {
      throw new InvalidRequestException("Definition de politique invalide: condition mal formee");
    }
    String key = node.path(FIELD_KEY).asString("");
    if (!StringUtils.hasText(key)) {
      throw new InvalidRequestException("Definition de politique invalide: condition sans cle");
    }
    PolicyRule.Operator operator = readOperator(node);
    List<String> values = readValues(node);
    boolean singleValue =
        operator == PolicyRule.Operator.EQUALS || operator == PolicyRule.Operator.NOT_EQUALS;
    if (singleValue && values.size() != 1) {
      throw new InvalidRequestException(
          "Definition de politique invalide: " + operator + " attend une valeur unique");
    }
    return new PolicyRule.PolicyCondition(key.trim(), operator, values);
  }

  private static PolicyRule.Operator readOperator(JsonNode node) {
    String label = node.path(FIELD_OPERATOR).asString("");
    try {
      return PolicyRule.Operator.valueOf(label.trim().toUpperCase(Locale.ROOT));
    } catch (IllegalArgumentException unknownOperator) {
      throw new InvalidRequestException(
          "Definition de politique invalide: " + FIELD_OPERATOR + " inconnu: " + label);
    }
  }

  private static List<String> readValues(JsonNode node) {
    JsonNode values = node.get(FIELD_VALUES);
    if (values == null || !values.isArray() || values.isEmpty()) {
      throw new InvalidRequestException(
          "Definition de politique invalide: condition sans " + FIELD_VALUES);
    }
    List<String> result = new ArrayList<>(values.size());
    for (int index = 0; index < values.size(); index++) {
      result.add(values.get(index).asString(""));
    }
    return List.copyOf(result);
  }
}
