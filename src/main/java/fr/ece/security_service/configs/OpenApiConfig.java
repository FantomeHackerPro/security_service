package fr.ece.security_service.configs;

import io.swagger.v3.oas.models.Components;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.PathItem.HttpMethod;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.media.Content;
import io.swagger.v3.oas.models.media.IntegerSchema;
import io.swagger.v3.oas.models.media.MediaType;
import io.swagger.v3.oas.models.media.ObjectSchema;
import io.swagger.v3.oas.models.media.Schema;
import io.swagger.v3.oas.models.media.StringSchema;
import io.swagger.v3.oas.models.responses.ApiResponse;
import io.swagger.v3.oas.models.responses.ApiResponses;
import io.swagger.v3.oas.models.security.SecurityRequirement;
import io.swagger.v3.oas.models.security.SecurityScheme;
import java.util.Set;
import org.springdoc.core.customizers.OpenApiCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Documentation d'API generee: metadonnees, schema d'authentification Bearer JWT, schema d'erreur
 * unique et reponses d'erreur standard documentees sur chaque operation. Le contrat OpenAPI est
 * publie sur {@code /v3/api-docs}.
 */
@Configuration
public class OpenApiConfig {

  private static final String BEARER_SCHEME = "bearerAuth";
  private static final String ERROR_SCHEMA = "ApiErrorResponse";
  private static final String ERROR_REF = "#/components/schemas/" + ERROR_SCHEMA;
  private static final String JSON = "application/json";

  /** Chemins de creation d'une ressource a code unique: une seconde creation entre en conflit. */
  private static final Set<String> CREATE_PATHS =
      Set.of("/api/v1/permissions", "/api/v1/roles", "/api/v1/policies");

  @Bean
  OpenAPI securityServiceOpenApi() {
    return new OpenAPI()
        .info(
            new Info()
                .title("ASPEN Security Service API")
                .version("v1")
                .description(
                    "Service d'autorisation centralise d'ASPEN : roles, permissions, affectations,"
                        + " decisions, politiques et audit."))
        .addSecurityItem(new SecurityRequirement().addList(BEARER_SCHEME))
        .components(
            new Components()
                .addSecuritySchemes(
                    BEARER_SCHEME,
                    new SecurityScheme()
                        .type(SecurityScheme.Type.HTTP)
                        .scheme("bearer")
                        .bearerFormat("JWT")));
  }

  /**
   * Ajoute a chaque operation les reponses d'erreur standard du service: 400 (requete invalide),
   * 401 (authentification requise), 403 (acces refuse), 404 (ressource introuvable pour les chemins
   * parametres) et 409 (conflit sur les creations a code unique).
   */
  @Bean
  OpenApiCustomizer securityServiceErrorResponses() {
    return openApi -> {
      if (openApi.getComponents() == null) {
        openApi.setComponents(new Components());
      }
      openApi.getComponents().addSchemas(ERROR_SCHEMA, apiErrorSchema());
      if (openApi.getPaths() == null) {
        return;
      }
      openApi
          .getPaths()
          .forEach(
              (path, pathItem) ->
                  pathItem
                      .readOperationsMap()
                      .forEach(
                          (method, operation) -> {
                            ApiResponses responses = operation.getResponses();
                            responses.addApiResponse("400", error("Requete invalide"));
                            responses.addApiResponse("401", error("Authentification requise"));
                            responses.addApiResponse("403", error("Acces refuse"));
                            if (path.contains("{id}")) {
                              responses.addApiResponse("404", error("Ressource introuvable"));
                            }
                            if (method == HttpMethod.POST && CREATE_PATHS.contains(path)) {
                              responses.addApiResponse(
                                  "409", error("Conflit : ressource deja existante"));
                            }
                            if (path.startsWith("/api/v1/security/sessions")) {
                              responses.addApiResponse(
                                  "503", error("Dependance (Keycloak) indisponible"));
                            }
                          }));
    };
  }

  private static ApiResponse error(String description) {
    Schema<Object> ref = new Schema<>();
    ref.set$ref(ERROR_REF);
    return new ApiResponse()
        .description(description)
        .content(new Content().addMediaType(JSON, new MediaType().schema(ref)));
  }

  private static Schema<?> apiErrorSchema() {
    return new ObjectSchema()
        .addProperty("timestamp", new StringSchema().format("date-time"))
        .addProperty("status", new IntegerSchema().format("int32"))
        .addProperty("code", new StringSchema())
        .addProperty("message", new StringSchema())
        .addProperty("path", new StringSchema())
        .addProperty("traceId", new StringSchema());
  }
}
