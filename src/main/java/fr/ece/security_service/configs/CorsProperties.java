package fr.ece.security_service.configs;

import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

/** Origines autorisees pour CORS, externalisees (R37). */
@ConfigurationProperties(prefix = "security.cors")
public record CorsProperties(List<String> allowedOrigins) {}
