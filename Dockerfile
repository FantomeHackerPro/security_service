# syntax=docker/dockerfile:1
# ASPEN Security Service — image de production (déploiement Render, runtime Docker).
# Mêmes images de base (digests épinglés) que l'Identity Service.

# ---------- Stage 1 : build Maven ----------
FROM maven:3.9-eclipse-temurin-25@sha256:93b8a14ea2f412782e4e842651273b4d903e35cc496284f178fbbe2d67d00976 AS build
WORKDIR /build
COPY pom.xml .
RUN mvn -B -q dependency:go-offline || true
COPY src ./src
RUN mvn -B -Dmaven.test.skip=true package

# ---------- Stage 2 : runtime minimal non-root ----------
FROM eclipse-temurin:25-jre-noble@sha256:4d4dcd22a86e89648ddee73ca484ae307df38d26c33a7475fe0b0458d2da2c0e AS runtime

RUN groupadd --system --gid 10001 aspen \
 && useradd --system --uid 10001 --gid aspen --home-dir /app --shell /usr/sbin/nologin aspen \
 && mkdir -p /app && chown aspen:aspen /app

WORKDIR /app
COPY --from=build --chown=aspen:aspen /build/target/security-service-*.jar app.jar

ENV JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=75.0 -XX:+UseContainerSupport -Djava.security.egd=file:/dev/./urandom"

USER aspen
EXPOSE 10000

# Forme exec : java est PID 1 → SIGTERM propagé pour l'arrêt gracieux.
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
