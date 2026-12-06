# Stage 1: Build RogueEye Java backend with Maven on JDK 25
FROM eclipse-temurin:25-jdk AS builder

RUN apt-get update && apt-get install -y --no-install-recommends maven && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY pom.xml .
RUN mvn -B dependency:go-offline || true

COPY src ./src
RUN mvn -B compile dependency:copy-dependencies -DoutputDirectory=target/lib

# Stage 2: Minimal Java 25 JRE runtime for RogueEye HTTP Server
FROM eclipse-temurin:25-jre

WORKDIR /app
COPY --from=builder /build/target/classes /app/classes
COPY --from=builder /build/target/lib /app/lib
COPY client /app/client
COPY docs /app/docs
COPY trusted_profiles.json /app/trusted_profiles.json

EXPOSE 8080

ENV ROGUEEYE_DB_URL="jdbc:mysql://mysql:3306/rogueeye?allowPublicKeyRetrieval=true&useSSL=false"
ENV ROGUEEYE_DB_USER="rogueeye"
ENV ROGUEEYE_DB_PASSWORD="rogueeye_pass"

ENTRYPOINT ["java", "-cp", "/app/classes:/app/lib/*", "com.rogueeye.RogueEyeServer"]
