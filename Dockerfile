FROM eclipse-temurin:25-jdk AS build
WORKDIR /workspace

COPY mvnw pom.xml ./
COPY .mvn .mvn
COPY src src

RUN chmod +x mvnw \
    && ./mvnw -B -DskipTests package

FROM eclipse-temurin:25-jre
WORKDIR /app

RUN useradd --system --uid 10001 --create-home app
COPY --from=build /workspace/target/boot-idp-auth-server-0.0.1-SNAPSHOT.jar app.jar
USER 10001

EXPOSE 9014
ENTRYPOINT ["java", "-jar", "app.jar"]
