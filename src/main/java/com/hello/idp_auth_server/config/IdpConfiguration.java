package com.hello.idp_auth_server.config;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Configuration;

@Configuration
@EnableConfigurationProperties(IdpProperties.class)
public class IdpConfiguration {
}
