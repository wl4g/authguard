package com.authguard.usecases.config;

import com.wl4g.authguard.sdk.authz.AuthguardAuthzClient;
import com.wl4g.authguard.sdk.authz.filter.AuthguardAccessInterceptor;
import com.wl4g.authguard.sdk.authz.util.AuthguardUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@Configuration
public class AuthguardAccessInterceptorConfiguration implements WebMvcConfigurer {
  private static final Logger AUTHGUARD_LOGGER =
      LoggerFactory.getLogger("com.wl4g.authguard.sdk.e2e");

  private final Environment environment;

  public AuthguardAccessInterceptorConfiguration(Environment environment) {
    this.environment = environment;
    AuthguardUtils.configureLogger(
        (level, event, fields) -> {
          if (level == AuthguardUtils.LogLevel.WARN) {
            AUTHGUARD_LOGGER.warn("event={} fields={}", event, fields);
          } else {
            AUTHGUARD_LOGGER.info("event={} fields={}", event, fields);
          }
        });
  }

  @Bean(destroyMethod = "close")
  public AuthguardAccessInterceptor authguardAccessInterceptor() {
    String application = environment.acceptsProfiles(Profiles.of("jpa"))
        ? "growth-job-service-java-jpa" : "growth-job-service-java-jdbc";
    return AuthguardAuthzClient.fromEnv().forApplication(application).forSpringInterceptor();
  }

  @Override
  public void addInterceptors(InterceptorRegistry registry) {
    registry.addInterceptor(authguardAccessInterceptor()).addPathPatterns(
        "/customer-growth/jobs", "/customer-growth/jobs/**",
        "/customer-growth/workspace/*/project/*/jobs", "/customer-growth/workspace/*/project/*/jobs/*");
  }
}
