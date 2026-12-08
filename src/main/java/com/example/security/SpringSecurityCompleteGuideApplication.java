package com.example.security;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

/**
 * Entry point for the Spring Security Complete Guide application.
 */
@SpringBootApplication
@ConfigurationPropertiesScan
public class SpringSecurityCompleteGuideApplication {

    public static void main(String[] args) {
        SpringApplication.run(SpringSecurityCompleteGuideApplication.class, args);
    }
}
