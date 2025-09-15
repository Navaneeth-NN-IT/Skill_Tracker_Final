package com.example.skill_tracker_project.security;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

@Configuration
@EnableMethodSecurity
public class SecurityConfig {

    private final JwtAuthenticationFilter jwtAuthenticationFilter;
    
    // Explicit constructor for reliability
    public SecurityConfig(JwtAuthenticationFilter jwtAuthenticationFilter) {
        this.jwtAuthenticationFilter = jwtAuthenticationFilter;
    }

    @Bean
    public static PasswordEncoder passwordEncoder(){
        return new BCryptPasswordEncoder();
    }

    @Bean
    public AuthenticationManager authenticationManager(AuthenticationConfiguration configuration) throws Exception {
        return configuration.getAuthenticationManager();
    }

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {

        // --- THIS IS THE COMPLETE AND CORRECTED CONFIGURATION ---
        http
            // 1. Disable CSRF (Cross-Site Request Forgery) protection, as it's not needed for stateless JWT APIs
            .csrf(csrf -> csrf.disable())

            // 2. Set the session management to STATELESS. This is crucial.
            // It tells Spring Security not to create or use HTTP sessions, which also disables session-based CSRF.
            .sessionManagement(session -> session
                .sessionCreationPolicy(SessionCreationPolicy.STATELESS))

            // 3. Define authorization rules for all HTTP requests
            .authorizeHttpRequests((authorize) ->
                authorize
                    // Allow public access to Swagger UI and its API docs
                    .requestMatchers(
                        "/swagger-ui/**",
                        "/swagger-ui.html",
                        "/v3/api-docs/**"
                    ).permitAll()
                    
                    // Allow public access to authentication endpoints
                    .requestMatchers("/api/auth/**").permitAll()
                    
                    // Allow all OPTIONS requests for CORS preflight checks
                    .requestMatchers(HttpMethod.OPTIONS, "/**").permitAll()
                    
                    // All other requests must be authenticated
                    .anyRequest().authenticated()
            );

        // 4. Add our custom JWT filter to run before the standard authentication filter
        http.addFilterBefore(jwtAuthenticationFilter, UsernamePasswordAuthenticationFilter.class);

        return http.build();
    }
}