package com.example.auth;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.authorization.AuthorizationManagerFactories;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.JdbcUserDetailsManager;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

import javax.sql.DataSource;

//@EnableMultiFactorAuthentication(authorities = {

/// /        FactorGrantedAuthority.PASSWORD_AUTHORITY,
/// /        FactorGrantedAuthority.OTT_AUTHORITY
//})
@SpringBootApplication
public class AuthApplication {

    public static void main(String[] args) {
        SpringApplication.run(AuthApplication.class, args);
    }

//    @Bean
//    SecurityFilterChain securityFilterChain(HttpSecurity security) {
//        return security
//                .authorizeHttpRequests(a -> a.anyRequest().authenticated())
//                .formLogin(Customizer.withDefaults())
//                .httpBasic(Customizer.withDefaults())
//                .build();
//    }

    @Bean
    Customizer<HttpSecurity> securityCustomizer() {
        var amf = AuthorizationManagerFactories
                .multiFactor()
                .requireFactors(FactorGrantedAuthority.OTT_AUTHORITY, FactorGrantedAuthority.PASSWORD_AUTHORITY)
                .build();

        return http -> http
                .oauth2AuthorizationServer(a -> a.oidc(Customizer.withDefaults()))
                .webAuthn(w -> w
                        .rpName("bootiful")
                        .allowedOrigins("http://localhost:8080")
                        .rpId("localhost")
                )
                .oneTimeTokenLogin(c -> {
                    c.tokenGenerationSuccessHandler((request, response,
                                                     oneTimeToken) -> {
                        var username = oneTimeToken.getUsername();
                        IO.println(username + " , please go to http://localhost:8080/login/ott?token=" +
                                oneTimeToken.getTokenValue());
                        response.getWriter().println("you've got console mail!");
                        response.setHeader(HttpHeaders.CONTENT_TYPE, MediaType.TEXT_PLAIN_VALUE);
//                    var r = new RedirectOneTimeTokenGenerationSuccessHandler("/email-success");
//                    r.handle(request , response,oneTimeToken);

                    });
                })
                .authorizeHttpRequests(a -> a.requestMatchers("/admin")
                        .access(amf.hasRole("ADMIN")));
    }


    @Bean
    JdbcUserDetailsManager jdbcUserDetailsManager(DataSource dataSource) {
        var u = new JdbcUserDetailsManager(dataSource);
        u.setEnableUpdatePassword(true);
        return u;
    }

    @Bean
    PasswordEncoder passwordEncoder() {
        return PasswordEncoderFactories.createDelegatingPasswordEncoder();
    }
}

// 3 factors
// * posession
// * inherence
// * knowledge

// authentication (who)
// authoirzation (what rights/privileges/permissions)
