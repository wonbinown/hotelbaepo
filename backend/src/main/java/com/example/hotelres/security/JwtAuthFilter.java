package com.example.hotelres.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

@Component
@RequiredArgsConstructor
public class JwtAuthFilter extends OncePerRequestFilter {
    private final JwtUtil jwt;
    private final UserDetailsServiceImpl uds;

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        String header = req.getHeader("Authorization");

        // ✅ 1️⃣ Authorization 헤더가 없거나 Bearer로 시작 안 하면 바로 통과
        if (!StringUtils.hasText(header) || !header.startsWith("Bearer ")) {
            chain.doFilter(req, res);
            return;
        }

        // ✅ 2️⃣ JWT가 있는 경우에만 인증 수행
        String token = header.substring(7);
        try {
            if (!jwt.isAccessToken(token)) throw new RuntimeException("not access token");
            String loginId = jwt.parse(token).getBody().getSubject();
            UserDetails user = uds.loadUserByUsername(loginId);
            var auth = new UsernamePasswordAuthenticationToken(user, null, user.getAuthorities());
            auth.setDetails(new WebAuthenticationDetailsSource().buildDetails(req));
            SecurityContextHolder.getContext().setAuthentication(auth);
        } catch (Exception ignored) {
            // 로그 찍고 싶으면 여기에
            // System.out.println("JWT 검증 실패: " + ignored.getMessage());
        }

        chain.doFilter(req, res);
    }
}
