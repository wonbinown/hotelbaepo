package com.example.hotelres.common;

import jakarta.servlet.*;
import jakarta.servlet.http.*;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import io.github.bucket4j.*;

import java.io.IOException;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Component
@Order(50) // 🔁 더 뒤에서 돌도록 (인증 필터 이후로 밀고 싶으면 기존 10보다 큰 값으로)
public class RateLimitFilter implements Filter {

    private final Map<String, Bucket> buckets = new ConcurrentHashMap<>();

    // 정책: 1분에 60회 허용, 초기 버스트 60개
    // (지금은 안정화/테스트 중이라 널널하게 잡는 편이 안전)
    private Bucket newBucket() {
        Bandwidth limit = Bandwidth.classic(
                60,                                   // 분당 허용량
                Refill.greedy(60, Duration.ofMinutes(1))
        ).withInitialTokens(60);                      // 초기 버스트
        return Bucket.builder().addLimit(limit).build();
    }

    @Override
    public void doFilter(ServletRequest req, ServletResponse res, FilterChain chain)
            throws IOException, ServletException {

        HttpServletRequest request  = (HttpServletRequest) req;
        HttpServletResponse response = (HttpServletResponse) res;

        String uri = request.getRequestURI();

        // 정적/헬스 등은 제한 안 건다 (필요하면 /api/auth/login 같은 것도 임시로 풀 수 있음)
        if (isExemptUri(uri)) {
            chain.doFilter(req, res);
            return;
        }

        // 유저별 or IP별 키 생성
        String key = buildKey(request);

        Bucket bucket = buckets.computeIfAbsent(key, k -> newBucket());
        if (bucket.tryConsume(1)) {
            chain.doFilter(req, res);
        } else {
            write429(response);
        }
    }

    /** 
     * 리밋 예외 경로들
     * - 정적 파일들
     * - 헬스 체크
     * - (필요하면 로그인 직후에 호출되는 특정 API도 추가 가능)
     */
    private boolean isExemptUri(String uri) {
        if (uri.startsWith("/assets")) return true;
        if (uri.startsWith("/favicon")) return true;
        if (uri.startsWith("/health")) return true;
        if (uri.startsWith("/static")) return true;
        if (uri.matches("^/.*\\.(js|css|png|jpg|jpeg|gif|svg|ico|woff2?)$")) return true;

        // 👇 초기 테스트 동안에는 /api/ 전부 리밋 끄고 싶으면 이 줄 활성화
        // if (uri.startsWith("/api/")) return true;

        return false;
    }

    /**
     * 레이트리밋 key를 어떻게 만들지:
     * 1순위: 인증 필터가 심어둔 userId (가장 안정적, 유저마다 따로 버킷)
     * 2순위: Spring Security의 Principal (로그인된 경우)
     * 3순위: 클라이언트 IP (프록시 헤더 우선)
     */
    private String buildKey(HttpServletRequest request) {
        Object uidAttr = request.getAttribute("userId");
        if (uidAttr != null) {
            return "U:" + uidAttr;
        }

        if (request.getUserPrincipal() != null &&
            request.getUserPrincipal().getName() != null &&
            !request.getUserPrincipal().getName().isBlank()) {
            return "U:" + request.getUserPrincipal().getName();
        }

        String ip = getClientIp(request);
        return "IP:" + ip;
    }

    /**
     * nginx → 백엔드로 전달된 실제 클라이언트 IP 읽기
     * - X-Forwarded-For: 제일 앞(첫번째)이 실제 클라이언트
     * - X-Real-IP: 보조
     * - 마지막 fallback: getRemoteAddr()
     */
    private String getClientIp(HttpServletRequest req) {
        String fwd = req.getHeader("X-Forwarded-For");
        if (fwd != null && !fwd.isBlank()) {
            return fwd.split(",")[0].trim();
        }

        String real = req.getHeader("X-Real-IP");
        if (real != null && !real.isBlank()) {
            return real;
        }

        return req.getRemoteAddr();
    }

    private void write429(HttpServletResponse response) throws IOException {
        response.setStatus(429);
        response.setHeader("Retry-After", "30");
        response.setContentType("application/json;charset=UTF-8");
        response.getWriter().write("""
        {"code":"RATE_LIMIT","message":"요청이 너무 많습니다. 잠시 후에 다시 시도해주세요."}
        """);
    }
}
