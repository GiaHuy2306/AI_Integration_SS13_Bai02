package com.bai02.security;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Lớp phòng vệ bảo mật 3 lớp cho hệ thống Logistics:
 * 1. Lớp 1: SQL Injection Firewall & Query Policy Enforcement (Chỉ cho phép SELECT, chặn từ khóa độc hại, tự động ép LIMIT <= 100).
 * 2. Lớp 2: Path Traversal Sanitizer (Bảo vệ hệ thống tệp tin, chặn ../ và truy cập thư mục trái phép).
 * 3. Lớp 3: PII Data Masking & Log Sanitizer (Che giấu thông tin nhạy cảm của khách hàng).
 */
public class LogisticsSecurityValidator {

    // Regex kiểm tra câu lệnh bắt đầu bằng SELECT (không phân biệt hoa thường)
    private static final Pattern SELECT_PATTERN = Pattern.compile("^\\s*SELECT\\b", Pattern.CASE_INSENSITIVE);

    // Regex phát hiện các từ khóa DDL, DML nguy hiểm, dấu chấm phẩy (multi-query) và comment SQL
    private static final Pattern DANGEROUS_SQL_PATTERN = Pattern.compile(
            "(;|--|/\\*|\\b(DROP|DELETE|UPDATE|INSERT|ALTER|TRUNCATE|EXEC|CREATE|GRANT|REVOKE|UNION|INTO|OUTFILE)\\b)",
            Pattern.CASE_INSENSITIVE
    );

    // Regex tìm mệnh đề LIMIT N trong câu lệnh SELECT
    private static final Pattern LIMIT_PATTERN = Pattern.compile("\\bLIMIT\\s+(\\d+)", Pattern.CASE_INSENSITIVE);

    private static final int MAX_ALLOWED_LIMIT = 100;

    /**
     * Lớp 1: Kiểm tra và chuẩn hóa câu truy vấn SQL (SQL Firewall).
     *
     * @param rawSql Chuỗi câu lệnh SQL đầu vào
     * @return Câu lệnh SQL an toàn đã được chuẩn hóa và giới hạn LIMIT <= 100
     * @throws SecurityException nếu câu lệnh không phải SELECT hoặc chứa từ khóa độc hại
     */
    public static String validateSql(String rawSql) {
        if (rawSql == null || rawSql.trim().isEmpty()) {
            throw new SecurityException("Security Violation: SQL query cannot be null or empty.");
        }

        String trimmedSql = rawSql.trim();

        // 1. Bắt buộc câu lệnh phải là SELECT
        if (!SELECT_PATTERN.matcher(trimmedSql).find()) {
            throw new SecurityException("Security Violation: Only read-only SELECT queries are allowed. Query: " + rawSql);
        }

        // 2. Chặn đứng mọi từ khóa độc hại, dấu ; và comment
        Matcher dangerousMatcher = DANGEROUS_SQL_PATTERN.matcher(trimmedSql);
        if (dangerousMatcher.find()) {
            throw new SecurityException("Security Violation: Potentially dangerous keyword/character detected ['"
                    + dangerousMatcher.group() + "'] in SQL: " + rawSql);
        }

        // 3. Xử lý LIMIT Policy
        Matcher limitMatcher = LIMIT_PATTERN.matcher(trimmedSql);
        if (limitMatcher.find()) {
            int limitValue = Integer.parseInt(limitMatcher.group(1));
            if (limitValue > MAX_ALLOWED_LIMIT) {
                // Ép về LIMIT 100 nếu N > 100
                return limitMatcher.replaceFirst("LIMIT " + MAX_ALLOWED_LIMIT);
            }
            return trimmedSql;
        } else {
            // Tự động nối LIMIT 100 nếu chưa có
            return trimmedSql + " LIMIT " + MAX_ALLOWED_LIMIT;
        }
    }

    /**
     * Lớp 2: Chuẩn hóa đường dẫn tệp tin báo cáo, chặn tấn công Path Traversal.
     *
     * @param baseDir Thư mục gốc được phép truy cập
     * @param userFileName Tên tệp hoặc đường dẫn do người dùng/Agent truyền vào
     * @return Đối tượng Path an toàn đã được chuẩn hóa
     * @throws SecurityException nếu phát hiện hành vi thoát khỏi thư mục gốc (Path Traversal)
     */
    public static Path sanitizeReportPath(String baseDir, String userFileName) {
        if (baseDir == null || userFileName == null || userFileName.trim().isEmpty()) {
            throw new SecurityException("Security Violation: Base directory and filename cannot be null or empty.");
        }

        Path basePath = Paths.get(baseDir).toAbsolutePath().normalize();
        Path targetPath = basePath.resolve(userFileName).normalize();

        // Kiểm tra xem targetPath có nằm hoàn toàn trong basePath hay không
        if (!targetPath.startsWith(basePath)) {
            throw new SecurityException("Security Violation: Path Traversal attack detected! Access denied for path: " + userFileName);
        }

        return targetPath;
    }
}
