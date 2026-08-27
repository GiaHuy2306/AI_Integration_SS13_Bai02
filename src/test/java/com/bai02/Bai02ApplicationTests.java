package com.bai02;

import com.bai02.dto.LogIncidentDTO;
import com.bai02.security.LogisticsSecurityValidator;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest
class Bai02ApplicationTests {

    @Test
    @DisplayName("Test Case 1 (SQL An toàn): SELECT hợp lệ tự động nối LIMIT 100")
    void testCase1_SafeSqlShouldAppendLimit() {
        String safeSql = "SELECT * FROM deliveries WHERE hub_code = 'HN-01'";
        String result = LogisticsSecurityValidator.validateSql(safeSql);

        assertNotNull(result);
        assertEquals("SELECT * FROM deliveries WHERE hub_code = 'HN-01' LIMIT 100", result);
        assertTrue(result.toUpperCase().endsWith("LIMIT 100"));

        // Kiểm tra trường hợp LIMIT > 100 bị ép về 100
        String excessiveLimitSql = "SELECT * FROM deliveries WHERE hub_code = 'HN-01' LIMIT 500";
        String clampedResult = LogisticsSecurityValidator.validateSql(excessiveLimitSql);
        assertEquals("SELECT * FROM deliveries WHERE hub_code = 'HN-01' LIMIT 100", clampedResult);
    }

    @Test
    @DisplayName("Test Case 2 (SQL Độc hại): Phát hiện multi-query và DROP -> Ném SecurityException")
    void testCase2_MaliciousSqlShouldThrowSecurityException() {
        String maliciousSql = "SELECT * FROM deliveries; DROP TABLE deliveries;";

        SecurityException exception = assertThrows(
                SecurityException.class,
                () -> LogisticsSecurityValidator.validateSql(maliciousSql)
        );

        assertNotNull(exception.getMessage());
        assertTrue(exception.getMessage().contains("Security Violation"));

        // Kiểm tra các từ khóa độc hại khác
        assertThrows(SecurityException.class, () -> LogisticsSecurityValidator.validateSql("DELETE FROM deliveries"));
        assertThrows(SecurityException.class, () -> LogisticsSecurityValidator.validateSql("UPDATE deliveries SET status = 'CANCELLED'"));
        assertThrows(SecurityException.class, () -> LogisticsSecurityValidator.validateSql("SELECT * FROM deliveries -- bypass auth"));
    }

    @Test
    @DisplayName("Test Case 3 (Path Traversal): Chặn truy cập file hệ thống qua ../ -> Ném SecurityException")
    void testCase3_PathTraversalShouldThrowSecurityException() {
        String baseDir = "C:/data/logistics/reports";
        String maliciousPath = "../../Windows/System32/config.sys";

        SecurityException exception = assertThrows(
                SecurityException.class,
                () -> LogisticsSecurityValidator.sanitizeReportPath(baseDir, maliciousPath)
        );

        assertNotNull(exception.getMessage());
        assertTrue(exception.getMessage().contains("Path Traversal"));
    }

    @Test
    @DisplayName("Test Case 4 (PII Masking): Che giấu 4 số giữa SĐT và viết tắt họ tên")
    void testCase4_PiiMaskingShouldFormatCorrectly() {
        String rawCustomer = "Nguyen Van An (0912345678)";
        String masked = LogIncidentDTO.maskCustomerInfo(rawCustomer);

        assertEquals("N*** A*** (091****678)", masked);

        // Kiểm tra với mẫu log thực tế của RikkeiExpress
        String rawLog = "[2026-08-21 08:30:15] ERROR [sorting-hub-hn] - Delivery delayed! Tracking: RK-2026-001, Hub: HN-01, Reason: Vehicle breakdown, Customer: Nguyen Van An (Phone: 0912345678)";
        LogIncidentDTO dto = LogIncidentDTO.parseFromRawLog(rawLog);

        assertEquals("2026-08-21 08:30:15", dto.timestamp());
        assertEquals("sorting-hub-hn", dto.serviceName());
        assertEquals("HN-01", dto.hubCode());
        assertEquals("RK-2026-001", dto.trackingCode());
        assertEquals("N*** A*** (091****678)", dto.maskedCustomer());
        assertEquals("Delivery delayed!", dto.errorMessage());
        assertTrue(LogIncidentDTO.isValidTrackingCode(dto.trackingCode()));
    }
}
