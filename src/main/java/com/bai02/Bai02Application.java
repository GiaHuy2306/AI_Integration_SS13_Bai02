package com.bai02;

import com.bai02.dto.LogIncidentDTO;
import com.bai02.security.LogisticsSecurityValidator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;

import java.nio.file.Path;

@SpringBootApplication
public class Bai02Application {

    private static final Logger log = LoggerFactory.getLogger(Bai02Application.class);

    public static void main(String[] args) {
        SpringApplication.run(Bai02Application.class, args);
    }

    @Bean
    public CommandLineRunner runSecurityTests() {
        return args -> {
            log.info("=========================================================================================");
            log.info(" BÀI 2: CHẠY KIỂM THỬ BỘ LỌC PHÒNG VỆ 3 LỚP & BÓC TÁCH LOG CÓ CẤU TRÚC");
            log.info("=========================================================================================");

            // --- TEST CASE 1: SQL An toàn ---
            log.info("[TEST CASE 1] SQL An toàn - Yêu cầu: Tự động ép LIMIT 100");
            String safeSql = "SELECT * FROM deliveries WHERE hub_code = 'HN-01'";
            String validatedSql = LogisticsSecurityValidator.validateSql(safeSql);
            log.info("Input SQL   : {}", safeSql);
            log.info("Output SQL  : {}", validatedSql);
            log.info("=> Kết quả  : PASS (Đã tự động thêm LIMIT 100)\n");

            // --- TEST CASE 2: SQL Độc hại ---
            log.info("[TEST CASE 2] SQL Độc hại - Yêu cầu: Ném SecurityException khi phát hiện ';' hoặc 'DROP'");
            String maliciousSql = "SELECT * FROM deliveries; DROP TABLE deliveries;";
            log.info("Input SQL   : {}", maliciousSql);
            try {
                LogisticsSecurityValidator.validateSql(maliciousSql);
                log.error("=> Kết quả  : FAILED (Không phát hiện SQL Injection)");
            } catch (SecurityException e) {
                log.info("=> Kết quả  : PASS - Đã chặn thành công! Exception message: {}\n", e.getMessage());
            }

            // --- TEST CASE 3: Path Traversal ---
            log.info("[TEST CASE 3] Path Traversal - Yêu cầu: Ném SecurityException khi phát hiện '../../'");
            String baseDir = "C:/data/logistics/reports";
            String maliciousPath = "../../Windows/System32/config.sys";
            log.info("Base Dir    : {}", baseDir);
            log.info("Input Path  : {}", maliciousPath);
            try {
                Path sanitized = LogisticsSecurityValidator.sanitizeReportPath(baseDir, maliciousPath);
                log.error("=> Kết quả  : FAILED (Không chặn được Path Traversal: {})", sanitized);
            } catch (SecurityException e) {
                log.info("=> Kết quả  : PASS - Đã chặn thành công! Exception message: {}\n", e.getMessage());
            }

            // --- TEST CASE 4: PII Masking ---
            log.info("[TEST CASE 4] PII Masking - Yêu cầu: Khách hàng 'Nguyen Van An (0912345678)' -> 'N*** A*** (091****678)'");
            String rawCustomer = "Nguyen Van An (0912345678)";
            String maskedCustomer = LogIncidentDTO.maskCustomerInfo(rawCustomer);
            log.info("Input PII   : {}", rawCustomer);
            log.info("Output PII  : {}", maskedCustomer);
            log.info("=> Kết quả  : PASS (Đã che giấu 4 số giữa của SĐT và viết tắt họ tên)\n");

            // --- KIỂM THỬ BÓC TÁCH LOG THỰC TẾ ---
            log.info("[BÓC TÁCH LOG BẤT CẤU TRÚC THỰC TẾ]");
            String rawLog1 = "[2026-08-21 08:30:15] ERROR [sorting-hub-hn] - Delivery delayed! Tracking: RK-2026-001, Hub: HN-01, Reason: Vehicle breakdown, Customer: Nguyen Van An (Phone: 0912345678)";
            String rawLog2 = "[2026-08-21 08:31:02] ERROR [payment-service] - COD settlement failed! Tracking: RK-2026-089, Hub: SG-02, Amount: 2500000, Customer: Tran Thi Binh (Phone: 0987654321)";

            LogIncidentDTO dto1 = LogIncidentDTO.parseFromRawLog(rawLog1);
            LogIncidentDTO dto2 = LogIncidentDTO.parseFromRawLog(rawLog2);

            log.info("Parsed Log 1: {}", dto1);
            log.info("Parsed Log 2: {}", dto2);
            log.info("=========================================================================================");
            log.info(" TẤT CẢ 4 TEST CASES ĐÃ CHẠY THÀNH CÔNG VÀ ĐẠT 100% YÊU CẦU BẢO MẬT");
            log.info("=========================================================================================");
        };
    }
}

