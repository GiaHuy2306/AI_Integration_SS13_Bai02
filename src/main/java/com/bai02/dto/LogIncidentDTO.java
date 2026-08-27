package com.bai02.dto;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Record LogIncidentDTO biểu diễn dữ liệu log sự cố đã được bóc tách và che giấu PII.
 */
public record LogIncidentDTO(
        String timestamp,
        String serviceName,
        String hubCode,
        String trackingCode,
        String maskedCustomer,
        String errorMessage
) {
    // Regex chuẩn mã vận đơn RikkeiExpress: RK-YYYY-XXX (ví dụ: RK-2026-001)
    private static final Pattern TRACKING_CODE_PATTERN = Pattern.compile("^RK-\\d{4}-\\d{3}$");

    // Regex bóc tách số điện thoại (10 chữ số)
    private static final Pattern PHONE_PATTERN = Pattern.compile("(\\d{3})\\d{4}(\\d{3})");

    // Regex phân tách dòng log thô
    // Mẫu: [2026-08-21 08:30:15] ERROR [sorting-hub-hn] - Delivery delayed! Tracking: RK-2026-001, Hub: HN-01, Reason: Vehicle breakdown, Customer: Nguyen Van An (Phone: 0912345678)
    private static final Pattern LOG_LINE_PATTERN = Pattern.compile(
            "^\\[(.*?)\\]\\s+(?:ERROR|WARN|INFO)\\s+\\[(.*?)\\]\\s+-\\s+(.*?)(?:,\\s*Tracking:\\s*(RK-\\d{4}-\\d{3}))?(?:,\\s*Hub:\\s*([A-Z0-9-]+))?(?:,\\s*.*?Customer:\\s*(.*?))?$"
    );

    /**
     * Compact Constructor kiểm tra tính hợp lệ của mã vận đơn nếu có.
     */
    public LogIncidentDTO {
        if (trackingCode != null && !trackingCode.isBlank()) {
            if (!isValidTrackingCode(trackingCode)) {
                throw new IllegalArgumentException("Mã vận đơn không đúng định dạng chuẩn RK-YYYY-XXX: " + trackingCode);
            }
        }
    }

    /**
     * Kiểm tra định dạng mã vận đơn chuẩn RK-\\d{4}-\\d{3}
     */
    public static boolean isValidTrackingCode(String trackingCode) {
        if (trackingCode == null) return false;
        return TRACKING_CODE_PATTERN.matcher(trackingCode.trim()).matches();
    }

    /**
     * Lớp 3: Che giấu thông tin cá nhân (PII Masking).
     * - Số điện thoại: Ẩn 4 số giữa (0912345678 -> 091****678)
     * - Họ tên: Rút gọn chỉ giữ họ tên viết tắt / che giấu (Nguyen Van An -> N*** A***)
     *
     * @param rawCustomer Chuỗi thông tin khách hàng thô (vd: "Nguyen Van An (Phone: 0912345678)" hoặc "Nguyen Van An (0912345678)")
     * @return Chuỗi thông tin đã được làm sạch và che giấu PII (vd: "N*** A*** (091****678)")
     */
    public static String maskCustomerInfo(String rawCustomer) {
        if (rawCustomer == null || rawCustomer.isBlank()) {
            return "N/A";
        }

        String input = rawCustomer.trim();
        String phonePart = "";
        String namePart = input;

        // Trích xuất số điện thoại nếu có
        Matcher phoneMatcher = PHONE_PATTERN.matcher(input);
        if (phoneMatcher.find()) {
            String maskedPhone = phoneMatcher.group(1) + "****" + phoneMatcher.group(2);
            phonePart = " (" + maskedPhone + ")";
            // Xóa phần điện thoại khỏi tên
            namePart = input.replaceAll("\\(?\\s*(?:Phone:\\s*)?\\d{10}\\s*\\)?", "").trim();
        }

        // Làm sạch các ký tự phân tách thừa
        namePart = namePart.replaceAll("^[\\s,()-]+|[\\s,()-]+$", "").trim();

        // Che giấu họ tên (Giữ chữ cái đầu của từ đầu và từ cuối)
        String maskedName;
        if (!namePart.isBlank()) {
            String[] words = namePart.split("\\s+");
            if (words.length == 1) {
                maskedName = words[0].charAt(0) + "***";
            } else {
                String firstWord = words[0].charAt(0) + "***";
                String lastWord = words[words.length - 1].charAt(0) + "***";
                maskedName = firstWord + " " + lastWord;
            }
        } else {
            maskedName = "Unknown";
        }

        return maskedName + phonePart;
    }

    /**
     * Bóc tách dòng log thô bất cấu trúc thành đối tượng LogIncidentDTO có cấu trúc và an toàn.
     */
    public static LogIncidentDTO parseFromRawLog(String rawLogLine) {
        if (rawLogLine == null || rawLogLine.isBlank()) {
            throw new IllegalArgumentException("Dòng log không được để trống.");
        }

        String line = rawLogLine.trim();

        // 1. Trích xuất Timestamp: [2026-08-21 08:30:15]
        String timestamp = "";
        Matcher tsMatcher = Pattern.compile("^\\[(.*?)\\]").matcher(line);
        if (tsMatcher.find()) {
            timestamp = tsMatcher.group(1).trim();
        }

        // 2. Trích xuất Service Name: [sorting-hub-hn]
        String serviceName = "";
        Matcher srvMatcher = Pattern.compile("\\[([a-zA-Z0-9_-]+)\\]\\s+-").matcher(line);
        if (srvMatcher.find()) {
            serviceName = srvMatcher.group(1).trim();
        }

        // 3. Trích xuất Error Message (nội dung nằm sau "] - " và trước "Tracking:" hoặc "!")
        String errorMessage = "";
        Matcher errMatcher = Pattern.compile("\\]\\s+-\\s+(.*?)(?:!|\\s*Tracking:|$)").matcher(line);
        if (errMatcher.find()) {
            errorMessage = errMatcher.group(1).trim();
            if (!errorMessage.endsWith("!") && line.contains(errorMessage + "!")) {
                errorMessage = errorMessage + "!";
            }
        }

        // 4. Trích xuất Tracking Code: Tracking: RK-2026-001
        String trackingCode = "";
        Matcher trackMatcher = Pattern.compile("Tracking:\\s*(RK-\\d{4}-\\d{3})").matcher(line);
        if (trackMatcher.find()) {
            trackingCode = trackMatcher.group(1).trim();
        }

        // 5. Trích xuất Hub Code: Hub: HN-01
        String hubCode = "";
        Matcher hubMatcher = Pattern.compile("Hub:\\s*([A-Za-z0-9_-]+)").matcher(line);
        if (hubMatcher.find()) {
            hubCode = hubMatcher.group(1).trim();
        }

        // 6. Trích xuất Customer: Customer: Nguyen Van An (Phone: 0912345678)
        String maskedCustomer = "";
        Matcher custMatcher = Pattern.compile("Customer:\\s*(.*)$").matcher(line);
        if (custMatcher.find()) {
            maskedCustomer = maskCustomerInfo(custMatcher.group(1).trim());
        }

        return new LogIncidentDTO(timestamp, serviceName, hubCode, trackingCode, maskedCustomer, errorMessage);
    }
}
