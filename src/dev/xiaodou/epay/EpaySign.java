package dev.xiaodou.epay;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Map;
import java.util.TreeMap;

/**
 * 易支付协议（MD5 签名家族）V1 签名/验签——JDK 17+，仅标准库。
 *
 * <p>统一口径（与协议服务端一致，附录 A 金标向量可复算）：参数（URL 解码后的原值）→
 * 剔除 {@code sign}/{@code sign_type}/空值 → 键名 ASCII 升序 → {@code k=v} 以 {@code &}
 * 拼接 → <b>直接接密钥</b>（无分隔符）→ md5 小写十六进制。中文按 UTF-8 参与 md5；
 * 传输层负责 URL 编码，签名串里一律是原值。
 */
public final class EpaySign {
    /** 签名/签名字段名：不参与签名串，出站时单独携带。 */
    public static final String EXCLUDED_SIGN = "sign";
    /** 签名类型字段名：不参与签名串，出站固定 {@code MD5}。 */
    public static final String EXCLUDED_SIGN_TYPE = "sign_type";

    private EpaySign() {}

    /** 构造 V1 签名串。{@code params} 为 URL 解码后的原值映射（值一律 String）。 */
    public static String buildCanonicalSignString(Map<String, String> params) {
        TreeMap<String, String> sorted = new TreeMap<>(params);
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> entry : sorted.entrySet()) {
            String key = entry.getKey();
            String value = entry.getValue();
            if (EXCLUDED_SIGN.equals(key) || EXCLUDED_SIGN_TYPE.equals(key)) {
                continue;
            }
            if (value == null || value.isEmpty()) {
                continue;
            }
            if (sb.length() > 0) {
                sb.append('&');
            }
            sb.append(key).append('=').append(value);
        }
        return sb.toString();
    }

    /** 计算签名（32 位小写 hex）。 */
    public static String computeSign(Map<String, String> params, String secret) {
        String input = buildCanonicalSignString(params) + secret;
        try {
            MessageDigest md5 = MessageDigest.getInstance("MD5");
            byte[] digest = md5.digest(input.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(32);
            for (byte b : digest) {
                hex.append(Character.forDigit((b >> 4) & 0xF, 16));
                hex.append(Character.forDigit(b & 0xF, 16));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("JDK 缺少 MD5", e); // JDK 必带 MD5，不可达
        }
    }

    /**
     * 验签，返回结构化结果而非抛错。比较用恒定时间
     * （{@link MessageDigest#isEqual}），两侧先归一为小写，不泄漏差异位置。
     *
     * @return {@code {"ok":true}} 或 {@code {"ok":false,"reason":…}}；
     *     reason ∈ SIGN_MISSING / SIGN_MALFORMED / SIGN_MISMATCH
     */
    public static VerifyResult verifySign(Map<String, String> params, String secret) {
        String received = params == null ? null : params.get(EXCLUDED_SIGN);
        if (received == null || received.isEmpty()) {
            return VerifyResult.failure("SIGN_MISSING");
        }
        if (!received.matches("^[0-9a-fA-F]{32}$")) {
            return VerifyResult.failure("SIGN_MALFORMED");
        }
        if (secret == null || secret.isEmpty()) {
            return VerifyResult.failure("SIGN_MISMATCH");
        }
        String expected = computeSign(params, secret);
        if (!MessageDigest.isEqual(
                toLowerCaseBytes(expected, StandardCharsets.US_ASCII),
                toLowerCaseBytes(received, StandardCharsets.US_ASCII))) {
            return VerifyResult.failure("SIGN_MISMATCH");
        }
        return VerifyResult.pass();
    }

    /** 验签结果。 */
    public record VerifyResult(boolean ok, String reason) {
        public static VerifyResult pass() {
            return new VerifyResult(true, null);
        }

        public static VerifyResult failure(String reason) {
            return new VerifyResult(false, reason);
        }
    }

    private static byte[] toLowerCaseBytes(String value, java.nio.charset.Charset charset) {
        return value.toLowerCase(java.util.Locale.ROOT).getBytes(charset);
    }
}
